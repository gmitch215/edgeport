/**
 * @fileoverview The SSH connection layer (RFC 4254): channels, flow-control windows, and
 * the inbound packet pump that dispatches channel messages.
 *
 * One background pump reads decrypted packets and routes them to the right channel, so
 * `exec`/`shell`/`subsystem` can await their replies while data streams in concurrently.
 * Send-window accounting blocks writes that would overrun the peer; receive-window
 * top-ups are sent as the application drains stdout.
 *
 * @author Gregory Mitchell
 * @since 1.0.0
 */
import { EXTENDED_DATA_STDERR, Msg, TerminalMode, TTY_OP_END } from '../constants.js';
import { ConnectionError, ProtocolError } from '../core/errors.js';
import { SshReader, SshWriter } from '../wire.js';
import type { SshChannelHandle } from './index.js';
import type { SshTransport } from './transport/transport.js';

const textEncoder = new TextEncoder();

const INITIAL_WINDOW = 2 * 1024 * 1024;
const MAX_PACKET = 32 * 1024;
const WINDOW_REFILL_THRESHOLD = INITIAL_WINDOW / 2;

// RFC 4254 section 5.1 reason codes for a refused CHANNEL_OPEN
const OPEN_PROHIBITED = 1;
const OPEN_UNKNOWN_TYPE = 3;
const OPEN_RESOURCE_SHORTAGE = 4;

/**
 * What a server gives {@link SshConnection} to serve `session` channels.
 *
 * @internal
 */
export interface SshServerHooks {
	/** Most channels open at once; a further open is refused with a resource shortage. */
	maxChannels: number;
	/** A `session` channel was confirmed; the channel is ready for requests. */
	onSession(channel: SshChannel): void;
	/** Answers a channel request; `true` sends CHANNEL_SUCCESS and `false` CHANNEL_FAILURE. */
	onRequest(channel: SshChannel, type: string, r: SshReader): boolean | Promise<boolean>;
}

/**
 * Receives a connection the server forwards for an `ssh -R` listener (see
 * `SshSession.forwardIn`). The handler owns the channel; if it throws, the channel is closed.
 *
 * @since 1.2.0
 */
export type SshForwardHandler = (channel: SshChannelHandle) => void | Promise<void>;

/** The exit result of a channel's remote command. */
export interface ChannelExit {
	/** The command's exit code, or null if it exited via a signal. */
	code: number | null;
	/** The signal name that terminated the command, or null. */
	signal: string | null;
}

/**
 * Terminal modes for a pseudo-terminal request, keyed by {@link TerminalMode} name. Modes left
 * out keep the server's defaults.
 *
 * @since 1.1.1
 * @example
 * ```typescript
 * const modes: SshTerminalModes = { IUTF8: 1 }; // backspace erases whole utf-8 characters
 * ```
 */
export type SshTerminalModes = { [K in keyof typeof TerminalMode]?: number };

/**
 * Pseudo-terminal settings for an RFC 4254 section 6.2 `pty-req`. Every field is optional.
 *
 * @since 1.1.1
 */
export interface SshPtyOptions {
	/** The `TERM` value remote programs see (default `xterm-256color`). */
	term?: string;
	/** Width in character columns (default 80). */
	cols?: number;
	/** Height in rows (default 24). */
	rows?: number;
	/** Width in pixels (default 0, which leaves it unspecified). */
	width?: number;
	/** Height in pixels (default 0, which leaves it unspecified). */
	height?: number;
	/** Terminal modes to set (default none, so the server's defaults apply). */
	modes?: SshTerminalModes;
}

// pty sizes and mode values are uint32 on the wire, which would silently wrap anything else
function uint32Arg(name: string, n: number): number {
	if (!Number.isInteger(n) || n < 0 || n > 0xffffffff)
		throw new ProtocolError(`${name} must be an integer from 0 to 4294967295, got ${n}`, {
			protocol: 'ssh'
		});
	return n;
}

// opcode + uint32 pairs in opcode order, closed by TTY_OP_END (RFC 4254 section 8)
function encodeTerminalModes(modes: SshTerminalModes): Uint8Array {
	for (const name of Object.keys(modes)) {
		if (!Object.hasOwn(TerminalMode, name))
			throw new ProtocolError(`unknown terminal mode ${name}`, { protocol: 'ssh' });
	}
	const w = new SshWriter();
	for (const [name, opcode] of Object.entries(TerminalMode)) {
		const value = modes[name as keyof typeof TerminalMode];
		if (value !== undefined) w.byte(opcode).uint32(uint32Arg(name, value));
	}
	return w.byte(TTY_OP_END).bytes();
}

/** A live SSH channel with stdout/stderr streams and a write side. */
export class SshChannel {
	/** Remote command stdout. */
	readonly stdout: ReadableStream<Uint8Array>;
	/** Remote command stderr. */
	readonly stderr: ReadableStream<Uint8Array>;
	/** Resolves when the channel closes, with the exit status if the server sent one. */
	readonly exit: Promise<ChannelExit>;

	#stdoutCtl!: ReadableStreamDefaultController<Uint8Array>;
	#stderrCtl!: ReadableStreamDefaultController<Uint8Array>;
	// a stream whose reader cancelled it drops further data instead of holding the window
	#stdoutDropped = false;
	#stderrDropped = false;
	#resolveExit!: (e: ChannelExit) => void;
	#exitState: ChannelExit = { code: null, signal: null };
	#closed = false;
	#streamsClosed = false;
	#closeSent = false; // we have sent our CHANNEL_CLOSE (RFC 4254 5.3: each side sends exactly one)

	// flow-control state
	sendWindow = 0;
	recvWindow = INITIAL_WINDOW;
	maxPacket = MAX_PACKET;
	#windowWaiters: (() => void)[] = [];

	// in-flight CHANNEL_REQUEST reply, and the CHANNEL_OPEN reply
	#reqWaiter: ((ok: boolean) => void) | null = null;

	constructor(
		readonly localId: number,
		public remoteId: number,
		private readonly conn: SshConnection
	) {
		// sizes chunks in bytes, so each controller's desiredSize tells how much of it is unread
		const queue: QueuingStrategy<Uint8Array> = {
			highWaterMark: INITIAL_WINDOW,
			size: (chunk) => chunk!.length
		};
		this.stdout = new ReadableStream<Uint8Array>(
			{
				start: (c) => (this.#stdoutCtl = c),
				pull: () => this.#refill().catch(() => {}),
				cancel: () => {
					this.#stdoutDropped = true;
					return this.#refill().catch(() => {});
				}
			},
			queue
		);
		this.stderr = new ReadableStream<Uint8Array>(
			{
				start: (c) => (this.#stderrCtl = c),
				pull: () => this.#refill().catch(() => {}),
				cancel: () => {
					this.#stderrDropped = true;
					return this.#refill().catch(() => {});
				}
			},
			queue
		);
		this.exit = new Promise((r) => (this.#resolveExit = r));
	}

	/** @internal feeds a CHANNEL_DATA payload into stdout and tops up the receive window. */
	async _onData(data: Uint8Array): Promise<void> {
		if (!this.#streamsClosed && !this.#stdoutDropped) this.#stdoutCtl.enqueue(data);
		this.recvWindow -= data.length;
		await this.#refill();
	}

	/** @internal feeds stderr extended data. */
	async _onExtended(code: number, data: Uint8Array): Promise<void> {
		if (code === EXTENDED_DATA_STDERR && !this.#streamsClosed && !this.#stderrDropped)
			this.#stderrCtl.enqueue(data);
		this.recvWindow -= data.length;
		await this.#refill();
	}

	// unread bytes queued on the streams still being read; a cancelled stream holds none, and
	// desiredSize is only null on an errored stream, which never gets this far
	#backlog(): number {
		const unread = (c: ReadableStreamDefaultController<Uint8Array>, dropped: boolean) =>
			dropped ? 0 : INITIAL_WINDOW - c.desiredSize!;
		return (
			unread(this.#stdoutCtl, this.#stdoutDropped) + unread(this.#stderrCtl, this.#stderrDropped)
		);
	}

	// grants the server more receive window, keeping unread stdout and stderr together with the
	// credit still outstanding within one window, and only once half a window can be granted;
	// nothing is sent once the server has finished sending or either side has closed
	async #refill(): Promise<void> {
		if (this.#streamsClosed || this.#closeSent || this.#closed) return;
		const add = INITIAL_WINDOW - this.#backlog() - this.recvWindow;
		if (add < WINDOW_REFILL_THRESHOLD) return;
		this.recvWindow += add;
		await this.conn._send(
			new SshWriter().byte(Msg.CHANNEL_WINDOW_ADJUST).uint32(this.remoteId).uint32(add).bytes()
		);
	}

	/** @internal grants more send-window and wakes blocked writers. */
	_onWindowAdjust(n: number): void {
		this.sendWindow += n;
		const waiters = this.#windowWaiters;
		this.#windowWaiters = [];
		for (const w of waiters) w();
	}

	/** @internal records an exit-status / exit-signal channel request. */
	_onExit(code: number | null, signal: string | null): void {
		this.#exitState = { code, signal };
	}

	/** @internal resolves the pending CHANNEL_REQUEST reply. */
	_onRequestReply(ok: boolean): void {
		const w = this.#reqWaiter;
		this.#reqWaiter = null;
		if (w) w(ok);
	}

	/** @internal closes the readable streams on EOF/CLOSE. */
	_closeStreams(): void {
		if (this.#streamsClosed) return;
		this.#streamsClosed = true;
		try {
			this.#stdoutCtl.close();
		} catch {
			// already closed
		}
		try {
			this.#stderrCtl.close();
		} catch {
			// already closed
		}
	}

	/** @internal finalizes the channel after CHANNEL_CLOSE. */
	_finalize(): void {
		if (this.#closed) return;
		this.#closed = true;
		this._closeStreams();
		this.#resolveExit(this.#exitState);
		for (const w of this.#windowWaiters.splice(0)) w();
	}

	/** @internal fails the channel (transport error). */
	_fail(err: unknown): void {
		if (this.#closed) return;
		this.#closed = true;
		this.#streamsClosed = true;
		try {
			this.#stdoutCtl.error(err);
		} catch {
			/* noop */
		}
		try {
			this.#stderrCtl.error(err);
		} catch {
			/* noop */
		}
		this.#resolveExit(this.#exitState);
		for (const w of this.#windowWaiters.splice(0)) w();
	}

	// the CHANNEL_REQUEST header; the caller appends the type-specific fields
	#requestWriter(type: string, wantReply: boolean): SshWriter {
		return new SshWriter()
			.byte(Msg.CHANNEL_REQUEST)
			.uint32(this.remoteId)
			.string(type)
			.boolean(wantReply);
	}

	// sends a CHANNEL_REQUEST and awaits SUCCESS/FAILURE
	async #request(type: string, extra: (w: SshWriter) => void): Promise<boolean> {
		const reply = new Promise<boolean>((r) => (this.#reqWaiter = r));
		const w = this.#requestWriter(type, true);
		extra(w);
		await this.conn._send(w.bytes());
		return reply;
	}

	/** Runs a command on this channel. */
	async exec(command: string): Promise<void> {
		if (!(await this.#request('exec', (w) => w.string(command)))) {
			throw new ProtocolError(`exec request was rejected`);
		}
	}

	/** Requests an interactive shell on this channel. */
	async shell(): Promise<void> {
		if (!(await this.#request('shell', () => {})))
			throw new ProtocolError('shell request was rejected');
	}

	/** Requests a pseudo-terminal (RFC 4254 section 6.2); send it before `shell` or `exec`. */
	async pty(opts: SshPtyOptions): Promise<void> {
		const term = opts.term ?? 'xterm-256color';
		const cols = uint32Arg('cols', opts.cols ?? 80);
		const rows = uint32Arg('rows', opts.rows ?? 24);
		const width = uint32Arg('width', opts.width ?? 0);
		const height = uint32Arg('height', opts.height ?? 0);
		const modes = encodeTerminalModes(opts.modes ?? {});
		const ok = await this.#request('pty-req', (w) =>
			w.string(term).uint32(cols).uint32(rows).uint32(width).uint32(height).string(modes)
		);
		if (!ok) throw new ProtocolError('pty-req request was rejected');
	}

	/**
	 * Sends a `window-change` (RFC 4254 section 6.7) with the new terminal size. No reply is
	 * awaited, and nothing is sent once the channel is closing.
	 */
	async resize(cols: number, rows: number, width = 0, height = 0): Promise<void> {
		const w = this.#requestWriter('window-change', false)
			.uint32(uint32Arg('cols', cols))
			.uint32(uint32Arg('rows', rows))
			.uint32(uint32Arg('width', width))
			.uint32(uint32Arg('height', height));
		// a request on a closed channel id makes OpenSSH drop the whole connection
		if (this.#closeSent || this.#closed) return;
		await this.conn._send(w.bytes());
	}

	/** Starts a subsystem (e.g. `sftp`) on this channel. */
	async subsystem(name: string): Promise<void> {
		if (!(await this.#request('subsystem', (w) => w.string(name)))) {
			throw new ProtocolError(`subsystem ${name} request was rejected`);
		}
	}

	/** Writes data to the channel, respecting the peer send-window and max packet size. */
	write(input: Uint8Array | string): Promise<void> {
		return this.#writeData(input, false);
	}

	/**
	 * Writes stderr data (CHANNEL_EXTENDED_DATA), under the same window and packet limits as
	 * {@link write}. A server uses it to send a command's error output.
	 */
	writeError(input: Uint8Array | string): Promise<void> {
		return this.#writeData(input, true);
	}

	/** Sends the command's exit status (RFC 4254 section 6.10). */
	async sendExitStatus(code: number): Promise<void> {
		await this.conn._send(
			this.#requestWriter('exit-status', false).uint32(uint32Arg('exit status', code)).bytes()
		);
	}

	async #writeData(input: Uint8Array | string, extended: boolean): Promise<void> {
		const data = typeof input === 'string' ? textEncoder.encode(input) : input;
		let off = 0;
		while (off < data.length) {
			while (this.sendWindow <= 0) {
				if (this.#closed) throw new ConnectionError('channel closed');
				await new Promise<void>((r) => this.#windowWaiters.push(r));
			}
			const n = Math.min(data.length - off, this.maxPacket, this.sendWindow);
			const chunk = data.subarray(off, off + n);
			const packet = new SshWriter()
				.byte(extended ? Msg.CHANNEL_EXTENDED_DATA : Msg.CHANNEL_DATA)
				.uint32(this.remoteId);
			if (extended) packet.uint32(EXTENDED_DATA_STDERR);
			await this.conn._send(packet.string(chunk).bytes());
			this.sendWindow -= n;
			off += n;
		}
	}

	/** Sends EOF on the write side. */
	async eof(): Promise<void> {
		await this.conn._send(new SshWriter().byte(Msg.CHANNEL_EOF).uint32(this.remoteId).bytes());
	}

	/**
	 * @internal claims the right to send our one CHANNEL_CLOSE; returns true iff this caller
	 * must send it (false if already sent or the channel is finalized/failed).
	 */
	_markCloseSent(): boolean {
		if (this.#closeSent || this.#closed) return false;
		this.#closeSent = true;
		return true;
	}

	/** Closes the channel, sending CHANNEL_CLOSE at most once (idempotent; safe to call twice). */
	async close(): Promise<void> {
		if (!this._markCloseSent()) return;
		await this.conn._send(new SshWriter().byte(Msg.CHANNEL_CLOSE).uint32(this.remoteId).bytes());
	}

	[Symbol.asyncDispose](): Promise<void> {
		return this.close();
	}
}

/** Manages channels over a handshaken, authenticated transport. */
export class SshConnection {
	#channels = new Map<number, SshChannel>();
	#nextId = 0;
	#openWaiters = new Map<
		number,
		(ch: { remoteId: number; window: number; maxPacket: number } | null) => void
	>();
	#keepalive: ReturnType<typeof setInterval> | undefined;
	// replies to want-reply global requests come back in the order they were sent
	#globalWaiters: ((ok: boolean, port?: number) => void)[] = [];
	#forwards = new Map<number, SshForwardHandler>();
	/** @internal settles when the packet pump ends: the peer closed, or the transport failed. */
	readonly done: Promise<void>;
	constructor(
		private readonly transport: SshTransport,
		private readonly server?: SshServerHooks
	) {
		// background reader; errors fail open channels internally
		this.done = this.#runPump();
	}

	/**
	 * @internal sends a `keepalive@openssh.com` global request every `intervalMs` (OpenSSH's
	 * ServerAliveInterval) and closes the connection once `countMax` intervals in a row pass
	 * without a packet from the server (ServerAliveCountMax); an interval of 0 sends none. As in
	 * OpenSSH, any packet counts as an answer, the kex packets of a rekey included, so a request
	 * held back by a rekey cannot close a connection whose server is still talking. Stops when the
	 * connection ends or is closed.
	 */
	_keepAlive(intervalMs: number, countMax: number): void {
		if (intervalMs === 0) return;
		let seen = this.transport.packetsRead;
		let silent = 0; // intervals in a row without a packet from the server
		let held = false; // the last request has not gone out yet (sends wait out a rekey)
		this.#keepalive = setInterval(() => {
			if (this.transport.packetsRead !== seen) {
				seen = this.transport.packetsRead;
				silent = 0;
			}
			if (silent >= countMax) {
				this.#stopKeepAlive();
				void this.transport.close().catch(() => {});
				return;
			}
			silent++;
			if (held) return; // one waiting request is enough; don't queue more behind it
			held = true;
			this.#globalWaiters.push(() => {});
			void this._send(
				new SshWriter()
					.byte(Msg.GLOBAL_REQUEST)
					.string('keepalive@openssh.com')
					.boolean(true)
					.bytes()
			)
				.catch(() => {})
				.finally(() => (held = false));
		}, intervalMs);
	}

	#stopKeepAlive(): void {
		clearInterval(this.#keepalive);
		this.#keepalive = undefined;
	}

	/** @internal sends a connection-layer packet (held during an in-flight rekey). */
	_send(payload: Uint8Array): Promise<void> {
		return this.transport.sendData(payload);
	}

	/** Triggers a key re-exchange and resolves when new keys are installed. */
	rekey(): Promise<void> {
		return this.transport.requestRekey();
	}

	async #runPump(): Promise<void> {
		try {
			for (;;) {
				const p = await this.transport.read();
				await this.#dispatch(p);
			}
		} catch (err) {
			this.#stopKeepAlive();
			for (const ch of this.#channels.values()) ch._fail(err);
			for (const w of this.#openWaiters.values()) w(null);
			this.#openWaiters.clear();
		}
	}

	async #dispatch(p: Uint8Array): Promise<void> {
		const r = new SshReader(p);
		const type = r.byte();
		switch (type) {
			case Msg.CHANNEL_OPEN_CONFIRMATION: {
				const local = r.uint32();
				const remoteId = r.uint32();
				const window = r.uint32();
				const maxPacket = r.uint32();
				this.#openWaiters.get(local)?.({ remoteId, window, maxPacket });
				this.#openWaiters.delete(local);
				break;
			}
			case Msg.CHANNEL_OPEN_FAILURE: {
				const local = r.uint32();
				this.#openWaiters.get(local)?.(null);
				this.#openWaiters.delete(local);
				break;
			}
			case Msg.CHANNEL_DATA: {
				const ch = this.#channels.get(r.uint32());
				if (ch) await ch._onData(r.string());
				break;
			}
			case Msg.CHANNEL_EXTENDED_DATA: {
				const ch = this.#channels.get(r.uint32());
				const code = r.uint32();
				if (ch) await ch._onExtended(code, r.string());
				break;
			}
			case Msg.CHANNEL_WINDOW_ADJUST: {
				this.#channels.get(r.uint32())?._onWindowAdjust(r.uint32());
				break;
			}
			case Msg.CHANNEL_EOF: {
				this.#channels.get(r.uint32())?._closeStreams();
				break;
			}
			case Msg.CHANNEL_CLOSE: {
				const ch = this.#channels.get(r.uint32());
				if (ch) {
					// reply with our own CHANNEL_CLOSE only if we have not already sent one
					if (ch._markCloseSent()) {
						await this.transport
							.send(new SshWriter().byte(Msg.CHANNEL_CLOSE).uint32(ch.remoteId).bytes())
							.catch(() => {});
					}
					ch._finalize();
					this.#channels.delete(ch.localId);
				}
				break;
			}
			case Msg.CHANNEL_REQUEST: {
				const ch = this.#channels.get(r.uint32());
				const req = r.stringUtf8();
				const wantReply = r.boolean();
				if (ch && this.server) {
					let ok = false;
					try {
						ok = await this.server.onRequest(ch, req, r);
					} catch {
						// a malformed request is answered as refused
					}
					if (wantReply) {
						await this.transport.send(
							new SshWriter()
								.byte(ok ? Msg.CHANNEL_SUCCESS : Msg.CHANNEL_FAILURE)
								.uint32(ch.remoteId)
								.bytes()
						);
					}
				} else if (ch && req === 'exit-status') ch._onExit(r.uint32(), null);
				else if (ch && req === 'exit-signal') ch._onExit(null, r.stringUtf8());
				break;
			}
			case Msg.CHANNEL_SUCCESS:
				this.#channels.get(r.uint32())?._onRequestReply(true);
				break;
			case Msg.CHANNEL_FAILURE:
				this.#channels.get(r.uint32())?._onRequestReply(false);
				break;
			case Msg.CHANNEL_OPEN:
				await this.#openInbound(r);
				break;
			case Msg.GLOBAL_REQUEST: {
				r.stringUtf8(); // request name
				// RFC 4254 section 4: only a request that asks for a reply gets one
				if (r.boolean()) {
					await this.transport.send(new SshWriter().byte(Msg.REQUEST_FAILURE).bytes());
				}
				break;
			}
			case Msg.REQUEST_SUCCESS: {
				const port = r.remaining >= 4 ? r.uint32() : undefined;
				this.#globalWaiters.shift()?.(true, port);
				break;
			}
			case Msg.REQUEST_FAILURE:
				this.#globalWaiters.shift()?.(false);
				break;
			default:
				break; // ignore other connection-layer messages
		}
	}

	// sends a want-reply global request; the waiter is queued before the send so replies stay in order
	#globalRequest(
		name: string,
		extra?: (w: SshWriter) => void
	): Promise<{ ok: boolean; port?: number }> {
		const reply = new Promise<{ ok: boolean; port?: number }>((r) =>
			this.#globalWaiters.push((ok, port) => r({ ok, port }))
		);
		const w = new SshWriter().byte(Msg.GLOBAL_REQUEST).string(name).boolean(true);
		extra?.(w);
		return this._send(w.bytes()).then(() => reply);
	}

	/**
	 * Asks the server to listen on `bindAddress:bindPort` and carry each connection back over
	 * this connection (RFC 4254 section 7.1, `ssh -R`). Connections arrive as channels that
	 * `handler` owns; the returned `cancel` stops the listener.
	 *
	 * @internal the public form is `SshSession.forwardIn`.
	 */
	async forwardIn(
		bindAddress: string,
		bindPort: number,
		handler: SshForwardHandler
	): Promise<{ port: number; cancel(): Promise<void> }> {
		const { ok, port } = await this.#globalRequest('tcpip-forward', (w) =>
			w.string(bindAddress).uint32(bindPort)
		);
		if (!ok) throw new ProtocolError('tcpip-forward request was rejected', { protocol: 'ssh' });
		// the server reports the port it bound only when asked for port 0
		const bound = port ?? bindPort;
		this.#forwards.set(bound, handler);
		return {
			port: bound,
			cancel: async () => {
				this.#forwards.delete(bound);
				await this.#globalRequest('cancel-tcpip-forward', (w) =>
					w.string(bindAddress).uint32(bound)
				);
			}
		};
	}

	// a channel the server opens: only forwarded-tcpip for a port this connection asked for is taken
	async #openInbound(r: SshReader): Promise<void> {
		const type = r.stringUtf8();
		const remoteId = r.uint32();
		const window = r.uint32();
		const maxPacket = r.uint32();
		const forwarded = type === 'forwarded-tcpip';
		if (forwarded) r.stringUtf8(); // the address the client asked for
		const handler = forwarded ? this.#forwards.get(r.uint32()) : undefined;
		const serve = this.server && type === 'session' ? this.server : undefined;
		const full = serve !== undefined && this.#channels.size >= serve.maxChannels;
		if ((!handler && !serve) || full) {
			const reason = full
				? OPEN_RESOURCE_SHORTAGE
				: forwarded || type === 'direct-tcpip'
					? OPEN_PROHIBITED
					: OPEN_UNKNOWN_TYPE;
			await this.transport
				.send(
					new SshWriter()
						.byte(Msg.CHANNEL_OPEN_FAILURE)
						.uint32(remoteId)
						.uint32(reason)
						.string('')
						.string('')
						.bytes()
				)
				.catch(() => {});
			return;
		}
		const localId = this.#nextId++;
		const ch = new SshChannel(localId, remoteId, this);
		ch.sendWindow = window;
		ch.maxPacket = maxPacket;
		this.#channels.set(localId, ch);
		await this.transport.send(
			new SshWriter()
				.byte(Msg.CHANNEL_OPEN_CONFIRMATION)
				.uint32(remoteId)
				.uint32(localId)
				.uint32(INITIAL_WINDOW)
				.uint32(MAX_PACKET)
				.bytes()
		);
		void Promise.resolve()
			.then(() => (serve ? serve.onSession(ch) : handler!(ch)))
			.catch(() => ch.close().catch(() => {}));
	}

	// opens a channel of the given type, appending any type-specific fields, and resolves
	// once the server confirms it (channel-type-agnostic; shared by session + forwarding)
	async #openChannel(type: string, extra?: (w: SshWriter) => void): Promise<SshChannel> {
		const localId = this.#nextId++;
		const opened = new Promise<{ remoteId: number; window: number; maxPacket: number } | null>(
			(r) => this.#openWaiters.set(localId, r)
		);
		const w = new SshWriter()
			.byte(Msg.CHANNEL_OPEN)
			.string(type)
			.uint32(localId)
			.uint32(INITIAL_WINDOW)
			.uint32(MAX_PACKET);
		extra?.(w);
		await this.transport.send(w.bytes());
		const result = await opened;
		if (!result)
			throw new ConnectionError(`channel open (${type}) was refused`, { protocol: 'ssh' });
		const ch = new SshChannel(localId, result.remoteId, this);
		ch.sendWindow = result.window;
		ch.maxPacket = result.maxPacket;
		this.#channels.set(localId, ch);
		return ch;
	}

	/** Opens a `session` channel. */
	openSession(): Promise<SshChannel> {
		return this.#openChannel('session');
	}

	/**
	 * Opens a `direct-tcpip` channel: asks the server to connect to `host:port` on our
	 * behalf and pipe the bytes back (RFC 4254 section 7.2). This is the `-L`-style
	 * reach-through used to tunnel to services behind an SSH bastion.
	 */
	openDirectTcpip(
		host: string,
		port: number,
		originIp = '127.0.0.1',
		originPort = 0
	): Promise<SshChannel> {
		return this.#openChannel('direct-tcpip', (w) =>
			w.string(host).uint32(port).string(originIp).uint32(originPort)
		);
	}

	close(): Promise<void> {
		this.#stopKeepAlive();
		return this.transport.close();
	}
}
