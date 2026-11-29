/**
 * @fileoverview A raw byte-stream socket: read whatever arrived, write bytes, half-close.
 *
 * {@link CoreSocket} frames its reads (exact counts, delimited lines) and locks the runtime
 * streams inside its reader and writer. {@link RawSocket} sits beside it for callers that need
 * the stream as it is: a read returns the next bytes without waiting for a frame, a peer's end
 * and a reset are different outcomes, and the writer's `desiredSize` and `ready` are visible.
 * {@link fromStreams} builds one from any pair of web streams, so the same code runs over a
 * Workers socket, a node socket or an in-memory pipe.
 *
 * @author Gregory Mitchell
 * @since 1.1.0
 */
import { withTimeout } from '../util/timeout.js';
import { ConnectionError } from './errors.js';
import { _openRuntimeSocket, type SocketsLoader } from './socket.js';

const encoder = new TextEncoder();
const noop = () => {};

/**
 * A byte stream with partial reads, half-close and an exposed writer.
 *
 * Obtain one from {@link connectRaw} or {@link fromStreams}. It is an `AsyncDisposable`, so it
 * can be scoped with `await using`. Reads and writes carry bytes only: a partial read can end
 * in the middle of a UTF-8 sequence, so there is no text accessor. Decode with a streaming
 * `TextDecoder` if you need text.
 *
 * @since 1.1.0
 * @example
 * ```typescript
 * import { connectRaw } from 'edgeport/core';
 *
 * await using sock = await connectRaw({ hostname: 'mail.example.org', port: 587 });
 * const greeting = await sock.readSome(512, 5000);
 * await sock.write('QUIT\r\n');
 * await sock.closeWrite();
 * ```
 */
export interface RawSocket extends AsyncDisposable {
	/**
	 * Reads the next available bytes, at most `max` of them.
	 *
	 * A chunk larger than `max` is split and the rest is served by the next call, so no bytes
	 * are lost. The returned array is never reused. After the peer's clean end every call
	 * resolves `null`.
	 *
	 * Only one call may wait at a time: a call made while another has not settled rejects with
	 * a plain `Error`. After a {@link TimeoutError} the call has settled, and the in-flight
	 * read is kept, so bytes that arrive late reach the next call.
	 *
	 * @param max - Largest byte count to return; an integer of at least 1.
	 * @param timeoutMs - Optional deadline.
	 * @returns 1 to `max` bytes, or `null` at the peer's clean end of stream.
	 * @throws {RangeError} If `max` is below 1 or not an integer.
	 * @throws {TimeoutError} If `timeoutMs` elapses first.
	 * @throws {ConnectionError} If the stream errored, which is how a peer's reset arrives;
	 *   `cause` holds the stream's error. Bytes read before the error are still returned first.
	 */
	readSome(max: number, timeoutMs?: number): Promise<Uint8Array | null>;
	/**
	 * Writes bytes, waiting for the writer's `ready` first.
	 *
	 * @param chunk - Bytes to send; a string is encoded as UTF-8.
	 * @throws {ConnectionError} If the writable errored or is closed.
	 */
	write(chunk: Uint8Array | string): Promise<void>;
	/**
	 * The writer over the socket's writable side, for `desiredSize` and `ready`.
	 *
	 * Backpressure shows here: `desiredSize` reaches 0 when the peer stops reading, and `ready`
	 * stays pending until it resumes. Writing through it directly is allowed. Closing or
	 * releasing it is `closeWrite`'s job. The read side has no equivalent: inflow is controlled
	 * by not calling `readSome`.
	 */
	readonly writer: WritableStreamDefaultWriter<Uint8Array>;
	/**
	 * Closes the writable side only. The peer sees its end of stream, and reads here continue
	 * until the peer ends too. Safe to call more than once.
	 *
	 * @throws {ConnectionError} If the writable had already errored.
	 */
	closeWrite(): Promise<void>;
	/**
	 * Tears down both directions at once and drops queued bytes. What reaches the peer (an end
	 * or a TCP reset) is the runtime's choice, not a promise of this call.
	 *
	 * @param reason - Passed to the writable's abort and the readable's cancel.
	 */
	abort(reason?: unknown): Promise<void>;
	/** Closes the write side, cancels the read side and closes the underlying socket. */
	close(): Promise<void>;
	/** Resolves once the socket is fully closed. Never rejects. */
	readonly closed: Promise<void>;
}

/** Teardown hooks for {@link fromStreams}, for runtimes whose socket owns its own close. */
export interface FromStreamsOptions {
	/** Resolves when the underlying socket is closed; defaults to both streams closing. */
	closed?: Promise<unknown>;
	/**
	 * Closes the underlying socket; called once by `close` or `abort` after the streams. Without
	 * it, `close` waits for the writable to finish closing, and some runtimes (node's
	 * `Duplex.toWeb`) settle that only once the peer has ended too.
	 */
	close?: () => Promise<unknown> | unknown;
}

class StreamRawSocket implements RawSocket {
	readonly writer: WritableStreamDefaultWriter<Uint8Array>;
	readonly closed: Promise<void>;
	readonly #reader: ReadableStreamDefaultReader<Uint8Array>;
	readonly #closeHook?: () => Promise<unknown> | unknown;
	// the chunk being served in slices; #off marks how much of it has been consumed
	#chunk: Uint8Array | null = null;
	#off = 0;
	#ended = false;
	#failure: { error: unknown } | null = null;
	// single in-flight underlying read, kept across a timeout so late bytes are not lost
	#pending: Promise<void> | null = null;
	#busy = false;
	#writeClosed: Promise<void> | null = null;
	#closing: Promise<void> | null = null;
	#hooked: Promise<void> | null = null;

	constructor(
		readable: ReadableStream<Uint8Array>,
		writable: WritableStream<Uint8Array>,
		opts: FromStreamsOptions
	) {
		this.#reader = readable.getReader();
		this.writer = writable.getWriter();
		this.#closeHook = opts.close;
		this.closed = (
			opts.closed ?? Promise.allSettled([this.#reader.closed, this.writer.closed])
		).then(noop, noop);
	}

	// pulls one chunk into #chunk, or records the end or the failure; never rejects
	#pull(): Promise<void> {
		this.#pending ??= this.#reader.read().then(
			({ value, done }) => {
				this.#pending = null;
				if (done) this.#ended = true;
				else if (value.length) {
					this.#chunk = value;
					this.#off = 0;
				}
			},
			(error) => {
				this.#pending = null;
				this.#failure = { error };
			}
		);
		return this.#pending;
	}

	// buffers until a chunk, the end or a failure is present; takes nothing, so a timed-out
	// wait cannot consume bytes that arrive after it gave up
	async #fill(): Promise<void> {
		while (this.#chunk === null && !this.#ended && this.#failure === null) {
			await this.#pull();
		}
	}

	async readSome(max: number, timeoutMs?: number): Promise<Uint8Array | null> {
		if (!Number.isInteger(max) || max < 1) {
			throw new RangeError('readSome: max must be an integer >= 1');
		}
		if (this.#busy) throw new Error('readSome: another read is already waiting');
		this.#busy = true;
		try {
			await withTimeout(this.#fill(), timeoutMs, 'readSome');
		} finally {
			this.#busy = false;
		}
		const chunk = this.#chunk;
		if (chunk === null) {
			if (this.#failure) {
				throw new ConnectionError('the stream failed while reading', {
					cause: this.#failure.error
				});
			}
			return null;
		}
		const left = chunk.length - this.#off;
		if (left <= max) {
			this.#chunk = null;
			const out = this.#off === 0 ? chunk : chunk.slice(this.#off);
			this.#off = 0;
			return out;
		}
		const out = chunk.slice(this.#off, this.#off + max);
		this.#off += max;
		return out;
	}

	async write(chunk: Uint8Array | string): Promise<void> {
		const bytes = typeof chunk === 'string' ? encoder.encode(chunk) : chunk;
		try {
			await this.writer.ready;
			await this.writer.write(bytes);
		} catch (cause) {
			throw new ConnectionError('the stream failed while writing', { cause });
		}
	}

	closeWrite(): Promise<void> {
		this.#writeClosed ??= this.writer.close().catch((cause) => {
			throw new ConnectionError('the stream failed while closing the write side', { cause });
		});
		return this.#writeClosed;
	}

	#drop(): void {
		this.#chunk = null;
		this.#off = 0;
		this.#ended = true;
	}

	// runs the socket close hook once; a hook that throws or rejects is ignored
	#closeSocket(): Promise<void> {
		this.#hooked ??= (async () => this.#closeHook?.())().then(noop, noop);
		return this.#hooked;
	}

	async abort(reason?: unknown): Promise<void> {
		this.#drop();
		await Promise.allSettled([this.writer.abort(reason), this.#reader.cancel(reason)]);
		await this.#closeSocket();
	}

	close(): Promise<void> {
		this.#closing ??= (async () => {
			// some runtimes settle the writer's close only when the whole socket closes, so the
			// socket close below must not wait behind it
			const writeClosed = this.closeWrite().catch(noop);
			this.#drop();
			await this.#reader.cancel().catch(noop);
			await this.#closeSocket();
			await writeClosed;
		})();
		return this.#closing;
	}

	[Symbol.asyncDispose](): Promise<void> {
		return this.close();
	}
}

/**
 * Wraps any pair of web streams as a {@link RawSocket}.
 *
 * Locks both streams. Use it to run the same code over a node or bun socket (`Duplex.toWeb`),
 * an in-memory pipe in a test, or a runtime socket that {@link connectRaw} does not cover.
 *
 * @param readable - The byte stream to read from.
 * @param writable - The byte stream to write to.
 * @param opts - Teardown hooks for a runtime whose socket owns its own close.
 * @returns The raw socket.
 * @since 1.1.0
 * @example
 * ```typescript
 * import { fromStreams } from 'edgeport/core';
 * import net from 'node:net';
 * import { Duplex } from 'node:stream';
 *
 * const tcp = net.connect({ host: '127.0.0.1', port: 7000, allowHalfOpen: true });
 * const { readable, writable } = Duplex.toWeb(tcp);
 * const closed = new Promise((resolve) => tcp.once('close', resolve));
 * await using sock = fromStreams(readable, writable, { closed, close: () => tcp.destroy() });
 * const hello = await sock.readSome(64);
 * ```
 */
export function fromStreams(
	readable: ReadableStream<Uint8Array>,
	writable: WritableStream<Uint8Array>,
	opts: FromStreamsOptions = {}
): RawSocket {
	return new StreamRawSocket(readable, writable, opts);
}

/** Options for {@link connectRaw}. */
export interface ConnectRawOptions {
	/** Remote host to dial. */
	hostname: string;
	/** Remote TCP port. */
	port: number;
	/** `'off'` (default) is plaintext; `'on'` is TLS from the first byte. */
	tls?: 'off' | 'on';
	/** Connect deadline in milliseconds (default 15000); rejects with {@link TimeoutError}. */
	connectTimeoutMs?: number;
}

/**
 * {@link connectRaw} with a replaceable module loader.
 *
 * @internal
 */
export async function _connectRawWith(
	opts: ConnectRawOptions,
	load?: SocketsLoader
): Promise<RawSocket> {
	const socket = await _openRuntimeSocket(
		{
			hostname: opts.hostname,
			port: opts.port,
			secureTransport: opts.tls ?? 'off',
			allowHalfOpen: true,
			connectTimeoutMs: opts.connectTimeoutMs
		},
		load
	);
	return fromStreams(socket.readable, socket.writable, {
		closed: socket.closed,
		close: () => socket.close()
	});
}

/**
 * Opens a TCP connection and returns a {@link RawSocket}.
 *
 * The socket opens with `allowHalfOpen: true`, so `closeWrite` ends your side and the peer's
 * remaining bytes still arrive. It takes the same connect deadline and error mapping as
 * {@link connect}, and there is no `'starttls'` mode.
 *
 * @param opts - Connection options.
 * @returns The connected raw socket.
 * @throws {TimeoutError} If the connect deadline elapses.
 * @throws {ConnectionError} If the connection cannot be established or the runtime has no
 *   `cloudflare:sockets`; use {@link fromStreams} there.
 * @since 1.1.0
 * @example
 * ```typescript
 * import { connectRaw } from 'edgeport/core';
 *
 * await using sock = await connectRaw({ hostname: 'cache.example.org', port: 6379 });
 * await sock.write('PING\r\n');
 * await sock.closeWrite();
 * for (let bytes = await sock.readSome(4096); bytes; bytes = await sock.readSome(4096)) {
 *   console.log(bytes.length);
 * }
 * ```
 */
export function connectRaw(opts: ConnectRawOptions): Promise<RawSocket> {
	return _connectRawWith(opts);
}
