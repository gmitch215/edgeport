/**
 * @fileoverview The private core transport: the only module in edgeport that imports
 * `cloudflare:sockets`, and it imports it lazily.
 *
 * Every protocol is built on {@link connect}, {@link CoreSocket}, and the framing layer,
 * and none of them touch the runtime socket API directly. Keeping this the single
 * chokepoint is the central maintainability invariant of the library: the surface that
 * depends on the Workers runtime is one small file. The module loads on the first connect,
 * so every edgeport subpath imports under node and bun.
 *
 * @author Gregory Mitchell
 * @since 1.0.0
 */
import { ConnectionError, TimeoutError } from './errors.js';
import {
	StreamFramedReader,
	StreamFramedWriter,
	type FramedReader,
	type FramedWriter
} from './framing.js';

const DEFAULT_CONNECT_TIMEOUT_MS = 15_000;

/** Options for {@link connect}. */
export interface ConnectOptions {
	/** Remote host to dial. */
	hostname: string;
	/** Remote TCP port. */
	port: number;
	/**
	 * Transport security mode:
	 * - `'off'` (default): plaintext.
	 * - `'on'`: TLS from the first byte (implicit TLS, e.g. SMTPS/IMAPS/POP3S).
	 * - `'starttls'`: plaintext that can later be upgraded via {@link CoreSocket.startTls}.
	 */
	tls?: 'off' | 'on' | 'starttls';
	/** Keep the writable side open after the peer half-closes. */
	allowHalfOpen?: boolean;
	/** Connect deadline in milliseconds (default 15000); rejects with {@link TimeoutError}. */
	connectTimeoutMs?: number;
}

/** Options for {@link CoreSocket.startTls}. */
export interface TlsUpgradeOptions {
	/** Hostname to validate the server certificate against. */
	expectedServerHostname?: string;
}

/**
 * A connected transport with buffered framed I/O.
 *
 * Obtain one from {@link connect}. It is an `AsyncDisposable`, so it can be scoped with
 * `await using`.
 *
 * @since 1.0.0
 */
export interface CoreSocket extends AsyncDisposable {
	/** Buffered reader over the socket's readable side. */
	readonly reader: FramedReader;
	/** Line-capable writer over the socket's writable side. */
	readonly writer: FramedWriter;
	/**
	 * Upgrades a `'starttls'` connection to TLS.
	 *
	 * Returns a brand-new {@link CoreSocket}; the original is dead afterwards and its
	 * reader/writer must not be used. Re-acquire them from the returned socket. Only valid
	 * when this socket was opened with `tls: 'starttls'`.
	 *
	 * @param opts - TLS options such as the expected server hostname.
	 * @returns The upgraded socket.
	 */
	startTls(opts?: TlsUpgradeOptions): CoreSocket;
	/** Resolves when the socket is fully closed. */
	readonly closed: Promise<void>;
	/** Closes the socket. */
	close(): Promise<void>;
}

/**
 * The structural shape of a `cloudflare:sockets` Socket that edgeport relies on (typed loosely
 * because the runtime types expose readable/writable as `unknown`).
 *
 * @internal
 */
export interface RuntimeSocket {
	readable: ReadableStream<Uint8Array>;
	writable: WritableStream<Uint8Array>;
	opened: Promise<unknown>;
	closed: Promise<void>;
	close(): Promise<void>;
	startTls(options: TlsUpgradeOptions): RuntimeSocket;
}

class CoreSocketImpl implements CoreSocket {
	readonly reader: StreamFramedReader;
	readonly writer: StreamFramedWriter;
	readonly #socket: RuntimeSocket;
	readonly #starttls: boolean;

	constructor(socket: RuntimeSocket, starttls: boolean) {
		this.#socket = socket;
		this.#starttls = starttls;
		this.reader = new StreamFramedReader(socket.readable);
		this.writer = new StreamFramedWriter(socket.writable);
	}

	get closed(): Promise<void> {
		return this.#socket.closed;
	}

	startTls(opts: TlsUpgradeOptions = {}): CoreSocket {
		if (!this.#starttls) {
			throw new ConnectionError("startTls requires the socket to be opened with tls: 'starttls'");
		}
		// the old socket is closed by startTls; drop our stream locks before upgrading
		this.reader.release();
		this.writer.release();
		const upgraded = this.#socket.startTls(opts);
		// the upgraded socket is already TLS; it cannot be upgraded again
		return new CoreSocketImpl(upgraded, false);
	}

	async close(): Promise<void> {
		try {
			await this.#socket.close();
		} catch {
			// already closed by the peer or a prior call
		}
	}

	[Symbol.asyncDispose](): Promise<void> {
		return this.close();
	}
}

/**
 * The shape of the `cloudflare:sockets` module that edgeport uses.
 *
 * @internal
 */
export interface SocketsModule {
	connect(address: { hostname: string; port: number }, options: unknown): unknown;
}

/**
 * Loads the `cloudflare:sockets` module. A test passes its own loader to drive the branch for a
 * runtime without the module.
 *
 * @internal
 */
export type SocketsLoader = () => Promise<SocketsModule>;

const loadSockets: SocketsLoader = () => import('cloudflare:sockets');

/**
 * Opens a runtime socket and races its `opened` promise against the connect deadline.
 *
 * Shared by {@link connect} and `connectRaw`. The module is imported on the first call, so
 * importing edgeport never touches `cloudflare:sockets`.
 *
 * @internal
 */
export async function _openRuntimeSocket(
	opts: {
		hostname: string;
		port: number;
		secureTransport: 'off' | 'on' | 'starttls';
		allowHalfOpen: boolean;
		connectTimeoutMs?: number;
	},
	load: SocketsLoader = loadSockets
): Promise<RuntimeSocket> {
	const { hostname, port } = opts;
	let sockets: SocketsModule;
	try {
		sockets = await load();
	} catch (cause) {
		throw new ConnectionError(
			`connecting needs the cloudflare:sockets module, which this runtime does not provide; ` +
				`use fromStreams from edgeport/core to wrap streams from another runtime`,
			{ cause }
		);
	}

	let socket: RuntimeSocket;
	try {
		socket = sockets.connect(
			{ hostname, port },
			{ secureTransport: opts.secureTransport, allowHalfOpen: opts.allowHalfOpen }
		) as RuntimeSocket;
	} catch (cause) {
		throw new ConnectionError(`failed to connect to ${hostname}:${port}`, { cause });
	}

	const timeoutMs = opts.connectTimeoutMs ?? DEFAULT_CONNECT_TIMEOUT_MS;
	let timer: ReturnType<typeof setTimeout> | undefined;
	try {
		const deadline = new Promise<never>((_, reject) => {
			timer = setTimeout(
				() => reject(new TimeoutError(`connect to ${hostname}:${port} timed out`)),
				timeoutMs
			);
		});
		await Promise.race([socket.opened, deadline]);
	} catch (err) {
		await socket.close().catch(() => {});
		if (err instanceof TimeoutError) throw err;
		throw new ConnectionError(`failed to open ${hostname}:${port}`, { cause: err });
	} finally {
		clearTimeout(timer);
	}
	return socket;
}

/**
 * {@link connect} with a replaceable module loader.
 *
 * @internal
 */
export async function _connectWith(
	opts: ConnectOptions,
	load?: SocketsLoader
): Promise<CoreSocket> {
	const secureTransport = opts.tls ?? 'off';
	const socket = await _openRuntimeSocket(
		{
			hostname: opts.hostname,
			port: opts.port,
			secureTransport,
			allowHalfOpen: opts.allowHalfOpen ?? false,
			connectTimeoutMs: opts.connectTimeoutMs
		},
		load
	);
	return new CoreSocketImpl(socket, secureTransport === 'starttls');
}

/**
 * Opens a TCP connection (optionally TLS) and returns a buffered {@link CoreSocket}.
 *
 * Resolves once the underlying socket reports it is open, or rejects with
 * {@link TimeoutError} if the connect deadline elapses and {@link ConnectionError} for any
 * other failure. The `cloudflare:sockets` module loads on the first call, so a runtime
 * without it (node, bun) can import edgeport and rejects here with a {@link ConnectionError}
 * that names the module.
 *
 * @param opts - Connection options.
 * @returns The connected socket.
 * @throws {TimeoutError} If the connect deadline elapses.
 * @throws {ConnectionError} If the connection cannot be established or the runtime has no
 *   `cloudflare:sockets`.
 * @since 1.0.0
 */
export function connect(opts: ConnectOptions): Promise<CoreSocket> {
	return _connectWith(opts);
}
