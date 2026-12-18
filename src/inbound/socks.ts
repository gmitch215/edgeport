/**
 * @fileoverview A SOCKS5 CONNECT server for an inbound TCP port, and the handshake reader the
 * SSH `-D` listener shares.
 *
 * @author Gregory Mitchell
 * @since 1.2.0
 */
import { AuthError, ConnectionError, ProtocolError } from '../core/errors.js';
import { _openRuntimeSocket, type SocketsLoader } from '../core/socket.js';
import { pipe, type Duplex } from './tcp.js';
import type { FlowInfo, InboundHandler } from './types.js';

const noop = () => {};

/**
 * Reads exact byte counts from a stream and keeps what it read past them.
 *
 * @internal
 */
export class ByteTaker {
	#buf = new Uint8Array(0);

	/** @param reader - The reader to take bytes from. */
	constructor(readonly reader: ReadableStreamDefaultReader<Uint8Array>) {}

	/** Returns the next `n` bytes, reading as needed. */
	async take(n: number): Promise<Uint8Array> {
		while (this.#buf.length < n) {
			const { value, done } = await this.reader.read();
			if (done) throw new ConnectionError('the client closed during the SOCKS handshake');
			const next = new Uint8Array(this.#buf.length + value.length);
			next.set(this.#buf);
			next.set(value, this.#buf.length);
			this.#buf = next;
		}
		const out = this.#buf.slice(0, n);
		this.#buf = this.#buf.slice(n);
		return out;
	}

	/** Returns the bytes read but not yet taken. */
	rest(): Uint8Array {
		const out = this.#buf;
		this.#buf = new Uint8Array(0);
		return out;
	}
}

/**
 * The username and password check for RFC 1929 authentication.
 *
 * @since 1.2.0
 */
export type SocksAuthenticator = (
	username: string,
	password: string,
	flow: FlowInfo
) => boolean | Promise<boolean>;

/**
 * A SOCKS5 reply with no bound address (`0.0.0.0:0`), which clients accept for CONNECT.
 *
 * @since 1.2.0
 */
export const socksReply = (code: number) => new Uint8Array([5, code, 0, 1, 0, 0, 0, 0, 0, 0]);

/**
 * Refuses a SOCKS5 handler built with no control, which would proxy for any client that reaches
 * its port.
 *
 * @internal
 */
export function _requireControl(opts: { authenticate?: unknown; allow?: unknown; open?: true }) {
	if (!opts.authenticate && !opts.allow && !opts.open)
		throw new ProtocolError(
			'a SOCKS5 handler needs authenticate, allow or open: true; without one it is an open proxy',
			{ protocol: 'socks' }
		);
}

const decoder = new TextDecoder();

/**
 * Reads a SOCKS5 greeting and CONNECT request (RFC 1928), answering the greeting and any error.
 *
 * @internal
 */
export async function _readSocksRequest(
	taker: ByteTaker,
	writer: WritableStreamDefaultWriter<Uint8Array>,
	flow: FlowInfo,
	authenticate?: SocksAuthenticator
): Promise<{ host: string; port: number }> {
	const fail = (message: string) => new ProtocolError(message, { protocol: 'socks' });
	const [ver, nmethods] = await taker.take(2);
	if (ver !== 5) throw fail(`SOCKS version ${ver} is not supported`);
	const methods = await taker.take(nmethods!);
	const method = authenticate ? 2 : 0;
	if (!methods.includes(method)) {
		await writer.write(new Uint8Array([5, 0xff]));
		throw fail(
			authenticate
				? 'the SOCKS client offered no username and password method'
				: 'the SOCKS client offered no unauthenticated method'
		);
	}
	await writer.write(new Uint8Array([5, method]));
	if (authenticate) {
		const [sub, ulen] = await taker.take(2);
		if (sub !== 1) throw fail(`SOCKS authentication version ${sub} is not supported`);
		const username = decoder.decode(await taker.take(ulen!));
		const password = decoder.decode(await taker.take((await taker.take(1))[0]!));
		if (!(await authenticate(username, password, flow))) {
			await writer.write(new Uint8Array([1, 1]));
			throw new AuthError('the SOCKS client failed username and password authentication', {
				protocol: 'socks'
			});
		}
		await writer.write(new Uint8Array([1, 0]));
	}
	const [, cmd, , atyp] = await taker.take(4);
	let host: string;
	if (atyp === 1) host = [...(await taker.take(4))].join('.');
	else if (atyp === 3) host = decoder.decode(await taker.take((await taker.take(1))[0]!));
	else if (atyp === 4) {
		const b = await taker.take(16);
		host = Array.from({ length: 8 }, (_, i) =>
			((b[2 * i]! << 8) | b[2 * i + 1]!).toString(16)
		).join(':');
	} else {
		await writer.write(socksReply(8));
		throw fail(`SOCKS address type ${atyp} is not supported`);
	}
	const p = await taker.take(2);
	const port = (p[0]! << 8) | p[1]!;
	if (cmd !== 1) {
		await writer.write(socksReply(7));
		throw fail(`SOCKS command ${cmd} is not supported; only CONNECT is`);
	}
	return { host, port };
}

/**
 * Options for {@link socks5Server}.
 *
 * @since 1.2.0
 */
export interface Socks5ServerOptions<Env = unknown> {
	/**
	 * Checks a username and password (RFC 1929) and requires a login. Without `allow`, anyone with
	 * a valid login reaches every destination the platform allows.
	 */
	authenticate?: SocksAuthenticator;
	/**
	 * Decides whether to connect to a destination. A refusal is answered with "connection not
	 * allowed by ruleset". Without it every destination the platform allows is reachable.
	 */
	allow?: (host: string, port: number, flow: FlowInfo, env: Env) => boolean | Promise<boolean>;
	/**
	 * Accepts a handler with neither `authenticate` nor `allow`, which is an open proxy: any client
	 * that reaches the port can dial any destination the platform allows. Without it that handler
	 * is refused at construction.
	 */
	open?: true;
	/** Outbound connect deadline in milliseconds (default 15000). */
	connectTimeoutMs?: number;
}

/**
 * {@link socks5Server} with a replaceable `cloudflare:sockets` loader.
 *
 * @internal
 */
export function _socks5With<Env = unknown, Ctx = unknown>(
	opts: Socks5ServerOptions<Env>,
	load?: SocketsLoader
): InboundHandler<Env, Ctx> {
	return async (socket, flow, env) => {
		const reader = socket.readable.getReader();
		const writer = socket.writable.getWriter();
		const taker = new ByteTaker(reader);
		let upstream: Duplex & { close(): Promise<void> };
		try {
			const { host, port } = await _readSocksRequest(taker, writer, flow, opts.authenticate);
			if (opts.allow && !(await opts.allow(host, port, flow, env))) {
				await writer.write(socksReply(2));
				throw new ProtocolError(`the SOCKS destination ${host}:${port} is not allowed`, {
					protocol: 'socks'
				});
			}
			try {
				upstream = await _openRuntimeSocket(
					{
						hostname: host,
						port,
						secureTransport: 'off',
						allowHalfOpen: true,
						connectTimeoutMs: opts.connectTimeoutMs
					},
					load
				);
			} catch (error) {
				await writer.write(socksReply(4)).catch(noop);
				throw error;
			}
			await writer.write(socksReply(0));
		} catch (error) {
			await socket.close().catch(noop);
			throw error;
		}
		const first = taker.rest();
		reader.releaseLock();
		writer.releaseLock();
		try {
			if (first.length) {
				const up = upstream.writable.getWriter();
				await up.write(first);
				up.releaseLock();
			}
			await pipe(socket, upstream);
		} finally {
			await Promise.allSettled([upstream.close(), socket.close()]);
		}
	};
}

/**
 * Builds a handler that serves SOCKS5 `CONNECT` on an inbound TCP port and dials each
 * destination with a Workers outbound socket.
 *
 * Domain names resolve on the Workers side. `BIND` and `UDP ASSOCIATE` are refused with
 * "command not supported", since Workers have no outbound UDP and no listening socket on the
 * client's behalf. Outbound TCP to Cloudflare addresses is refused by the platform, so a client
 * cannot loop back through the proxy. A destination that cannot be reached is answered with
 * "host unreachable".
 *
 * @typeParam Env - The Worker's bindings.
 * @typeParam Ctx - The execution context type.
 * @param opts - Authentication, a destination filter, or `open: true`; one of them is required.
 * @returns A handler for a {@link ConnectRoutes} TCP table.
 * @throws {ProtocolError} If `authenticate`, `allow` and `open` are all unset.
 * @throws {ProtocolError} (from the handler) If the client's request is malformed, unsupported
 *   or names a destination `allow` refused.
 * @throws {AuthError} (from the handler) If the client's username or password is wrong.
 * @since 1.2.0
 * @example
 * ```typescript
 * import { createConnectRouter, socks5Server } from 'edgeport/inbound';
 *
 * export default {
 * 	connect: createConnectRouter<Env>({
 * 		tcp: {
 * 			1080: socks5Server({
 * 				authenticate: (user, pass, flow) => user === 'ops' && pass === 'secret',
 * 				allow: (host, port) => port === 443
 * 			})
 * 		}
 * 	})
 * };
 * ```
 */
export function socks5Server<Env = unknown, Ctx = unknown>(
	opts: Socks5ServerOptions<Env> = {}
): InboundHandler<Env, Ctx> {
	_requireControl(opts);
	return _socks5With(opts);
}
