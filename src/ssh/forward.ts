/**
 * @fileoverview The listening halves of SSH port forwarding: `-L` and `-D`.
 *
 * Spectrum hands a Worker each inbound TCP connection on a declared port. These handlers plug
 * into the `edgeport/inbound` router and carry each connection over an `SshSession`'s
 * `direct-tcpip` channel: a fixed target for `-L`, the client's choice through a SOCKS5
 * handshake for `-D`. The SSH session is the caller's to provide, so it can live in a Durable
 * Object that keeps it across connections.
 *
 * @author Gregory Mitchell
 * @since 1.2.0
 */
import { ProtocolError } from '../core/errors.js';
import {
	ByteTaker,
	_readSocksRequest,
	_requireControl,
	socksReply,
	type SocksAuthenticator
} from '../inbound/socks.js';
import { pipe, type Duplex } from '../inbound/tcp.js';
import type { FlowInfo, InboundHandler, InboundSocket } from '../inbound/types.js';
import type { SshChannelHandle } from './index.js';

/**
 * The part of an SSH session the forwarders use.
 *
 * @since 1.2.0
 */
export interface SshForwarder {
	/**
	 * Opens a `direct-tcpip` channel to `host:port` as seen from the SSH server.
	 *
	 * @param host - The target host.
	 * @param port - The target port.
	 * @returns The duplex channel.
	 */
	forwardOut(host: string, port: number): Promise<SshChannelHandle>;
}

/**
 * Options for {@link localForward} and {@link dynamicForward}.
 *
 * @typeParam Env - The Worker's bindings.
 * @since 1.2.0
 */
export interface SshForwardOptions<Env = unknown> {
	/**
	 * The session to forward over, or a function that returns one for each connection. A function
	 * lets a Durable Object keep one authenticated session open across connections.
	 */
	session: SshForwarder | ((flow: FlowInfo, env: Env) => SshForwarder | Promise<SshForwarder>);
}

/**
 * Options for {@link dynamicForward}. One of `authenticate`, `allow` or `open` is required.
 *
 * @typeParam Env - The Worker's bindings.
 * @since 1.2.0
 */
export interface DynamicForwardOptions<Env = unknown> extends SshForwardOptions<Env> {
	/**
	 * Checks a SOCKS5 username and password (RFC 1929) and requires a login. Without `allow`,
	 * anyone with a valid login reaches every destination the SSH server allows.
	 */
	authenticate?: SocksAuthenticator;
	/**
	 * Decides whether to forward to a destination, as seen from the SSH server. A refusal is
	 * answered with "connection not allowed by ruleset" and no channel is opened.
	 */
	allow?: (host: string, port: number, flow: FlowInfo, env: Env) => boolean | Promise<boolean>;
	/**
	 * Accepts a handler with neither `authenticate` nor `allow`, which is an open proxy into the
	 * SSH server's network. Without it that handler is refused at construction.
	 */
	open?: true;
}

function sessionOf<Env>(o: SshForwardOptions<Env>, flow: FlowInfo, env: Env) {
	return typeof o.session === 'function' ? o.session(flow, env) : o.session;
}

// wraps a channel as a duplex: writes feed stdin with flow control, closing sends EOF
function channelDuplex(ch: SshChannelHandle): Duplex {
	return {
		readable: ch.stdout,
		writable: new WritableStream<Uint8Array>({
			write: (chunk) => ch.write(chunk),
			close: () => ch.eof(),
			abort: () => ch.close()
		})
	};
}

async function bridge(socket: InboundSocket, ch: SshChannelHandle, first?: Uint8Array) {
	const toClient = socket;
	const fromClient: Duplex = first?.length
		? {
				writable: socket.writable,
				readable: prepend(first, socket.readable)
			}
		: socket;
	try {
		await pipe(fromClient, channelDuplex(ch));
	} finally {
		await Promise.allSettled([ch.close(), toClient.close()]);
	}
}

function prepend(first: Uint8Array, rest: ReadableStream<Uint8Array>): ReadableStream<Uint8Array> {
	const reader = rest.getReader();
	let sent = false;
	return new ReadableStream<Uint8Array>({
		async pull(ctl) {
			if (!sent) {
				sent = true;
				ctl.enqueue(first);
				return;
			}
			const { value, done } = await reader.read();
			if (done) ctl.close();
			else ctl.enqueue(value);
		},
		cancel: (reason) => reader.cancel(reason)
	});
}

/**
 * Builds a handler for `ssh -L`: each inbound connection is carried to `host:port` as seen from
 * the SSH server.
 *
 * @typeParam Env - The Worker's bindings.
 * @typeParam Ctx - The execution context type.
 * @param target - The destination the SSH server connects to.
 * @param opts - The session to forward over.
 * @returns A handler for a `createConnectRouter` TCP table.
 * @throws {ConnectionError} (from the handler) If the server refuses the forward; the inbound
 *   connection is closed.
 * @since 1.2.0
 * @example
 * ```typescript
 * import { createConnectRouter } from 'edgeport/inbound';
 * import { connect, localForward } from 'edgeport/ssh';
 *
 * export default {
 * 	connect: createConnectRouter<Env>({
 * 		tcp: {
 * 			15432: async (socket, flow, env, ctx) => {
 * 				// one session per connection; a Durable Object can pass a shared one instead
 * 				await using ssh = await connect({ hostname: 'bastion', username: 'u', password: env.PW });
 * 				await localForward({ host: '10.0.0.5', port: 5432 }, { session: ssh })(socket, flow, env, ctx);
 * 			}
 * 		}
 * 	})
 * };
 * ```
 */
export function localForward<Env = unknown, Ctx = unknown>(
	target: { host: string; port: number },
	opts: SshForwardOptions<Env>
): InboundHandler<Env, Ctx> {
	return async (socket, flow, env) => {
		const ch = await (await sessionOf(opts, flow, env)).forwardOut(target.host, target.port);
		await bridge(socket, ch);
	};
}

/**
 * Builds a handler for `ssh -D`: each inbound connection speaks SOCKS5 `CONNECT` and is carried
 * to the destination it names, as seen from the SSH server. The client must pass the control
 * the options name (`authenticate`, `allow`), or the handler is an open proxy (`open: true`).
 *
 * Domain names are passed to the server unresolved, as `curl --socks5-hostname` expects. An
 * unsupported command or address type is answered with the matching SOCKS error and the
 * connection is closed; a refused forward is answered with "host unreachable". A destination
 * `allow` refuses is answered with "connection not allowed by ruleset" before any channel opens.
 *
 * @typeParam Env - The Worker's bindings.
 * @typeParam Ctx - The execution context type.
 * @param opts - The session to forward over, and the control on who may use it.
 * @returns A handler for a `createConnectRouter` TCP table.
 * @throws {ProtocolError} If `authenticate`, `allow` and `open` are all unset.
 * @throws {ProtocolError} (from the handler) If the client's SOCKS request is malformed,
 *   unsupported or names a destination `allow` refused.
 * @throws {AuthError} (from the handler) If the client's username or password is wrong.
 * @since 1.2.0
 * @example
 * ```typescript
 * import { createConnectRouter } from 'edgeport/inbound';
 * import { connect, dynamicForward } from 'edgeport/ssh';
 *
 * export default {
 * 	connect: createConnectRouter<Env>({
 * 		tcp: {
 * 			1080: async (socket, flow, env, ctx) => {
 * 				await using ssh = await connect({ hostname: 'bastion', username: 'u', password: env.PW });
 * 				await dynamicForward({
 * 					session: ssh,
 * 					authenticate: (user, pass) => user === 'ops' && pass === env.SOCKS_PASSWORD
 * 				})(socket, flow, env, ctx);
 * 			}
 * 		}
 * 	})
 * };
 * ```
 */
export function dynamicForward<Env = unknown, Ctx = unknown>(
	opts: DynamicForwardOptions<Env>
): InboundHandler<Env, Ctx> {
	_requireControl(opts);
	return async (socket, flow, env) => {
		const reader = socket.readable.getReader();
		const writer = socket.writable.getWriter();
		const taker = new ByteTaker(reader);
		let ch: SshChannelHandle;
		try {
			const { host, port } = await _readSocksRequest(taker, writer, flow, opts.authenticate);
			if (opts.allow && !(await opts.allow(host, port, flow, env))) {
				await writer.write(socksReply(2));
				throw new ProtocolError(`the SOCKS destination ${host}:${port} is not allowed`, {
					protocol: 'socks'
				});
			}
			try {
				ch = await (await sessionOf(opts, flow, env)).forwardOut(host, port);
			} catch (error) {
				await writer.write(socksReply(4)).catch(() => {});
				throw error;
			}
			await writer.write(socksReply(0));
		} catch (error) {
			await socket.close().catch(() => {});
			throw error;
		}
		const first = taker.rest();
		reader.releaseLock();
		writer.releaseLock();
		await bridge(socket, ch, first);
	};
}
