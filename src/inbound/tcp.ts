/**
 * @fileoverview The TCP half of the inbound path: hand a socket to a Durable Object, or pipe it
 * to an upstream.
 *
 * An inbound TCP `Socket` transfers over Workers RPC and service bindings, so the cheapest
 * route is to give it to an object's own `connect()` and let the object serve it. When the
 * Worker must stay in the path (a proxy), {@link pipe} copies both directions with
 * half-close and backpressure intact.
 *
 * @author Gregory Mitchell
 * @since 1.2.0
 */
import { ConnectionError } from '../core/errors.js';
import { _openRuntimeSocket, type SocketsLoader } from '../core/socket.js';
import { proxyHeader } from './proxy-protocol.js';
import type { FlowInfo, InboundHandler, InboundSocket } from './types.js';

/**
 * Anything with a readable and a writable side.
 *
 * @since 1.2.0
 */
export interface Duplex {
	/** The bytes arriving from the peer. */
	readonly readable: ReadableStream<Uint8Array>;
	/** The bytes going to the peer. */
	readonly writable: WritableStream<Uint8Array>;
}

/**
 * Copies bytes both ways between two sockets until both directions end.
 *
 * One side's end of stream closes the other side's writable and leaves the opposite direction
 * running, so a client that sends its request and half-closes still reads the whole reply. The
 * copy uses `pipeTo`, so a reader that stops reading stalls the writer behind it and nothing
 * piles up in memory. The first failure in either direction rejects at once. The other
 * direction is asked to abort, but workerd leaves an idle `pipeTo` pending on that request, so
 * close both sockets when this rejects, as {@link proxyTo} does.
 *
 * @param a - One end, usually the inbound socket.
 * @param b - The other end, usually an outbound socket opened with `allowHalfOpen: true`.
 * @throws {ConnectionError} If either direction failed; `cause` holds the first error.
 * @since 1.2.0
 * @example
 * ```typescript
 * import { pipe } from 'edgeport/inbound';
 * import { connect } from 'cloudflare:sockets';
 *
 * export default {
 * 	async connect(inbound: Socket) {
 * 		const upstream = connect('db.internal.example:5432', { allowHalfOpen: true });
 * 		await pipe(inbound, upstream);
 * 	}
 * };
 * ```
 */
export async function pipe(a: Duplex, b: Duplex): Promise<void> {
	const stop = new AbortController();
	let fail!: (error: ConnectionError) => void;
	const failed = new Promise<never>((_, reject) => (fail = reject));
	const copy = (from: Duplex, to: Duplex) =>
		from.readable.pipeTo(to.writable, { signal: stop.signal }).catch((cause) => {
			fail(new ConnectionError('the pipe failed', { cause }));
			stop.abort(cause);
		});
	await Promise.race([Promise.all([copy(a, b), copy(b, a)]), failed]);
}

/**
 * Builds a handler that gives each inbound TCP socket to a method on a Durable Object (or any
 * RPC target).
 *
 * The socket transfers over RPC, so the Worker is out of the data path once the object holds
 * it. The handler stays pending until the method returns, which keeps the invocation open for
 * as long as the object serves the connection. The method is an ordinary RPC method that takes
 * the socket and the {@link FlowInfo} (a method may ignore the second argument); a stub's own
 * `connect` is not one, because the runtime reads its argument as an address.
 *
 * @typeParam Env - The Worker's bindings.
 * @typeParam Ctx - The execution context type.
 * @param pick - Chooses the target for a connection, for example `env.ROOMS.getByName(...)`.
 * @param method - The RPC method that takes the socket (default `'accept'`).
 * @returns A handler for a {@link ConnectRoutes} table.
 * @since 1.2.0
 * @example
 * ```typescript
 * import { DurableObject } from 'cloudflare:workers';
 * import { createConnectRouter, handOff } from 'edgeport/inbound';
 *
 * export class World extends DurableObject {
 * 	async accept(socket: Socket) {
 * 		await socket.readable.pipeTo(socket.writable); // an echo server
 * 	}
 * }
 *
 * export default {
 * 	connect: createConnectRouter<Env>({
 * 		tcp: { 25565: handOff((flow, env) => env.WORLD.getByName('overworld')) }
 * 	})
 * };
 * ```
 */
export function handOff<Env = unknown, Ctx = unknown>(
	pick: (flow: FlowInfo, env: Env) => object,
	method = 'accept'
): InboundHandler<Env, Ctx> {
	return async (socket, flow, env) => {
		const target = pick(flow, env) as Record<string, (s: InboundSocket, f: FlowInfo) => unknown>;
		await target[method]!(socket, flow);
	};
}

/**
 * Where {@link proxyTo} connects.
 *
 * @since 1.2.0
 */
export interface ProxyTarget {
	/** Upstream host. */
	hostname: string;
	/** Upstream TCP port. */
	port: number;
	/** Connect deadline in milliseconds (default 15000). */
	connectTimeoutMs?: number;
	/**
	 * Write a PROXY protocol header (version 1 text or version 2 binary) before any client
	 * bytes, so a backend that is not a Worker sees the client's address.
	 */
	proxyProtocol?: 1 | 2;
}

/**
 * {@link proxyTo} with a replaceable `cloudflare:sockets` loader.
 *
 * @internal
 */
export function _proxyWith<Env = unknown, Ctx = unknown>(
	target: ProxyTarget | ((flow: FlowInfo, env: Env) => ProxyTarget),
	load?: SocketsLoader
): InboundHandler<Env, Ctx> {
	return async (socket, flow, env) => {
		const t = typeof target === 'function' ? target(flow, env) : target;
		const upstream = await _openRuntimeSocket(
			{
				hostname: t.hostname,
				port: t.port,
				secureTransport: 'off',
				allowHalfOpen: true,
				connectTimeoutMs: t.connectTimeoutMs
			},
			load
		);
		try {
			if (t.proxyProtocol) {
				const header = proxyHeader({
					version: t.proxyProtocol,
					client: flow.remoteAddress,
					server: flow.localAddress
				});
				const writer = upstream.writable.getWriter();
				await writer.write(header);
				writer.releaseLock();
			}
			await pipe(socket, upstream);
		} finally {
			await Promise.allSettled([upstream.close(), socket.close()]);
		}
	};
}

/**
 * Builds a handler that proxies each inbound TCP connection to an upstream host.
 *
 * The Worker stays in the path and bills for the connection's duration; prefer {@link handOff}
 * when an object can serve the connection itself. Outbound TCP to Cloudflare addresses is
 * refused by the platform, so the upstream cannot be the Worker's own Spectrum hostname.
 *
 * @typeParam Env - The Worker's bindings.
 * @typeParam Ctx - The execution context type.
 * @param target - The upstream, or a function that picks one per connection.
 * @returns A handler for a {@link ConnectRoutes} table.
 * @throws {ConnectionError} (from the handler) If the upstream cannot be reached or a direction fails.
 * @since 1.2.0
 * @example
 * ```typescript
 * import { createConnectRouter, proxyTo } from 'edgeport/inbound';
 *
 * export default {
 * 	connect: createConnectRouter({
 * 		tcp: { 5432: proxyTo({ hostname: 'db.internal.example', port: 5432 }) }
 * 	})
 * };
 * ```
 */
export function proxyTo<Env = unknown, Ctx = unknown>(
	target: ProxyTarget | ((flow: FlowInfo, env: Env) => ProxyTarget)
): InboundHandler<Env, Ctx> {
	return _proxyWith(target);
}
