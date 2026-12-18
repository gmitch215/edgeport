/**
 * @fileoverview The `connect()` router: one handler per port and protocol.
 *
 * Spectrum calls a Worker's `connect(socket, env, ctx)` once per TCP connection and once per UDP
 * flow, whatever port the client used. The router reads the edge port from `localAddress` and
 * dispatches to the handler declared for that protocol and port.
 *
 * @author Gregory Mitchell
 * @since 1.2.0
 */
import { splitAddress, type FlowInfo, type InboundHandler, type InboundSocket } from './types.js';

const noop = () => {};

/**
 * The handlers a Worker serves, keyed by edge port.
 *
 * @typeParam Env - The Worker's bindings.
 * @typeParam Ctx - The execution context type.
 * @since 1.2.0
 */
export interface ConnectRoutes<Env = unknown, Ctx = unknown> {
	/** One handler per TCP port. */
	tcp?: Record<number, InboundHandler<Env, Ctx>>;
	/** One handler per UDP port. */
	udp?: Record<number, InboundHandler<Env, Ctx>>;
}

/**
 * Builds the function to export as a Worker's `connect` handler.
 *
 * A connection to a port with no handler is closed without a reply, and so is a socket whose
 * `localAddress` carries no port. A handler that throws rejects the invocation, which the
 * runtime logs and which closes the socket.
 *
 * @typeParam Env - The Worker's bindings.
 * @typeParam Ctx - The execution context type.
 * @param routes - Handlers by protocol and port.
 * @returns A `connect(socket, env, ctx)` handler.
 * @since 1.2.0
 * @example
 * ```typescript
 * import { createConnectRouter, handOff, proxyTo } from 'edgeport/inbound';
 *
 * export default {
 * 	connect: createConnectRouter<Env>({
 * 		tcp: {
 * 			7000: handOff((flow, env) => env.ROOMS.getByName('lobby'), 'accept'),
 * 			7001: proxyTo({ hostname: 'db.internal.example', port: 5432 })
 * 		}
 * 	})
 * };
 * ```
 */
export function createConnectRouter<Env = unknown, Ctx = unknown>(
	routes: ConnectRoutes<Env, Ctx>
): (socket: InboundSocket, env: Env, ctx: Ctx) => Promise<void> {
	return async (socket, env, ctx) => {
		const info = await socket.opened.catch(() => undefined);
		const local = splitAddress(info?.localAddress);
		const table = socket.protocol === 'udp' ? routes.udp : routes.tcp;
		const handler =
			local && Object.hasOwn(table ?? {}, local.port) ? table![local.port] : undefined;
		if (!local || !handler) {
			await socket.close().catch(noop);
			return;
		}
		const flow: FlowInfo = {
			protocol: socket.protocol,
			port: local.port,
			localAddress: info!.localAddress!,
			remoteAddress: info!.remoteAddress ?? ''
		};
		await handler(socket, flow, env, ctx);
	};
}
