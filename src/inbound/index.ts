/**
 * @fileoverview The inbound half of edgeport: serve TCP connections and UDP flows that
 * Cloudflare Spectrum forwards to a Worker.
 *
 * Spectrum calls a Worker's `connect(socket, env, ctx)` handler once per TCP connection and once
 * per UDP flow. {@link createConnectRouter} dispatches by protocol and port, {@link handOff}
 * gives a TCP socket to a Durable Object, {@link proxyTo} and {@link pipe} proxy it with
 * half-close and backpressure, and {@link udpBridge} serves a UDP flow from a Durable Object.
 * Nothing here imports `cloudflare:sockets` except through the core transport, and only when a
 * proxy opens its upstream.
 *
 * @author Gregory Mitchell
 * @since 1.2.0
 * @example
 * ```typescript
 * import { createConnectRouter, handOff, udpBridge } from 'edgeport/inbound';
 *
 * export default {
 * 	connect: createConnectRouter<Env>({
 * 		tcp: { 7000: handOff((flow, env) => env.ROOMS.getByName('lobby')) },
 * 		udp: { 9000: udpBridge((flow, env) => env.ROOMS.getByName('lobby')) }
 * 	})
 * };
 * ```
 */
export * from './limit.js';
export * from './proxy-protocol.js';
export * from './router.js';
export * from './socks.js';
export * from './tcp.js';
export * from './types.js';
export * from './udp.js';
