/**
 * @fileoverview The UDP flow bridge: a Worker reads datagrams from the inbound flow and a
 * Durable Object serves them.
 *
 * A UDP `Socket` does not transfer over RPC, and Workers have no outbound UDP socket. So the
 * Worker stays the endpoint: it reads each datagram, passes the bytes and the flow's client
 * address to an object over RPC, and writes the object's replies on the inbound flow. A reply
 * can only go to a client whose flow is open, and a datagram over the platform's fragment
 * limit is refused with a typed error.
 *
 * @author Gregory Mitchell
 * @since 1.2.0
 */
import { ConnectionError, ProtocolError } from '../core/errors.js';
import type { PeerLimiter } from './limit.js';
import type { FlowInfo, InboundHandler, InboundSocket } from './types.js';

const noop = () => {};

/**
 * Largest datagram payload the edge forwards intact; larger packets are fragmented and dropped.
 *
 * @since 1.2.0
 */
export const MAX_DATAGRAM_BYTES = 1200;

/**
 * A reply datagram is larger than {@link MAX_DATAGRAM_BYTES}.
 *
 * @since 1.2.0
 * @example
 * ```typescript
 * try {
 * 	await reply(new Uint8Array(2000));
 * } catch (err) {
 * 	if (err instanceof UdpPayloadTooLargeError) console.log(err.size, err.limit); // 2000 1200
 * }
 * ```
 */
export class UdpPayloadTooLargeError extends ProtocolError {
	/** The refused payload's size in bytes. */
	readonly size: number;
	/** The limit it exceeded. */
	readonly limit: number;

	/**
	 * @param size - The payload size in bytes.
	 * @param limit - The limit in force (default {@link MAX_DATAGRAM_BYTES}).
	 */
	constructor(size: number, limit: number = MAX_DATAGRAM_BYTES) {
		super(`a ${size} byte datagram exceeds the ${limit} byte limit`, { protocol: 'udp' });
		this.size = size;
		this.limit = limit;
	}
}

/**
 * A reply was addressed to a client with no open flow.
 *
 * Either the client never sent a datagram, or its flow ended on the idle timeout. The reply was
 * not sent.
 *
 * @since 1.2.0
 * @example
 * ```typescript
 * try {
 * 	await flows.send('203.0.113.9:5555', reply);
 * } catch (err) {
 * 	if (err instanceof UdpNoFlowError) console.log('no flow for', err.remoteAddress);
 * }
 * ```
 */
export class UdpNoFlowError extends ConnectionError {
	/** The client address the reply was for. */
	readonly remoteAddress: string;

	/** @param remoteAddress - The client address with no open flow. */
	constructor(remoteAddress: string) {
		super(`no open UDP flow for ${remoteAddress}`, { protocol: 'udp' });
		this.remoteAddress = remoteAddress;
	}
}

function assertSize(payload: Uint8Array): void {
	if (payload.length > MAX_DATAGRAM_BYTES) throw new UdpPayloadTooLargeError(payload.length);
}

// local workerd hands UDP chunks over as Datagram objects and its writable takes only those;
// Spectrum hands plain Uint8Array
interface DatagramLike {
	readonly data: Uint8Array;
}

function payloadOf(chunk: unknown): Uint8Array {
	return chunk instanceof Uint8Array ? chunk : (chunk as DatagramLike).data;
}

// decided once per flow from the first chunk read; the Datagram class comes from that chunk
function wrapperFor(first: unknown): (payload: Uint8Array) => unknown {
	if (first instanceof Uint8Array) return (payload) => payload;
	const Datagram = (first as object).constructor as new (data: Uint8Array) => unknown;
	return (payload) => new Datagram(payload);
}

// replies travel as one byte stream over RPC, so each carries a 2-byte length to keep its edges
function frame(payload: Uint8Array): Uint8Array {
	const out = new Uint8Array(2 + payload.length);
	out[0] = payload.length >> 8;
	out[1] = payload.length & 0xff;
	out.set(payload, 2);
	return out;
}

async function* unframe(
	reader: ReadableStreamDefaultReader<Uint8Array>
): AsyncGenerator<Uint8Array> {
	let buf = new Uint8Array(0);
	for (;;) {
		while (buf.length >= 2) {
			const len = (buf[0]! << 8) | buf[1]!;
			if (buf.length < 2 + len) break;
			yield buf.slice(2, 2 + len);
			buf = buf.slice(2 + len);
		}
		const { value, done } = await reader.read();
		if (done) return;
		const next = new Uint8Array(buf.length + value.length);
		next.set(buf);
		next.set(value, buf.length);
		buf = next;
	}
}

/**
 * The open UDP flows an object can reply to, keyed by client address.
 *
 * Keep one in the Durable Object that implements {@link UdpTarget}. {@link UdpFlows.open}
 * returns the stream the Worker's bridge reads replies from; {@link UdpFlows.reply} sends a
 * datagram to a client at any time, not only in answer to one of its datagrams.
 *
 * The table lives in the object's memory, so a restart or eviction drops every flow. A reply
 * after that throws {@link UdpNoFlowError} until the client's next datagram opens its flow
 * again.
 *
 * @since 1.2.0
 * @example
 * ```typescript
 * import { DurableObject } from 'cloudflare:workers';
 * import { UdpFlows, type FlowInfo } from 'edgeport/inbound';
 *
 * export class Game extends DurableObject {
 * 	flows = new UdpFlows();
 * 	openFlow(flow: FlowInfo) {
 * 		return this.flows.open(flow.remoteAddress);
 * 	}
 * 	closeFlow(flow: FlowInfo) {
 * 		this.flows.close(flow.remoteAddress);
 * 	}
 * 	datagram(payload: Uint8Array, flow: FlowInfo) {
 * 		this.flows.reply(flow.remoteAddress, payload); // echo
 * 	}
 * }
 * ```
 */
export class UdpFlows {
	readonly #flows = new Map<string, ReadableStreamDefaultController<Uint8Array>>();

	/** How many flows are open. */
	get size(): number {
		return this.#flows.size;
	}

	/** Whether a flow is open for `remoteAddress`. */
	has(remoteAddress: string): boolean {
		return this.#flows.has(remoteAddress);
	}

	/**
	 * Opens the reply stream for a client. A flow already open for the same address is closed
	 * first, since the client's new flow supersedes it.
	 *
	 * @param remoteAddress - The client address from {@link FlowInfo.remoteAddress}.
	 * @returns The stream to return from the object's `openFlow` method.
	 */
	open(remoteAddress: string): ReadableStream<Uint8Array> {
		this.close(remoteAddress);
		let ctl!: ReadableStreamDefaultController<Uint8Array>;
		return new ReadableStream<Uint8Array>({
			start: (c) => {
				ctl = c;
				this.#flows.set(remoteAddress, c);
			},
			cancel: () => {
				if (this.#flows.get(remoteAddress) === ctl) this.#flows.delete(remoteAddress);
			}
		});
	}

	/**
	 * Sends one datagram to a client.
	 *
	 * @param remoteAddress - The client address.
	 * @param payload - The datagram, at most {@link MAX_DATAGRAM_BYTES} bytes.
	 * @throws {UdpPayloadTooLargeError} If the payload is over the limit.
	 * @throws {UdpNoFlowError} If the client has no open flow.
	 */
	reply(remoteAddress: string, payload: Uint8Array): void {
		assertSize(payload);
		const ctl = this.#flows.get(remoteAddress);
		if (!ctl) throw new UdpNoFlowError(remoteAddress);
		ctl.enqueue(frame(payload));
	}

	/** Ends a client's flow; its reply stream closes. Safe when no flow is open. */
	close(remoteAddress: string): void {
		const ctl = this.#flows.get(remoteAddress);
		if (!ctl) return;
		this.#flows.delete(remoteAddress);
		try {
			ctl.close();
		} catch {
			// already cancelled
		}
	}
}

/**
 * The object side of the bridge: the methods the Worker calls over RPC.
 *
 * @since 1.2.0
 */
export interface UdpTarget {
	/** Opens the reply stream for a flow; return `UdpFlows.open(flow.remoteAddress)`. */
	openFlow(flow: FlowInfo): ReadableStream<Uint8Array> | Promise<ReadableStream<Uint8Array>>;
	/** Receives one datagram from the flow's client. */
	datagram(payload: Uint8Array, flow: FlowInfo): void | Promise<void>;
	/** Called once when the flow ends; release anything held for it. */
	closeFlow?(flow: FlowInfo): void | Promise<void>;
}

/**
 * Builds the handler for a UDP port that serves each flow from a Durable Object.
 *
 * Per flow, the handler calls `openFlow` once, then `datagram` for each datagram in arrival
 * order, one call at a time, and writes every reply the object sends through
 * {@link UdpFlows.reply} on the inbound flow. The flow ends when the runtime closes it on the
 * idle timeout; the handler then cancels the reply stream and calls `closeFlow`.
 *
 * Spectrum hands the flow plain `Uint8Array` chunks; local `wrangler dev` hands `Datagram`
 * objects and its writable takes only those. The bridge reads either and writes the shape of
 * the flow's first chunk, so replies go out after the first datagram has arrived.
 *
 * @typeParam Env - The Worker's bindings.
 * @typeParam Ctx - The execution context type.
 * @param pick - Chooses the object for a flow, for example `env.GAME.getByName(...)`.
 * @returns A handler for a {@link ConnectRoutes} table.
 * @throws {ConnectionError} (from the handler) If writing a reply to the flow fails.
 * @since 1.2.0
 * @example
 * ```typescript
 * import { createConnectRouter, udpBridge } from 'edgeport/inbound';
 *
 * export default {
 * 	connect: createConnectRouter<Env>({
 * 		udp: { 9000: udpBridge((flow, env) => env.GAME.getByName('lobby')) }
 * 	})
 * };
 * ```
 */
export function udpBridge<Env = unknown, Ctx = unknown>(
	pick: (flow: FlowInfo, env: Env) => UdpTarget
): InboundHandler<Env, Ctx> {
	return async (socket, flow, env) => {
		const target = pick(flow, env);
		const replies = (await target.openFlow(flow)).getReader();
		const reader = socket.readable.getReader() as ReadableStreamDefaultReader<unknown>;
		const writer = socket.writable.getWriter() as WritableStreamDefaultWriter<unknown>;
		let failure: { error: unknown } | null = null;
		let pump: Promise<void> = Promise.resolve();
		try {
			let chunk = await reader.read();
			// replies wait for the first datagram, which fixes the shape the flow's writable takes
			if (!chunk.done) {
				const wrap = wrapperFor(chunk.value);
				pump = (async () => {
					try {
						for await (const reply of unframe(replies)) await writer.write(wrap(reply));
					} catch (error) {
						failure = { error };
						await reader.cancel(error).catch(noop);
					}
				})();
			}
			while (!chunk.done) {
				await target.datagram(payloadOf(chunk.value), flow);
				chunk = await reader.read();
			}
		} finally {
			await replies.cancel().catch(noop);
			await pump;
			await target.closeFlow?.(flow);
			writer.releaseLock();
			reader.releaseLock();
		}
		if (failure) {
			throw new ConnectionError('writing a reply to the UDP flow failed', {
				protocol: 'udp',
				cause: (failure as { error: unknown }).error
			});
		}
	};
}

/**
 * The object side of the return-value variant: replies come back from the datagram call.
 *
 * @internal
 */
export interface UdpReturnTarget {
	datagram(
		payload: Uint8Array,
		flow: FlowInfo
	): Uint8Array | Uint8Array[] | void | Promise<Uint8Array | Uint8Array[] | void>;
}

/**
 * The return-value variant of {@link udpBridge}: each datagram's RPC returns its replies.
 *
 * @internal
 */
export function _udpReturnBridge<Env = unknown, Ctx = unknown>(
	pick: (flow: FlowInfo, env: Env) => UdpReturnTarget
): InboundHandler<Env, Ctx> {
	return async (socket, flow, env) => {
		const target = pick(flow, env);
		await serveDatagrams(socket, flow, (payload) => target.datagram(payload, flow));
	};
}

/**
 * What a {@link udpResponder} function returns: the reply datagrams, or nothing to stay silent.
 *
 * @since 1.2.0
 */
export type UdpResponse = Uint8Array | Uint8Array[] | void | null | undefined;

/**
 * Options for {@link udpResponder}.
 *
 * @since 1.2.0
 */
export interface UdpResponderOptions {
	/** Drops a datagram from a client that is over its budget, without a reply. */
	limiter?: PeerLimiter;
}

// reads each datagram, calls respond, and writes what it returns on the flow
async function serveDatagrams(
	socket: InboundSocket,
	flow: FlowInfo,
	respond: (payload: Uint8Array) => UdpResponse | Promise<UdpResponse>,
	limiter?: PeerLimiter
): Promise<void> {
	const reader = socket.readable.getReader() as ReadableStreamDefaultReader<unknown>;
	const writer = socket.writable.getWriter() as WritableStreamDefaultWriter<unknown>;
	let wrap: ((payload: Uint8Array) => unknown) | undefined;
	try {
		for (;;) {
			const { value, done } = await reader.read();
			if (done) break;
			wrap ??= wrapperFor(value);
			if (limiter && !limiter.allow(flow.remoteAddress)) continue;
			const out = await respond(payloadOf(value));
			if (!out) continue;
			for (const reply of Array.isArray(out) ? out : [out]) {
				assertSize(reply);
				await writer.write(wrap(reply));
			}
		}
	} finally {
		writer.releaseLock();
		reader.releaseLock();
	}
}

/**
 * Builds the handler for a request-reply UDP service that needs no Durable Object.
 *
 * Each datagram goes to `respond`, and the datagram or datagrams it returns are written back on
 * the flow. Use it for stateless servers (NTP, STUN, DNS, syslog), where the reply depends only
 * on the request. The handler stays in the Worker, so the whole exchange is one invocation per
 * flow. A reply over {@link MAX_DATAGRAM_BYTES} throws {@link UdpPayloadTooLargeError}, which
 * ends the flow; a server that can build long answers should truncate them first.
 *
 * @typeParam Env - The Worker's bindings.
 * @typeParam Ctx - The execution context type.
 * @param respond - Maps a request datagram to its reply, replies or `undefined` for none.
 * @param opts - An optional per-peer limiter that drops datagrams over budget.
 * @returns A handler for a {@link ConnectRoutes} table.
 * @throws {UdpPayloadTooLargeError} (from the handler) If a reply is over the limit.
 * @since 1.2.0
 * @example
 * ```typescript
 * import { createConnectRouter, udpResponder } from 'edgeport/inbound';
 *
 * export default {
 * 	connect: createConnectRouter({
 * 		udp: { 7: udpResponder((payload) => payload) } // an echo server
 * 	})
 * };
 * ```
 */
export function udpResponder<Env = unknown, Ctx = unknown>(
	respond: (payload: Uint8Array, flow: FlowInfo, env: Env) => UdpResponse | Promise<UdpResponse>,
	opts: UdpResponderOptions = {}
): InboundHandler<Env, Ctx> {
	return (socket, flow, env) =>
		serveDatagrams(socket, flow, (payload) => respond(payload, flow, env), opts.limiter);
}
