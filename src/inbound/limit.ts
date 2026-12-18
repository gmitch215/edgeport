/**
 * @fileoverview Per-peer rate limits for inbound services.
 *
 * Spectrum filters by IP, country or ASN but has no per-client rate limit, so a public UDP or
 * TCP service has to count its own callers. {@link PeerLimiter} counts hits per client address in
 * a fixed window and keeps a bounded table, so it can live in a Durable Object (one table for
 * every Worker invocation that asks it) or in a Worker's module scope (one table per isolate).
 *
 * @author Gregory Mitchell
 * @since 1.2.0
 */
import type { InboundHandler } from './types.js';
import { splitAddress } from './types.js';

const noop = () => {};

/**
 * Options for {@link PeerLimiter}.
 *
 * @since 1.2.0
 */
export interface PeerLimiterOptions {
	/** Hits allowed per peer in one window. */
	limit: number;
	/** Window length in milliseconds. */
	windowMs: number;
	/** Most peers tracked at once; the oldest entry is dropped first (default 10,000). */
	maxPeers?: number;
	/** Clock in milliseconds, for tests (default `Date.now`). */
	now?: () => number;
}

/**
 * Returns the host part of a `host:port` client address, which is what a limit keys on: a
 * client's source port changes per flow, its address does not.
 *
 * @param remoteAddress - `FlowInfo.remoteAddress`.
 * @returns The host, the input itself when it has no port, or the empty string for none.
 * @since 1.2.0
 * @example
 * ```typescript
 * peerHost('203.0.113.9:5555'); // '203.0.113.9'
 * ```
 */
export function peerHost(remoteAddress: string): string {
	return splitAddress(remoteAddress)?.host ?? remoteAddress;
}

/**
 * A fixed-window hit counter per client address.
 *
 * Keep one in the Durable Object that fronts a public service and call {@link PeerLimiter.allow}
 * from an RPC method, or keep one in module scope for a per-isolate count. The table lives in
 * memory, so an eviction resets every count; that errs toward admitting traffic. Peers with no
 * address (a platform that reports none) share the empty-string key and one budget.
 *
 * @since 1.2.0
 * @example
 * ```typescript
 * import { DurableObject } from 'cloudflare:workers';
 * import { PeerLimiter } from 'edgeport/inbound';
 *
 * export class Front extends DurableObject {
 * 	limiter = new PeerLimiter({ limit: 20, windowMs: 1000 });
 * 	allow(remoteAddress: string) {
 * 		return this.limiter.allow(remoteAddress);
 * 	}
 * }
 * ```
 */
export class PeerLimiter {
	readonly #limit: number;
	readonly #windowMs: number;
	readonly #maxPeers: number;
	readonly #now: () => number;
	readonly #peers = new Map<string, { start: number; hits: number }>();

	/** @param opts - The budget and the window. */
	constructor(opts: PeerLimiterOptions) {
		this.#limit = opts.limit;
		this.#windowMs = opts.windowMs;
		this.#maxPeers = opts.maxPeers ?? 10_000;
		this.#now = opts.now ?? Date.now;
	}

	/** How many peers the table holds. */
	get size(): number {
		return this.#peers.size;
	}

	/**
	 * Counts one hit for a client.
	 *
	 * @param remoteAddress - The client address, with or without its port.
	 * @returns `true` while the client is within its budget for the current window.
	 */
	allow(remoteAddress: string): boolean {
		const key = peerHost(remoteAddress);
		const now = this.#now();
		let entry = this.#peers.get(key);
		if (!entry || now - entry.start >= this.#windowMs) {
			this.#peers.delete(key);
			if (this.#peers.size >= this.#maxPeers) this.#peers.delete(this.#peers.keys().next().value!);
			entry = { start: now, hits: 0 };
			this.#peers.set(key, entry);
		}
		entry.hits++;
		return entry.hits <= this.#limit;
	}

	/** Forgets one client, or every client when called with no argument. */
	reset(remoteAddress?: string): void {
		if (remoteAddress === undefined) this.#peers.clear();
		else this.#peers.delete(peerHost(remoteAddress));
	}
}

/**
 * Wraps a handler so a client over its budget is closed before the handler sees it.
 *
 * The hit counts when the connection or flow opens. For a per-datagram budget on UDP, pass the
 * limiter to `udpResponder` instead.
 *
 * @typeParam Env - The Worker's bindings.
 * @typeParam Ctx - The execution context type.
 * @param limiter - The table to count in.
 * @param handler - The handler to protect.
 * @returns A handler for a `createConnectRouter` table.
 * @since 1.2.0
 * @example
 * ```typescript
 * import { createConnectRouter, limitPeers, PeerLimiter, proxyTo } from 'edgeport/inbound';
 *
 * const limiter = new PeerLimiter({ limit: 10, windowMs: 60_000 });
 * export default {
 * 	connect: createConnectRouter({
 * 		tcp: { 5432: limitPeers(limiter, proxyTo({ hostname: 'db.internal', port: 5432 })) }
 * 	})
 * };
 * ```
 */
export function limitPeers<Env = unknown, Ctx = unknown>(
	limiter: PeerLimiter,
	handler: InboundHandler<Env, Ctx>
): InboundHandler<Env, Ctx> {
	return async (socket, flow, env, ctx) => {
		if (!limiter.allow(flow.remoteAddress)) {
			await socket.close().catch(noop);
			return;
		}
		await handler(socket, flow, env, ctx);
	};
}
