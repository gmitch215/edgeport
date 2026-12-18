/**
 * @fileoverview Shared types for the inbound half: the socket a `connect()` handler receives,
 * the facts about one connection or flow, and the handler shapes the router dispatches to.
 *
 * @author Gregory Mitchell
 * @since 1.2.0
 */
import { parseIpv4, parseIpv6 } from '../dns/message.js';

/**
 * The addresses an inbound socket reports once it is open.
 *
 * @since 1.2.0
 */
export interface InboundSocketInfo {
	/** The client's IP and source port, or `undefined` when the platform has no client metadata. */
	remoteAddress?: string;
	/** The destination IP and the edge port that received the traffic. */
	localAddress?: string;
}

/**
 * The structural shape of the socket the Workers runtime passes to a `connect()` handler.
 *
 * The runtime's own `Socket` satisfies it, and so does any pair of web streams wrapped in an
 * object, which is how the router and the bridges are tested without a runtime.
 *
 * @since 1.2.0
 */
export interface InboundSocket {
	/** Bytes from the client. For UDP, each chunk is one whole datagram. */
	readonly readable: ReadableStream<Uint8Array>;
	/** Bytes to the client. For UDP, each chunk is sent as one datagram. */
	readonly writable: WritableStream<Uint8Array>;
	/** Settles when the connection or flow closes. */
	readonly closed: Promise<void>;
	/** Resolves to the connection addresses. */
	readonly opened: Promise<InboundSocketInfo>;
	/** `'tcp'` for a connection, `'udp'` for a flow. */
	readonly protocol: 'tcp' | 'udp';
	/** Closes the socket. */
	close(): Promise<void>;
}

/**
 * What a handler knows about the connection or flow it was dispatched for.
 *
 * `remoteAddress` is the flow's key: a UDP flow is one client IP and source port, so two
 * datagrams with the same `remoteAddress` belong to the same flow.
 *
 * @since 1.2.0
 */
export interface FlowInfo {
	/** `'tcp'` or `'udp'`. */
	protocol: 'tcp' | 'udp';
	/** The edge port that received the traffic. */
	port: number;
	/** The destination address with its port, as the runtime reported it. */
	localAddress: string;
	/** The client address with its port, or the empty string when the platform sent none. */
	remoteAddress: string;
}

/**
 * Handles one inbound connection or flow. The socket closes when the returned promise settles,
 * so keep it pending for as long as the connection should live.
 *
 * @typeParam Env - The Worker's bindings.
 * @typeParam Ctx - The execution context type (`ExecutionContext` in a Worker).
 * @since 1.2.0
 */
export type InboundHandler<Env = unknown, Ctx = unknown> = (
	socket: InboundSocket,
	flow: FlowInfo,
	env: Env,
	ctx: Ctx
) => void | Promise<void>;

/**
 * A client or server address in binary form, as PROXY and STUN headers carry it.
 *
 * @since 1.2.0
 */
export interface BinaryAddress {
	/** `4` for IPv4, `6` for IPv6. */
	family: 4 | 6;
	/** The 4 or 16 address octets. */
	bytes: Uint8Array;
	/** The port, 0 to 65535. */
	port: number;
}

/**
 * Parses a `host:port` address with an IPv4 or IPv6 literal host into octets.
 *
 * @param address - The address the runtime reported, for example `203.0.113.9:5555` or
 *   `[2001:db8::1]:5555`.
 * @returns The octets and port, or `null` when the host is not an IP literal or the port is
 *   missing. An IPv4-mapped IPv6 host comes back as IPv4.
 * @since 1.2.0
 * @example
 * ```typescript
 * parseBinaryAddress('203.0.113.9:5555'); // { family: 4, bytes: Uint8Array [203, 0, 113, 9], port: 5555 }
 * ```
 */
export function parseBinaryAddress(address: string | undefined): BinaryAddress | null {
	const hp = splitAddress(address);
	if (!hp) return null;
	try {
		if (!hp.host.includes(':')) return { family: 4, bytes: parseIpv4(hp.host), port: hp.port };
		const v6 = parseIpv6(hp.host);
		// an IPv4-mapped address (::ffff:a.b.c.d) is an IPv4 client reached over a dual-stack socket
		const mapped = v6.subarray(0, 10).every((b) => b === 0) && v6[10] === 0xff && v6[11] === 0xff;
		if (mapped) return { family: 4, bytes: v6.slice(12), port: hp.port };
		return { family: 6, bytes: v6, port: hp.port };
	} catch {
		return null;
	}
}

/**
 * A host and port parsed from an address string.
 *
 * @since 1.2.0
 */
export interface HostPort {
	/** The host, without the brackets of an IPv6 literal. */
	host: string;
	/** The port, 0 to 65535. */
	port: number;
}

/**
 * Splits `host:port` or `[v6]:port`.
 *
 * @param address - The address the runtime reported.
 * @returns The host and port, or `null` when there is no valid port.
 * @since 1.2.0
 * @example
 * ```typescript
 * splitAddress('[2001:db8::1]:5555'); // { host: '2001:db8::1', port: 5555 }
 * ```
 */
export function splitAddress(address: string | undefined): HostPort | null {
	if (!address) return null;
	const i = address.lastIndexOf(':');
	if (i < 0) return null;
	const port = Number(address.slice(i + 1));
	if (!Number.isInteger(port) || port < 0 || port > 65535) return null;
	let host = address.slice(0, i);
	if (host.startsWith('[') && host.endsWith(']')) host = host.slice(1, -1);
	return { host, port };
}
