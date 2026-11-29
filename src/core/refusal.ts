/**
 * @fileoverview A pure check for destinations the Workers runtime refuses to dial.
 *
 * `cloudflare:sockets` rejects some destinations before any packet leaves: Cloudflare's own
 * addresses, localhost, private network addresses, and port 25. {@link workersRefusal} answers
 * the same question without a socket, so a caller can fail early with a clear reason or skip
 * a target. It does no I/O and never resolves a name.
 *
 * @author Gregory Mitchell
 * @since 1.1.0
 */
import {
	CLOUDFLARE_IPS_V4,
	CLOUDFLARE_IPS_V6,
	CLOUDFLARE_RANGES_FETCHED
} from './cloudflare-ranges.js';

/** Why {@link workersRefusal} refuses a destination. */
export type WorkersRefusalReason =
	'loopback' | 'private' | 'link-local' | 'cloudflare' | 'port-25' | 'invalid';

/** The result of {@link workersRefusal} for a refused destination. */
export interface WorkersRefusal {
	/** The class of destination. */
	reason: WorkersRefusalReason;
	/** A short human-readable explanation, safe to put in an error message. */
	detail: string;
}

const IPV4_CANONICAL = /^(0|[1-9]\d{0,2})(\.(0|[1-9]\d{0,2})){3}$/;
// every dot-separated part is decimal or 0x-hex: a resolver would read it as an address
const NUMERIC_SHAPE = /^(?:0x[0-9a-f]+|\d+)(?:\.(?:0x[0-9a-f]+|\d+))*\.?$/i;
const GROUP = /^[0-9a-f]{1,4}$/i;

function parseIpv4(text: string): bigint | null {
	if (!IPV4_CANONICAL.test(text)) return null;
	let out = 0n;
	for (const part of text.split('.')) {
		const n = Number(part);
		if (n > 255) return null;
		out = (out << 8n) | BigInt(n);
	}
	return out;
}

function parseGroups(part: string): number[] | null {
	if (part === '') return [];
	const out: number[] = [];
	for (const g of part.split(':')) {
		if (!GROUP.test(g)) return null;
		out.push(parseInt(g, 16));
	}
	return out;
}

function parseIpv6(input: string): bigint | null {
	let text = input;
	if (text.includes('.')) {
		const cut = text.lastIndexOf(':');
		const v4 = parseIpv4(text.slice(cut + 1));
		if (v4 === null) return null;
		text = `${text.slice(0, cut + 1)}${(v4 >> 16n).toString(16)}:${(v4 & 0xffffn).toString(16)}`;
	}
	const halves = text.split('::');
	if (halves.length > 2) return null;
	const head = parseGroups(halves[0] ?? '');
	const tail = halves.length === 2 ? parseGroups(halves[1] ?? '') : [];
	if (head === null || tail === null) return null;
	const fill = 8 - head.length - tail.length;
	if (halves.length === 1 ? fill !== 0 : fill < 1) return null;
	let out = 0n;
	for (const g of [
		...head,
		...new Array<number>(halves.length === 2 ? fill : 0).fill(0),
		...tail
	]) {
		out = (out << 16n) | BigInt(g);
	}
	return out;
}

interface Cidr {
	text: string;
	base: bigint;
	prefix: number;
}

function parseCidrs(list: readonly string[], v6: boolean): Cidr[] {
	return list.map((text) => {
		const [addr = '', bits = ''] = text.split('/');
		return { text, base: (v6 ? parseIpv6(addr) : parseIpv4(addr)) ?? 0n, prefix: Number(bits) };
	});
}

function within(addr: bigint, range: Cidr, width: number): boolean {
	const shift = BigInt(width - range.prefix);
	return addr >> shift === range.base >> shift;
}

let v4Ranges: Cidr[] | undefined;
let v6Ranges: Cidr[] | undefined;

function cloudflareRange(addr: bigint, v6: boolean): string | null {
	const ranges = v6
		? (v6Ranges ??= parseCidrs(CLOUDFLARE_IPS_V6, true))
		: (v4Ranges ??= parseCidrs(CLOUDFLARE_IPS_V4, false));
	return ranges.find((r) => within(addr, r, v6 ? 128 : 32))?.text ?? null;
}

function refuse(reason: WorkersRefusalReason, detail: string): WorkersRefusal {
	return { reason, detail };
}

function classifyIpv4(addr: bigint, label: string): WorkersRefusal | null {
	const a = Number(addr >> 24n);
	const b = Number((addr >> 16n) & 0xffn);
	if (a === 127 || a === 0) return refuse('loopback', `${label} is a loopback address`);
	if (a === 10 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168)) {
		return refuse('private', `${label} is a private network address`);
	}
	if (a === 169 && b === 254) return refuse('link-local', `${label} is a link-local address`);
	const range = cloudflareRange(addr, false);
	if (range) {
		return refuse(
			'cloudflare',
			`${label} is inside Cloudflare range ${range} (list fetched ${CLOUDFLARE_RANGES_FETCHED})`
		);
	}
	return null;
}

function classifyIpv6(addr: bigint, label: string): WorkersRefusal | null {
	if (addr === 0n || addr === 1n) return refuse('loopback', `${label} is a loopback address`);
	if (addr >> 32n === 0xffffn) {
		return classifyIpv4(addr & 0xffffffffn, `${label} (IPv4-mapped)`);
	}
	const top = Number(addr >> 112n);
	if ((top & 0xfe00) === 0xfc00) {
		return refuse('private', `${label} is a unique-local address`);
	}
	if ((top & 0xffc0) === 0xfe80) return refuse('link-local', `${label} is a link-local address`);
	const range = cloudflareRange(addr, true);
	if (range) {
		return refuse(
			'cloudflare',
			`${label} is inside Cloudflare range ${range} (list fetched ${CLOUDFLARE_RANGES_FETCHED})`
		);
	}
	return null;
}

/**
 * Reports whether the Workers runtime is known to refuse `hostname:port`.
 *
 * Pure and synchronous: it parses the address and compares it with fixed rules, and it never
 * resolves a name. A `null` return means "not known refused", never "allowed": the runtime
 * checks a hostname after it resolves, so any name other than `localhost` and `*.localhost`
 * returns `null` even when it resolves to a refused address.
 *
 * What it checks, and how well the platform backs each class:
 * - `cloudflare`: addresses inside Cloudflare's published `ips-v4` and `ips-v6` lists
 *   (documented; the lists in this package are dated {@link CLOUDFLARE_RANGES_FETCHED}, and
 *   they are a floor, because other Cloudflare-hosted addresses may be refused too).
 * - `loopback`: `localhost`, `*.localhost`, `127.0.0.0/8`, `::1` (documented for `localhost`;
 *   the rest of `127/8`, `0.0.0.0/8` and `::` are inferred).
 * - `private`: `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16` (documented as "private network
 *   IPs"; the exact ranges are RFC 1918, inferred) and `fc00::/7` (inferred).
 * - `link-local`: `169.254.0.0/16` and `fe80::/10`, with a zone id after `%` ignored (inferred).
 * - `port-25`: port 25 on any destination (documented as the default for Workers).
 * - `invalid`: a port outside 1 to 65535, or a numeric host that is not a canonical IPv4 dotted
 *   quad or an IPv6 literal, such as `2130706433`, `0x7f.1` or `127.1`. A resolver reads those
 *   as addresses and this function does not classify them.
 *
 * IPv4-mapped IPv6 addresses (`::ffff:127.0.0.1` and `::ffff:7f00:1`) take the IPv4 rules.
 * Square brackets around an IPv6 literal are stripped. The platform's loop guard (a socket that
 * connects back to the Worker that opened it) is inferred from the runtime's error text and is
 * not detectable here. `64:ff9b::/96` (NAT64) is not classified. A host that fails more than one
 * rule reports the address first and the port second.
 *
 * @param hostname - A hostname, an IPv4 dotted quad or an IPv6 literal.
 * @param port - The destination port.
 * @returns The reason and a short explanation, or `null` if the destination is not known refused.
 * @since 1.1.0
 * @example
 * ```typescript
 * import { connectRaw, workersRefusal } from 'edgeport/core';
 *
 * const refusal = workersRefusal('10.0.0.5', 6379);
 * if (refusal) {
 *   console.log(refusal.reason, refusal.detail); // private, 10.0.0.5 is a private network address
 * } else {
 *   await using sock = await connectRaw({ hostname: 'cache.example.org', port: 6379 });
 * }
 * ```
 */
export function workersRefusal(hostname: string, port: number): WorkersRefusal | null {
	if (!Number.isInteger(port) || port < 1 || port > 65535) {
		return refuse('invalid', `port ${port} is outside 1 to 65535`);
	}

	let host = hostname.toLowerCase();
	if (host.startsWith('[') && host.endsWith(']')) host = host.slice(1, -1);

	let found: WorkersRefusal | null = null;
	if (host.includes(':')) {
		const zone = host.indexOf('%');
		const literal = zone === -1 ? host : host.slice(0, zone);
		const addr = parseIpv6(literal);
		if (addr === null) return refuse('invalid', `${hostname} is not a valid IPv6 literal`);
		found = classifyIpv6(addr, literal);
	} else if (NUMERIC_SHAPE.test(host)) {
		const addr = parseIpv4(host);
		if (addr === null) {
			return refuse(
				'invalid',
				`${hostname} is a numeric host that is not a canonical IPv4 address`
			);
		}
		found = classifyIpv4(addr, host);
	} else {
		const name = host.endsWith('.') ? host.slice(0, -1) : host;
		if (name === 'localhost' || name.endsWith('.localhost')) {
			found = refuse('loopback', `${hostname} is a localhost name`);
		}
	}
	if (found) return found;
	if (port === 25) return refuse('port-25', 'Workers cannot connect out on port 25');
	return null;
}
