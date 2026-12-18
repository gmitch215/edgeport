/**
 * @fileoverview A DNS server for an inbound UDP and TCP port.
 *
 * Spectrum forwards a declared port to a Worker's `connect()` handler. {@link dnsServer}
 * answers queries from a function you supply, over UDP datagrams and over TCP with the RFC 1035
 * two-byte length prefix (RFC 7766 pipelining included). {@link staticZone} is the ready-made
 * function for a fixed set of records.
 *
 * @author Gregory Mitchell
 * @since 1.2.0
 */
import type { PeerLimiter } from '../inbound/limit.js';
import type { FlowInfo, InboundHandler } from '../inbound/types.js';
import { MAX_DATAGRAM_BYTES, udpResponder } from '../inbound/udp.js';
import {
	Opcode,
	RecordClass,
	RecordType,
	ResponseCode,
	decodeMessage,
	decodeOpt,
	encodeMessage,
	encodeOptRecord,
	type DnsFlags,
	type DnsMessage,
	type Question,
	type ResourceRecord
} from './message.js';

const AXFR = 252;
const IXFR = 251;
const RFC1035_UDP_BYTES = 512;
const BADVERS_EXTENDED = 1;

/**
 * What a {@link DnsServerOptions.answer} function decides for one question.
 *
 * @since 1.2.0
 */
export interface DnsAnswer {
	/** The response code (default `NOERROR`). */
	rcode?: ResponseCode | number;
	/** The answer section. */
	answer?: ResourceRecord[];
	/** The authority section, where an SOA for a negative answer goes. */
	authority?: ResourceRecord[];
	/** The additional section. */
	additional?: ResourceRecord[];
	/** Overrides the server's authoritative-answer flag for this response. */
	authoritative?: boolean;
}

/**
 * Options for {@link dnsServer}.
 *
 * @since 1.2.0
 */
export interface DnsServerOptions<Env = unknown> {
	/** Answers one question. A throw becomes a `SERVFAIL` response. */
	answer: (question: Question, flow: FlowInfo, env: Env) => DnsAnswer | Promise<DnsAnswer>;
	/** Sets the authoritative-answer flag on responses (default `true`). */
	authoritative?: boolean;
	/**
	 * Largest UDP response in bytes (default 1,200, the edge's fragment limit). A client's EDNS
	 * size below it lowers it for that query, and a client without EDNS gets 512.
	 */
	maxUdpBytes?: number;
	/** Drops a query from a client that is over its budget; a TCP connection is closed. */
	limiter?: PeerLimiter;
}

function flagsOf(query: DnsMessage, rcode: number, authoritative: boolean, tc = false): DnsFlags {
	return {
		qr: true,
		opcode: query.flags.opcode,
		aa: authoritative,
		tc,
		rd: query.flags.rd,
		ra: false,
		z: false,
		ad: false,
		cd: query.flags.cd,
		rcode: rcode & 0x0f
	};
}

// builds the response bytes for one query; `udpLimit` is null over TCP
async function respond<Env>(
	bytes: Uint8Array,
	flow: FlowInfo,
	env: Env,
	opts: DnsServerOptions<Env>,
	udpLimit: number | null
): Promise<Uint8Array | undefined> {
	const authoritative = opts.authoritative ?? true;
	let query: DnsMessage;
	try {
		query = decodeMessage(bytes);
	} catch {
		if (bytes.length < 12) return undefined;
		const header = new Uint8Array(12);
		header.set(bytes.subarray(0, 2));
		header[2] = 0x80;
		header[3] = ResponseCode.FORMERR;
		return header;
	}
	if (query.flags.qr) return undefined;
	const opt = query.additional.find((rr) => rr.type === RecordType.OPT);
	const edns = opt ? decodeOpt(opt) : undefined;
	// RFC 6891 treats an advertised size under 512 as 512
	const ceiling =
		udpLimit === null
			? 0xffff
			: Math.min(udpLimit, edns ? Math.max(512, edns.udpPayloadSize) : RFC1035_UDP_BYTES);
	const send = (
		rcode: number,
		parts: Partial<Pick<DnsMessage, 'answer' | 'authority' | 'additional'>>,
		aa: boolean
	) => {
		const additional = [...(parts.additional ?? [])];
		let ext = 0;
		if (edns) {
			ext = edns.version === 0 ? 0 : BADVERS_EXTENDED;
			additional.push(
				encodeOptRecord({
					udpPayloadSize: opts.maxUdpBytes ?? MAX_DATAGRAM_BYTES,
					extendedRcode: ext
				})
			);
		}
		const full = encodeMessage({
			id: query.id,
			flags: flagsOf(query, rcode, aa),
			question: query.question,
			answer: parts.answer ?? [],
			authority: parts.authority ?? [],
			additional
		});
		if (full.length <= ceiling) return full;
		return encodeMessage({
			id: query.id,
			flags: flagsOf(query, rcode, aa, true),
			question: query.question,
			answer: [],
			authority: [],
			additional: additional.filter((rr) => rr.type === RecordType.OPT)
		});
	};
	if (query.flags.opcode !== Opcode.QUERY) return send(ResponseCode.NOTIMP, {}, false);
	if (edns && edns.version !== 0) return send(ResponseCode.NOERROR, {}, false);
	const [question] = query.question;
	if (query.question.length !== 1 || !question) return send(ResponseCode.FORMERR, {}, false);
	if (question.class !== RecordClass.IN && question.class !== RecordClass.ANY) {
		return send(ResponseCode.REFUSED, {}, false);
	}
	let result: DnsAnswer;
	try {
		result = await opts.answer(question, flow, env);
	} catch {
		return send(ResponseCode.SERVFAIL, {}, false);
	}
	return send(result.rcode ?? ResponseCode.NOERROR, result, result.authoritative ?? authoritative);
}

/**
 * Builds the handler for a DNS port, over UDP and TCP.
 *
 * Each query goes to `answer`. A query that is malformed gets `FORMERR`, an opcode other than
 * `QUERY` gets `NOTIMP`, a class other than `IN` gets `REFUSED`, and a question count other than
 * one gets `FORMERR`. A UDP response over the size ceiling is sent empty with the truncated bit
 * set, so the client retries over TCP; a TCP response is never cut. When the query carries an
 * EDNS OPT record, the response carries one too, and an EDNS version above 0 is answered with
 * `BADVERS`. DNSSEC, zone transfers and dynamic updates are not served.
 *
 * @typeParam Env - The Worker's bindings.
 * @typeParam Ctx - The execution context type.
 * @param opts - The answer function and the response limits.
 * @returns One handler for both the UDP and the TCP route of a port.
 * @since 1.2.0
 * @example
 * ```typescript
 * import { createConnectRouter } from 'edgeport/inbound';
 * import { dnsServer, record, RecordType, staticZone } from 'edgeport/dns';
 *
 * const dns = dnsServer({
 * 	answer: staticZone([record('www.example.test', RecordType.A, 300, '192.0.2.10')], {
 * 		origin: 'example.test'
 * 	})
 * });
 * export default {
 * 	connect: createConnectRouter({ udp: { 53: dns }, tcp: { 53: dns } })
 * };
 * ```
 */
export function dnsServer<Env = unknown, Ctx = unknown>(
	opts: DnsServerOptions<Env>
): InboundHandler<Env, Ctx> {
	const udpLimit = opts.maxUdpBytes ?? MAX_DATAGRAM_BYTES;
	const udp = udpResponder<Env, Ctx>(
		(payload, flow, env) => respond(payload, flow, env, opts, udpLimit),
		{ limiter: opts.limiter }
	);
	return async (socket, flow, env, ctx) => {
		if (socket.protocol === 'udp') return udp(socket, flow, env, ctx);
		const reader = socket.readable.getReader();
		const writer = socket.writable.getWriter();
		let buf = new Uint8Array(0);
		try {
			for (;;) {
				while (buf.length >= 2 && buf.length >= 2 + ((buf[0]! << 8) | buf[1]!)) {
					const length = (buf[0]! << 8) | buf[1]!;
					const query = buf.slice(2, 2 + length);
					buf = buf.slice(2 + length);
					if (opts.limiter && !opts.limiter.allow(flow.remoteAddress)) return;
					const response = await respond(query, flow, env, opts, null);
					if (!response) continue;
					const framed = new Uint8Array(2 + response.length);
					framed[0] = response.length >> 8;
					framed[1] = response.length & 0xff;
					framed.set(response, 2);
					await writer.write(framed);
				}
				const { value, done } = await reader.read();
				if (done) return;
				const next = new Uint8Array(buf.length + value.length);
				next.set(buf);
				next.set(value, buf.length);
				buf = next;
			}
		} finally {
			writer.releaseLock();
			reader.releaseLock();
			await socket.close().catch(() => {});
		}
	};
}

/**
 * Options for {@link staticZone}.
 *
 * @since 1.2.0
 */
export interface StaticZoneOptions {
	/**
	 * The zone apex. A name outside it is answered `REFUSED`, as an authoritative server should.
	 * Defaults to the SOA record's owner name; with neither, every name is treated as in the zone.
	 */
	origin?: string;
	/** The zone's SOA record, added to the authority section of a negative answer. */
	soa?: ResourceRecord;
}

const norm = (name: string) => (name.endsWith('.') ? name.slice(0, -1) : name).toLowerCase();

/**
 * Builds an answer function for a fixed set of records.
 *
 * It matches names case-insensitively and answers by type, with `ANY` returning every type at
 * the name. A `CNAME` is followed inside the zone for up to 8 links. A name with records of
 * other types gets an empty `NOERROR` answer, a name with nothing at or below it gets
 * `NXDOMAIN`, and both carry the SOA when one is set. `AXFR` and `IXFR` are `REFUSED`.
 * Wildcard records are not expanded.
 *
 * @param records - The zone's records, for example built with `record()`.
 * @param opts - The zone apex and SOA.
 * @returns A function for {@link DnsServerOptions.answer}.
 * @since 1.2.0
 * @example
 * ```typescript
 * import { dnsServer, record, RecordType, staticZone } from 'edgeport/dns';
 *
 * const answer = staticZone([
 * 	record('example.test', RecordType.MX, 300, { preference: 10, exchange: 'mail.example.test' }),
 * 	record('mail.example.test', RecordType.A, 300, '192.0.2.25')
 * ]);
 * const handler = dnsServer({ answer });
 * ```
 */
export function staticZone(
	records: ResourceRecord[],
	opts: StaticZoneOptions = {}
): (question: Question) => DnsAnswer {
	const byName = new Map<string, ResourceRecord[]>();
	for (const rr of records) {
		const key = norm(rr.name);
		byName.set(key, [...(byName.get(key) ?? []), rr]);
	}
	const origin = opts.origin ?? (opts.soa ? opts.soa.name : undefined);
	const apex = origin === undefined ? undefined : norm(origin);
	const authority = opts.soa ? [opts.soa] : [];
	const exists = (name: string) =>
		byName.has(name) || [...byName.keys()].some((k) => k.endsWith(`.${name}`));
	return (question) => {
		const name = norm(question.name);
		const type = question.type as number;
		if (apex !== undefined && name !== apex && !name.endsWith(`.${apex}`)) {
			return { rcode: ResponseCode.REFUSED, authoritative: false };
		}
		if (type === AXFR || type === IXFR) return { rcode: ResponseCode.REFUSED };
		const answer: ResourceRecord[] = [];
		let at = name;
		for (let hop = 0; hop < 8; hop++) {
			const here = byName.get(at) ?? [];
			const wanted = here.filter((rr) => type === RecordType.ANY || rr.type === type);
			if (wanted.length) {
				answer.push(...wanted);
				break;
			}
			const cname = here.find((rr) => rr.type === RecordType.CNAME);
			if (!cname) break;
			answer.push(cname);
			at = norm(cname.data as string);
		}
		if (answer.length) return { answer };
		return { rcode: exists(name) ? ResponseCode.NOERROR : ResponseCode.NXDOMAIN, authority };
	};
}
