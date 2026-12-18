/**
 * @fileoverview A STUN (RFC 8489) Binding server for an inbound UDP or TCP port.
 *
 * A STUN client sends a Binding request and reads back the address and port the server saw it
 * from. Behind Spectrum the Worker reads the client's address from the socket, so the server
 * reports what `FlowInfo.remoteAddress` holds. {@link stunServer} serves one port over both
 * transports from one handler.
 *
 * @author Gregory Mitchell
 * @since 1.2.0
 */
import type { PeerLimiter } from '../inbound/limit.js';
import { parseBinaryAddress, type FlowInfo, type InboundHandler } from '../inbound/types.js';
import { udpResponder } from '../inbound/udp.js';

/**
 * The STUN magic cookie (RFC 8489 section 5).
 *
 * @since 1.2.0
 */
export const STUN_MAGIC_COOKIE = 0x2112a442;
/**
 * Length in bytes of a STUN message header.
 *
 * @since 1.2.0
 */
export const STUN_HEADER_BYTES = 20;

const BINDING_REQUEST = 0x0001;
const BINDING_SUCCESS = 0x0101;
const BINDING_ERROR = 0x0111;
const ATTR_XOR_MAPPED_ADDRESS = 0x0020;
const ATTR_ERROR_CODE = 0x0009;
const ATTR_UNKNOWN_ATTRIBUTES = 0x000a;
const ATTR_SOFTWARE = 0x8022;

const encoder = new TextEncoder();

function message(type: number, txid: Uint8Array, attrs: Uint8Array[]): Uint8Array {
	const body = attrs.reduce((n, a) => n + a.length, 0);
	const out = new Uint8Array(STUN_HEADER_BYTES + body);
	const dv = new DataView(out.buffer);
	dv.setUint16(0, type);
	dv.setUint16(2, body);
	dv.setUint32(4, STUN_MAGIC_COOKIE);
	out.set(txid, 8);
	let at = STUN_HEADER_BYTES;
	for (const a of attrs) {
		out.set(a, at);
		at += a.length;
	}
	return out;
}

// one attribute, padded to a 4-byte boundary
function attr(type: number, value: Uint8Array): Uint8Array {
	const out = new Uint8Array(4 + Math.ceil(value.length / 4) * 4);
	const dv = new DataView(out.buffer);
	dv.setUint16(0, type);
	dv.setUint16(2, value.length);
	out.set(value, 4);
	return out;
}

function xorMapped(address: { family: 4 | 6; bytes: Uint8Array; port: number }, txid: Uint8Array) {
	const value = new Uint8Array(4 + address.bytes.length);
	const dv = new DataView(value.buffer);
	value[1] = address.family === 4 ? 1 : 2;
	dv.setUint16(2, address.port ^ (STUN_MAGIC_COOKIE >>> 16));
	const mask = new Uint8Array(16);
	new DataView(mask.buffer).setUint32(0, STUN_MAGIC_COOKIE);
	mask.set(txid, 4);
	for (let i = 0; i < address.bytes.length; i++) value[4 + i] = address.bytes[i]! ^ mask[i]!;
	return attr(ATTR_XOR_MAPPED_ADDRESS, value);
}

function errorCode(code: number, reason: string): Uint8Array {
	const text = encoder.encode(reason);
	const value = new Uint8Array(4 + text.length);
	value[2] = Math.floor(code / 100);
	value[3] = code % 100;
	value.set(text, 4);
	return attr(ATTR_ERROR_CODE, value);
}

/**
 * Options for {@link stunServer}.
 *
 * @since 1.2.0
 */
export interface StunServerOptions {
	/** A SOFTWARE attribute to add to every success response (default none). */
	software?: string;
	/** Drops requests from a client that is over its budget; a TCP connection is closed. */
	limiter?: PeerLimiter;
}

// answers one whole message; undefined means stay silent
function answer(request: Uint8Array, flow: FlowInfo, software: string | undefined) {
	if (request.length < STUN_HEADER_BYTES || (request[0]! & 0xc0) !== 0) return undefined;
	const dv = new DataView(request.buffer, request.byteOffset, request.byteLength);
	if (dv.getUint32(4) !== STUN_MAGIC_COOKIE) return undefined;
	const type = dv.getUint16(0);
	const length = dv.getUint16(2);
	const txid = request.slice(8, 20);
	// only requests get an answer; indications and responses are dropped
	if ((type & 0x0110) !== 0) return undefined;
	if (length % 4 !== 0 || STUN_HEADER_BYTES + length > request.length) {
		return message(BINDING_ERROR, txid, [errorCode(400, 'Bad Request')]);
	}
	if (type !== BINDING_REQUEST) {
		return message(BINDING_ERROR, txid, [errorCode(400, 'Bad Request')]);
	}
	const unknown: number[] = [];
	let at = STUN_HEADER_BYTES;
	const end = STUN_HEADER_BYTES + length;
	while (at < end) {
		const t = dv.getUint16(at);
		const len = dv.getUint16(at + 2);
		at += 4 + Math.ceil(len / 4) * 4;
		if (at > end) return message(BINDING_ERROR, txid, [errorCode(400, 'Bad Request')]);
		// a comprehension-required attribute this server does not implement (RFC 8489 section 6.3.1)
		if (t < 0x8000) unknown.push(t);
	}
	if (unknown.length) {
		const list = new Uint8Array(unknown.length * 2);
		unknown.forEach((t, i) => new DataView(list.buffer).setUint16(i * 2, t));
		return message(BINDING_ERROR, txid, [
			errorCode(420, 'Unknown Attribute'),
			attr(ATTR_UNKNOWN_ATTRIBUTES, list)
		]);
	}
	const client = parseBinaryAddress(flow.remoteAddress);
	if (!client) return message(BINDING_ERROR, txid, [errorCode(500, 'Server Error')]);
	const attrs = [xorMapped(client, txid)];
	if (software) attrs.push(attr(ATTR_SOFTWARE, encoder.encode(software)));
	return message(BINDING_SUCCESS, txid, attrs);
}

/**
 * Builds the handler for a STUN port, over UDP or TCP.
 *
 * It answers Binding requests with the client's address in an XOR-MAPPED-ADDRESS attribute. A
 * request that carries a comprehension-required attribute is answered with error 420 and the
 * attribute list, a malformed one with 400, and a client address the platform did not report
 * with 500. Datagrams that are not STUN are dropped; a TCP connection that sends non-STUN
 * bytes is closed. Over TCP each message is framed by its own length, so a client may send
 * several on one connection.
 *
 * Authentication, the other methods and the RFC 5780 NAT-behavior attributes are not served.
 *
 * @typeParam Env - The Worker's bindings.
 * @typeParam Ctx - The execution context type.
 * @param opts - An optional SOFTWARE string and limiter.
 * @returns One handler for both the UDP and the TCP route of a port.
 * @since 1.2.0
 * @example
 * ```typescript
 * import { createConnectRouter } from 'edgeport/inbound';
 * import { stunServer } from 'edgeport/stun';
 *
 * const stun = stunServer();
 * export default {
 * 	connect: createConnectRouter({ udp: { 3478: stun }, tcp: { 3478: stun } })
 * };
 * ```
 */
export function stunServer<Env = unknown, Ctx = unknown>(
	opts: StunServerOptions = {}
): InboundHandler<Env, Ctx> {
	const udp = udpResponder<Env, Ctx>((payload, flow) => answer(payload, flow, opts.software), {
		limiter: opts.limiter
	});
	return async (socket, flow, env, ctx) => {
		if (socket.protocol === 'udp') return udp(socket, flow, env, ctx);
		const reader = socket.readable.getReader();
		const writer = socket.writable.getWriter();
		let buf = new Uint8Array(0);
		try {
			for (;;) {
				if (buf.length >= STUN_HEADER_BYTES) {
					const total = STUN_HEADER_BYTES + new DataView(buf.buffer, buf.byteOffset).getUint16(2);
					if (buf.length >= total) {
						const request = buf.slice(0, total);
						buf = buf.slice(total);
						if (opts.limiter && !opts.limiter.allow(flow.remoteAddress)) return;
						const response = answer(request, flow, opts.software);
						if (!response) return;
						await writer.write(response);
						continue;
					}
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
