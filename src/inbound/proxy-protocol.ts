/**
 * @fileoverview The HAProxy PROXY protocol header, emit side.
 *
 * Spectrum sends no PROXY header to a Worker origin, so a Worker sees the client address on the
 * socket. When the Worker proxies to a backend that is not a Worker (an nginx, a database
 * front), the backend sees the Worker's address instead; a PROXY header written first on the
 * upstream connection hands it the real one.
 *
 * @author Gregory Mitchell
 * @since 1.2.0
 */
import { parseBinaryAddress } from './types.js';

const encoder = new TextEncoder();
const V2_SIGNATURE = new Uint8Array([
	0x0d, 0x0a, 0x0d, 0x0a, 0x00, 0x0d, 0x0a, 0x51, 0x55, 0x49, 0x54, 0x0a
]);

function textAddress(bytes: Uint8Array, family: 4 | 6): string {
	if (family === 4) return [...bytes].join('.');
	return Array.from({ length: 8 }, (_, i) =>
		((bytes[2 * i]! << 8) | bytes[2 * i + 1]!).toString(16)
	).join(':');
}

/**
 * Builds a PROXY protocol header for a TCP connection.
 *
 * Version 1 is the text line (`PROXY TCP4 203.0.113.9 192.0.2.1 5555 7000`), version 2 the
 * binary header. When either address is missing or not an IP literal, or the two are in
 * different families, version 1 writes `PROXY UNKNOWN` and version 2 writes a `LOCAL` header,
 * which tells the backend to use the connection's own addresses.
 *
 * @param opts - `version`, the `client` address and the `server` address, both as `host:port`
 *   as `FlowInfo` reports them.
 * @returns The bytes to write before any payload.
 * @since 1.2.0
 * @example
 * ```typescript
 * import { proxyHeader } from 'edgeport/inbound';
 *
 * const header = proxyHeader({
 * 	version: 1,
 * 	client: '203.0.113.9:5555',
 * 	server: '192.0.2.1:7000'
 * });
 * // "PROXY TCP4 203.0.113.9 192.0.2.1 5555 7000\r\n"
 * ```
 */
export function proxyHeader(opts: {
	version: 1 | 2;
	client: string | undefined;
	server: string | undefined;
}): Uint8Array {
	const src = parseBinaryAddress(opts.client);
	const dst = parseBinaryAddress(opts.server);
	const known = src !== null && dst !== null && src.family === dst.family;
	if (opts.version === 1) {
		if (!known) return encoder.encode('PROXY UNKNOWN\r\n');
		const proto = src.family === 4 ? 'TCP4' : 'TCP6';
		const line = `PROXY ${proto} ${textAddress(src.bytes, src.family)} ${textAddress(dst.bytes, dst.family)} ${src.port} ${dst.port}\r\n`;
		return encoder.encode(line);
	}
	if (!known) {
		const out = new Uint8Array(16);
		out.set(V2_SIGNATURE);
		out[12] = 0x20;
		return out;
	}
	const size = src.family === 4 ? 4 : 16;
	const out = new Uint8Array(16 + 2 * size + 4);
	out.set(V2_SIGNATURE);
	out[12] = 0x21;
	out[13] = src.family === 4 ? 0x11 : 0x21;
	out[14] = (2 * size + 4) >> 8;
	out[15] = (2 * size + 4) & 0xff;
	out.set(src.bytes, 16);
	out.set(dst.bytes, 16 + size);
	const ports = 16 + 2 * size;
	out[ports] = src.port >> 8;
	out[ports + 1] = src.port & 0xff;
	out[ports + 2] = dst.port >> 8;
	out[ports + 3] = dst.port & 0xff;
	return out;
}
