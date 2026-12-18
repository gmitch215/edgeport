/**
 * @fileoverview An NTP (RFC 5905) server for an inbound UDP port.
 *
 * The server is stateless: a client request (mode 3) gets a server reply (mode 4) that echoes
 * the client's transmit time as its origin time and carries the Worker's clock for the receive
 * and transmit times, as SNTP servers do. Spectrum forwards a declared UDP port to the
 * Worker's `connect()` handler; {@link ntpServer} plugs into the `edgeport/inbound` router.
 *
 * @author Gregory Mitchell
 * @since 1.2.0
 */
import { ProtocolError } from '../core/errors.js';
import type { PeerLimiter } from '../inbound/limit.js';
import type { InboundHandler } from '../inbound/types.js';
import { udpResponder } from '../inbound/udp.js';

/**
 * Length in bytes of an NTP packet without extension fields or a MAC.
 *
 * @since 1.2.0
 */
export const NTP_PACKET_BYTES = 48;

const UNIX_TO_NTP_SECONDS = 2_208_988_800;
const TWO_32 = 2 ** 32;

/**
 * A decoded NTP packet header.
 *
 * @since 1.2.0
 */
export interface NtpPacket {
	/** Leap indicator, 0 to 3. */
	leap: number;
	/** Protocol version, 0 to 7. */
	version: number;
	/** Association mode: 3 is a client request, 4 a server reply. */
	mode: number;
	/** Stratum, 0 (unspecified) to 255. */
	stratum: number;
	/** Poll interval as log2 seconds. */
	poll: number;
	/** Precision as log2 seconds, a signed byte. */
	precision: number;
	/** Root delay in 16.16 fixed-point seconds, as the raw unsigned 32-bit value. */
	rootDelay: number;
	/** Root dispersion in 16.16 fixed-point seconds, as the raw unsigned 32-bit value. */
	rootDispersion: number;
	/** The 4 reference identifier octets. */
	referenceId: Uint8Array;
	/** Reference time as 64-bit NTP time (32.32 seconds since 1900), as bytes. */
	reference: Uint8Array;
	/** Origin time: the client's transmit time echoed by a server, as bytes. */
	origin: Uint8Array;
	/** Receive time, as bytes. */
	receive: Uint8Array;
	/** Transmit time, as bytes. */
	transmit: Uint8Array;
}

/**
 * Converts a Unix time to an 8-byte NTP timestamp (32 bits of seconds since 1900, 32 bits of
 * fraction).
 *
 * @param unixMs - Milliseconds since the Unix epoch; fractions are kept.
 * @returns The 8 timestamp bytes, big-endian. Seconds wrap at 2036 as the format does.
 * @since 1.2.0
 * @example
 * ```typescript
 * const stamp = toNtpTimestamp(Date.now());
 * ```
 */
export function toNtpTimestamp(unixMs: number): Uint8Array {
	const seconds = Math.floor(unixMs / 1000);
	const fraction = Math.floor(((unixMs - seconds * 1000) / 1000) * TWO_32);
	const out = new Uint8Array(8);
	const dv = new DataView(out.buffer);
	dv.setUint32(0, (seconds + UNIX_TO_NTP_SECONDS) % TWO_32);
	dv.setUint32(4, Math.min(fraction, TWO_32 - 1));
	return out;
}

/**
 * Converts an 8-byte NTP timestamp to Unix milliseconds, reading the seconds as era 0 (1900 to
 * 2036).
 *
 * @param bytes - The 8 timestamp bytes.
 * @returns Milliseconds since the Unix epoch.
 * @since 1.2.0
 * @example
 * ```typescript
 * const ms = fromNtpTimestamp(toNtpTimestamp(1_700_000_000_000));
 * ```
 */
export function fromNtpTimestamp(bytes: Uint8Array): number {
	const dv = new DataView(bytes.buffer, bytes.byteOffset, 8);
	return (dv.getUint32(0) - UNIX_TO_NTP_SECONDS) * 1000 + (dv.getUint32(4) / TWO_32) * 1000;
}

/**
 * Decodes the first 48 bytes of an NTP packet.
 *
 * @param bytes - A datagram of at least {@link NTP_PACKET_BYTES} bytes; extension fields and a
 *   MAC after the header are ignored.
 * @returns The decoded header.
 * @throws {ProtocolError} If the datagram is shorter than 48 bytes.
 * @since 1.2.0
 * @example
 * ```typescript
 * const packet = decodeNtpPacket(datagram);
 * console.log(packet.mode, packet.stratum);
 * ```
 */
export function decodeNtpPacket(bytes: Uint8Array): NtpPacket {
	if (bytes.length < NTP_PACKET_BYTES) {
		throw new ProtocolError(`an NTP packet is ${NTP_PACKET_BYTES} bytes, got ${bytes.length}`, {
			protocol: 'ntp'
		});
	}
	const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
	return {
		leap: bytes[0]! >> 6,
		version: (bytes[0]! >> 3) & 7,
		mode: bytes[0]! & 7,
		stratum: bytes[1]!,
		poll: bytes[2]!,
		precision: dv.getInt8(3),
		rootDelay: dv.getUint32(4),
		rootDispersion: dv.getUint32(8),
		referenceId: bytes.slice(12, 16),
		reference: bytes.slice(16, 24),
		origin: bytes.slice(24, 32),
		receive: bytes.slice(32, 40),
		transmit: bytes.slice(40, 48)
	};
}

/**
 * Encodes an NTP packet header into 48 bytes.
 *
 * @param packet - The header fields.
 * @returns The packet bytes.
 * @since 1.2.0
 * @example
 * ```typescript
 * const bytes = encodeNtpPacket({ ...decodeNtpPacket(request), mode: 4, stratum: 2 });
 * ```
 */
export function encodeNtpPacket(packet: NtpPacket): Uint8Array {
	const out = new Uint8Array(NTP_PACKET_BYTES);
	const dv = new DataView(out.buffer);
	out[0] = ((packet.leap & 3) << 6) | ((packet.version & 7) << 3) | (packet.mode & 7);
	out[1] = packet.stratum;
	out[2] = packet.poll & 0xff;
	dv.setInt8(3, packet.precision);
	dv.setUint32(4, packet.rootDelay);
	dv.setUint32(8, packet.rootDispersion);
	out.set(packet.referenceId, 12);
	out.set(packet.reference, 16);
	out.set(packet.origin, 24);
	out.set(packet.receive, 32);
	out.set(packet.transmit, 40);
	return out;
}

/**
 * Options for {@link ntpServer}.
 *
 * @since 1.2.0
 */
export interface NtpServerOptions {
	/** Stratum to report, 1 to 15 (default 2). */
	stratum?: number;
	/**
	 * The 4-character identifier to report as the reference clock (default `'EDGE'`). At
	 * stratum 2 and above clients read it as the address of the server's own source, so treat
	 * it as an opaque label.
	 */
	referenceId?: string;
	/** Clock in Unix milliseconds, fractions allowed (default `Date.now`). */
	now?: () => number;
	/** Drops requests from a client that is over its budget, without a reply. */
	limiter?: PeerLimiter;
}

/**
 * Builds the handler for an NTP port.
 *
 * Only client requests (mode 3) of at least 48 bytes are answered; anything else is dropped
 * without a reply, as RFC 5905 allows. The reply echoes the client's version (clamped to 1 to 4)
 * and poll, reports the configured stratum with a nominal precision of 2^-10 seconds, and takes
 * the receive and transmit times from `now`. A Worker's clock is the platform's, so the
 * server is only as accurate as that clock.
 *
 * @typeParam Env - The Worker's bindings.
 * @typeParam Ctx - The execution context type.
 * @param opts - Stratum, reference identifier, clock and limiter.
 * @returns A handler for a `createConnectRouter` UDP table.
 * @since 1.2.0
 * @example
 * ```typescript
 * import { createConnectRouter } from 'edgeport/inbound';
 * import { ntpServer } from 'edgeport/ntp';
 *
 * export default {
 * 	connect: createConnectRouter({ udp: { 123: ntpServer({ stratum: 2 }) } })
 * };
 * ```
 */
export function ntpServer<Env = unknown, Ctx = unknown>(
	opts: NtpServerOptions = {}
): InboundHandler<Env, Ctx> {
	const now = opts.now ?? Date.now;
	const stratum = Math.min(Math.max(opts.stratum ?? 2, 1), 15);
	const refId = new Uint8Array(4);
	refId.set(new TextEncoder().encode(opts.referenceId ?? 'EDGE').subarray(0, 4));
	return udpResponder(
		(request) => {
			if (request.length < NTP_PACKET_BYTES || (request[0]! & 7) !== 3) return;
			const received = toNtpTimestamp(now());
			const version = (request[0]! >> 3) & 7;
			return encodeNtpPacket({
				leap: 0,
				version: version >= 1 && version <= 4 ? version : 4,
				mode: 4,
				stratum,
				poll: request[2]!,
				precision: -10,
				rootDelay: 0,
				rootDispersion: 0x00000400,
				referenceId: refId,
				reference: received,
				origin: request.slice(40, 48),
				receive: received,
				transmit: toNtpTimestamp(now())
			});
		},
		{ limiter: opts.limiter }
	);
}
