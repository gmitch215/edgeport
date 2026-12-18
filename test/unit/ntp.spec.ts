import { describe, expect, it } from 'vitest';
import { PeerLimiter } from '../../src/inbound/limit';
import {
	NTP_PACKET_BYTES,
	decodeNtpPacket,
	encodeNtpPacket,
	fromNtpTimestamp,
	ntpServer,
	toNtpTimestamp
} from '../../src/ntp/index';
import { serveUdp } from '../mock-socket';

// 2026-12-18T12:00:00.500Z
const NOW = Date.UTC(2026, 11, 18, 12, 0, 0, 500);

function request(version = 4, mode = 3, transmit = toNtpTimestamp(NOW - 1000)): Uint8Array {
	return encodeNtpPacket({
		leap: 0,
		version,
		mode,
		stratum: 0,
		poll: 6,
		precision: 0,
		rootDelay: 0,
		rootDispersion: 0,
		referenceId: new Uint8Array(4),
		reference: new Uint8Array(8),
		origin: new Uint8Array(8),
		receive: new Uint8Array(8),
		transmit
	});
}

describe('NTP timestamps', () => {
	it('round-trips a Unix time through the 1900 epoch with millisecond precision', () => {
		const bytes = toNtpTimestamp(NOW);
		expect(bytes.length).toBe(8);
		expect(Math.abs(fromNtpTimestamp(bytes) - NOW)).toBeLessThan(0.001);
		// 2208988800 seconds separate 1900 from 1970
		expect(new DataView(toNtpTimestamp(0).buffer).getUint32(0)).toBe(2_208_988_800);
	});

	it('rejects a short packet and keeps header fields through encode and decode', () => {
		expect(() => decodeNtpPacket(new Uint8Array(47))).toThrow(/48 bytes/);
		const p = decodeNtpPacket(request(3, 3));
		expect(p).toMatchObject({ leap: 0, version: 3, mode: 3, poll: 6, stratum: 0 });
		expect(p.precision).toBe(0);
		const again = decodeNtpPacket(encodeNtpPacket({ ...p, precision: -10, stratum: 2 }));
		expect(again).toMatchObject({ precision: -10, stratum: 2 });
	});
});

describe('ntpServer', () => {
	const handler = ntpServer({ now: () => NOW });

	it('answers a client request with a server reply that echoes the client transmit time', async () => {
		const asked = request();
		const [reply] = await serveUdp(handler, [asked]);
		expect(reply!.length).toBe(NTP_PACKET_BYTES);
		const p = decodeNtpPacket(reply!);
		expect(p).toMatchObject({ leap: 0, version: 4, mode: 4, stratum: 2, poll: 6, precision: -10 });
		expect(p.origin).toEqual(decodeNtpPacket(asked).transmit);
		expect(Math.abs(fromNtpTimestamp(p.receive) - NOW)).toBeLessThan(0.001);
		expect(Math.abs(fromNtpTimestamp(p.transmit) - NOW)).toBeLessThan(0.001);
		expect(new TextDecoder().decode(p.referenceId)).toBe('EDGE');
	});

	it('echoes versions 1 to 4 and answers anything else as version 4', async () => {
		const versions = [1, 3, 0, 5].map((v) => request(v));
		const replies = await serveUdp(handler, versions);
		expect(replies.map((r) => decodeNtpPacket(r).version)).toEqual([1, 3, 4, 4]);
	});

	it('ignores short datagrams and packets that are not client requests', async () => {
		const replies = await serveUdp(handler, [new Uint8Array(10), request(4, 4), request(4, 5)]);
		expect(replies).toEqual([]);
	});

	it('takes stratum and reference id from the options, clamps stratum, and truncates the id', async () => {
		const custom = ntpServer({ stratum: 99, referenceId: 'GPSX-long', now: () => NOW });
		const [reply] = await serveUdp(custom, [request()]);
		const p = decodeNtpPacket(reply!);
		expect(p.stratum).toBe(15);
		expect(new TextDecoder().decode(p.referenceId)).toBe('GPSX');
		const low = ntpServer({ stratum: 0, now: () => NOW });
		expect(decodeNtpPacket((await serveUdp(low, [request()]))[0]!).stratum).toBe(1);
	});

	it('uses the system clock by default and drops a client over its budget', async () => {
		const limiter = new PeerLimiter({ limit: 1, windowMs: 60_000 });
		const limited = ntpServer({ limiter });
		const before = Date.now();
		const replies = await serveUdp(limited, [request(), request()]);
		expect(replies.length).toBe(1);
		expect(fromNtpTimestamp(decodeNtpPacket(replies[0]!).transmit)).toBeGreaterThanOrEqual(
			before - 1
		);
	});
});
