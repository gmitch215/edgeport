import { describe, expect, it } from 'vitest';
import { PeerLimiter } from '../../src/inbound/limit';
import { STUN_HEADER_BYTES, STUN_MAGIC_COOKIE, stunServer } from '../../src/stun/index';
import { serveTcp, serveUdp } from '../mock-socket';

const txid = Uint8Array.from({ length: 12 }, (_, i) => i + 1);
const enc = (s: string) => new TextEncoder().encode(s);

function stunMessage(
	type: number,
	attrs: Uint8Array[] = [],
	id = txid,
	cookie = STUN_MAGIC_COOKIE
) {
	const body = attrs.reduce((n, a) => n + a.length, 0);
	const out = new Uint8Array(STUN_HEADER_BYTES + body);
	const dv = new DataView(out.buffer);
	dv.setUint16(0, type);
	dv.setUint16(2, body);
	dv.setUint32(4, cookie);
	out.set(id, 8);
	let at = STUN_HEADER_BYTES;
	for (const a of attrs) {
		out.set(a, at);
		at += a.length;
	}
	return out;
}

function attribute(type: number, value: Uint8Array) {
	const out = new Uint8Array(4 + Math.ceil(value.length / 4) * 4);
	new DataView(out.buffer).setUint16(0, type);
	new DataView(out.buffer).setUint16(2, value.length);
	out.set(value, 4);
	return out;
}

// reads the attributes of a response into a map by type
function attributes(msg: Uint8Array) {
	const dv = new DataView(msg.buffer, msg.byteOffset, msg.byteLength);
	const out = new Map<number, Uint8Array>();
	let at = STUN_HEADER_BYTES;
	while (at < STUN_HEADER_BYTES + dv.getUint16(2)) {
		const len = dv.getUint16(at + 2);
		out.set(dv.getUint16(at), msg.slice(at + 4, at + 4 + len));
		at += 4 + Math.ceil(len / 4) * 4;
	}
	return out;
}

function mapped(msg: Uint8Array) {
	const v = attributes(msg).get(0x0020)!;
	const port = ((v[2]! << 8) | v[3]!) ^ (STUN_MAGIC_COOKIE >>> 16);
	const mask = new Uint8Array(16);
	new DataView(mask.buffer).setUint32(0, STUN_MAGIC_COOKIE);
	mask.set(txid, 4);
	const addr = v.slice(4).map((b, i) => b ^ mask[i]!);
	return { family: v[1], port, addr: [...addr] };
}

const errorOf = (msg: Uint8Array) => {
	const v = attributes(msg).get(0x0009)!;
	return v[2]! * 100 + v[3]!;
};

describe('stunServer over UDP', () => {
	const handler = stunServer();

	it('answers a Binding request with the client address in XOR-MAPPED-ADDRESS', async () => {
		const [reply] = await serveUdp(handler, [stunMessage(0x0001)], '203.0.113.9:5555');
		const dv = new DataView(reply!.buffer, reply!.byteOffset);
		expect(dv.getUint16(0)).toBe(0x0101);
		expect(dv.getUint32(4)).toBe(STUN_MAGIC_COOKIE);
		expect([...reply!.slice(8, 20)]).toEqual([...txid]);
		expect(mapped(reply!)).toEqual({ family: 1, port: 5555, addr: [203, 0, 113, 9] });
	});

	it('maps an IPv6 client with the transaction id in the mask', async () => {
		const [reply] = await serveUdp(handler, [stunMessage(0x0001)], '[2001:db8::7]:40000');
		const m = mapped(reply!);
		expect(m.family).toBe(2);
		expect(m.port).toBe(40000);
		expect(m.addr).toEqual([0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 7]);
	});

	it('reports an IPv4-mapped IPv6 client as IPv4', async () => {
		const [reply] = await serveUdp(handler, [stunMessage(0x0001)], '[::ffff:198.51.100.4]:1234');
		expect(mapped(reply!)).toEqual({ family: 1, port: 1234, addr: [198, 51, 100, 4] });
	});

	it('answers 500 when the platform sent no client address', async () => {
		const [reply] = await serveUdp(handler, [stunMessage(0x0001)], '');
		expect(new DataView(reply!.buffer, reply!.byteOffset).getUint16(0)).toBe(0x0111);
		expect(errorOf(reply!)).toBe(500);
	});

	it('answers 420 with the unknown attributes and ignores optional ones', async () => {
		const optional = attribute(0x8028, new Uint8Array(4));
		const required = attribute(0x0003, new Uint8Array(4));
		const [ok, bad] = await serveUdp(handler, [
			stunMessage(0x0001, [optional]),
			stunMessage(0x0001, [required, attribute(0x0008, new Uint8Array(20))])
		]);
		expect(new DataView(ok!.buffer, ok!.byteOffset).getUint16(0)).toBe(0x0101);
		expect(errorOf(bad!)).toBe(420);
		const list = attributes(bad!).get(0x000a)!;
		expect([...list]).toEqual([0, 3, 0, 8]);
	});

	it('answers 400 for another method and for malformed attribute framing', async () => {
		const replies = await serveUdp(handler, [
			stunMessage(0x0002),
			// length 3 is not a multiple of 4
			(() => {
				const m = stunMessage(0x0001, [new Uint8Array(4)]);
				new DataView(m.buffer).setUint16(2, 3);
				return m;
			})(),
			// a length that runs past the datagram
			(() => {
				const m = stunMessage(0x0001);
				new DataView(m.buffer).setUint16(2, 8);
				return m;
			})(),
			// an attribute whose value runs past the message length
			stunMessage(0x0001, [
				(() => {
					const a = new Uint8Array(4);
					new DataView(a.buffer).setUint16(2, 40);
					return a;
				})()
			])
		]);
		expect(replies.map(errorOf)).toEqual([400, 400, 400, 400]);
	});

	it('stays silent for non-STUN datagrams, indications, responses and short packets', async () => {
		const replies = await serveUdp(handler, [
			enc('hello'),
			stunMessage(0x0011),
			stunMessage(0x0101),
			stunMessage(0x0001, [], txid, 0xdeadbeef),
			(() => {
				const m = stunMessage(0x0001);
				m[0] = 0xc0;
				return m;
			})()
		]);
		expect(replies).toEqual([]);
	});

	it('adds SOFTWARE when set and drops a client over its budget', async () => {
		const limiter = new PeerLimiter({ limit: 1, windowMs: 60_000 });
		const custom = stunServer({ software: 'edgeport', limiter });
		const replies = await serveUdp(custom, [stunMessage(0x0001), stunMessage(0x0001)]);
		expect(replies.length).toBe(1);
		expect(new TextDecoder().decode(attributes(replies[0]!).get(0x8022)!)).toBe('edgeport');
	});
});

describe('stunServer over TCP', () => {
	const handler = stunServer();

	it('answers several requests on one connection, framed by their own length', async () => {
		const a = stunMessage(0x0001);
		const b = stunMessage(0x0001, [attribute(0x8028, new Uint8Array(4))]);
		const both = new Uint8Array(a.length + b.length);
		both.set(a);
		both.set(b, a.length);
		// split mid-message to exercise the buffering
		const out = await serveTcp(handler, [both.slice(0, 7), both.slice(7)], '203.0.113.9:5555');
		const first = out.slice(0, 32);
		expect(new DataView(first.buffer).getUint16(0)).toBe(0x0101);
		expect(mapped(first).port).toBe(5555);
		expect(out.length).toBe(64);
	});

	it('closes on bytes that are not STUN and when the client is over its budget', async () => {
		expect(await serveTcp(handler, [new Uint8Array(20).fill(0xff)])).toEqual(new Uint8Array(0));
		const limiter = new PeerLimiter({ limit: 1, windowMs: 60_000 });
		const limited = stunServer({ limiter });
		const out = await serveTcp(limited, [stunMessage(0x0001), stunMessage(0x0001)]);
		expect(out.length).toBe(32);
	});

	it('ends without a reply when the client leaves a partial header', async () => {
		expect(await serveTcp(handler, [stunMessage(0x0001).slice(0, 10)])).toEqual(new Uint8Array(0));
	});
});
