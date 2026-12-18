import { describe, expect, it } from 'vitest';
import { connectRaw, type RawSocket } from '../../src/core/index';

// the inbound test worker and its upstreams (test/inbound) are served from the global setup
const HOST = '127.0.0.1';
const CONTROL_PORT = 18793;
const ECHO_HANDOFF = 18788;
const ECHO_PROXY = 18789;
const SINK_PROXY = 18790;
const SUMMARY_HANDOFF = 18794;
const UNROUTED = 18795;

function bytes(n: number, seed = 1): Uint8Array {
	const out = new Uint8Array(n);
	let x = seed;
	for (let i = 0; i < n; i++) {
		x ^= x << 13;
		x ^= x >>> 17;
		x ^= x << 5;
		out[i] = x & 0xff;
	}
	return out;
}

async function readAll(sock: RawSocket): Promise<Uint8Array> {
	const parts: Uint8Array[] = [];
	let total = 0;
	for (let c = await sock.readSome(65536, 20000); c; c = await sock.readSome(65536, 20000)) {
		parts.push(c);
		total += c.length;
	}
	const out = new Uint8Array(total);
	let off = 0;
	for (const p of parts) {
		out.set(p, off);
		off += p.length;
	}
	return out;
}

async function sendAll(sock: RawSocket, data: Uint8Array, chunk = 65536): Promise<void> {
	for (let off = 0; off < data.length; off += chunk) {
		await sock.write(data.subarray(off, off + chunk));
	}
}

async function control(command: string): Promise<number> {
	await using c = await connectRaw({ hostname: HOST, port: CONTROL_PORT });
	await c.write(command);
	const text = new TextDecoder().decode(await readAll(c));
	return Number(text.trim().split(':')[1]);
}

describe('inbound TCP through the connect router', () => {
	it('hands a socket to a Durable Object and echoes 1 MiB byte for byte', async () => {
		const sent = bytes(1 << 20);
		await using sock = await connectRaw({ hostname: HOST, port: ECHO_HANDOFF });
		const reading = readAll(sock);
		await sendAll(sock, sent);
		await sock.closeWrite();
		expect(await reading).toEqual(sent);
	});

	it('reaches an object through its own connect() with the Worker piping', async () => {
		const sent = bytes(64 << 10, 5);
		await using sock = await connectRaw({ hostname: HOST, port: 18796 });
		const reading = readAll(sock);
		await sendAll(sock, sent);
		await sock.closeWrite();
		expect(await reading).toEqual(sent);
	});

	it('keeps the object able to answer after the client half-closes', async () => {
		await using sock = await connectRaw({ hostname: HOST, port: SUMMARY_HANDOFF });
		await sock.write(bytes(100));
		await sock.closeWrite();
		expect(new TextDecoder().decode(await readAll(sock))).toBe('count:100\n');
	});

	it('proxies to an upstream and carries its answer after the client half-closes', async () => {
		await using sock = await connectRaw({ hostname: HOST, port: ECHO_PROXY });
		await sock.write('hello');
		await sock.closeWrite();
		expect(new TextDecoder().decode(await readAll(sock))).toBe('hellobye\n');
	});

	it('proxies 1 MiB equal byte for byte', async () => {
		const sent = bytes(1 << 20, 7);
		await using sock = await connectRaw({ hostname: HOST, port: ECHO_PROXY });
		const reading = readAll(sock);
		await sendAll(sock, sent);
		await sock.closeWrite();
		const got = await reading;
		expect(got.length).toBe(sent.length + 4);
		expect(got.subarray(0, sent.length)).toEqual(sent);
		expect(new TextDecoder().decode(got.subarray(sent.length))).toBe('bye\n');
	});

	it('stalls a fast writer behind a slow reader instead of buffering', async () => {
		const total = 40 << 20;
		await control('reset');
		await using sock = await connectRaw({ hostname: HOST, port: SINK_PROXY });
		const data = bytes(1 << 20, 3);
		for (let i = 0; i < total / data.length; i++) await sock.write(data);
		const consumedWhenWritten = await control('count');
		await sock.closeWrite();
		expect(new TextDecoder().decode(await readAll(sock))).toBe(`got:${total}\n`);
		// the sink reads about 4 MiB/s, so a writer that was never held back would be 40 MiB ahead;
		// what stays in flight is the loopback socket buffers along the three hops
		expect(total - consumedWhenWritten).toBeLessThan(20 << 20);
	});

	it('closes a connection to a port with no handler without a reply', async () => {
		await using sock = await connectRaw({ hostname: HOST, port: UNROUTED });
		await sock.write('anyone there').catch(() => {});
		expect((await readAll(sock).catch(() => new Uint8Array())).length).toBe(0);
	});
});
