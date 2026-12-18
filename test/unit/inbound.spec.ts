import { describe, expect, it } from 'vitest';
import { ConnectionError, ProtocolError } from '../../src/core/errors';
import type { RuntimeSocket, SocketsModule } from '../../src/core/socket';
import {
	_proxyWith,
	_udpReturnBridge,
	createConnectRouter,
	handOff,
	limitPeers,
	MAX_DATAGRAM_BYTES,
	parseBinaryAddress,
	peerHost,
	PeerLimiter,
	pipe,
	proxyHeader,
	proxyTo,
	splitAddress,
	udpBridge,
	UdpFlows,
	UdpNoFlowError,
	UdpPayloadTooLargeError,
	udpResponder,
	type FlowInfo,
	type InboundSocket,
	type UdpTarget
} from '../../src/inbound/index';
import { fakeDatagramInbound, fakeInbound, serveUdp } from '../mock-socket';

const enc = (s: string) => new TextEncoder().encode(s);
const dec = (b: Uint8Array) => new TextDecoder().decode(b);

describe('splitAddress', () => {
	it('splits ipv4, bracketed ipv6 and rejects the rest', () => {
		expect(splitAddress('10.0.0.1:8788')).toEqual({ host: '10.0.0.1', port: 8788 });
		expect(splitAddress('[2001:db8::1]:9000')).toEqual({ host: '2001:db8::1', port: 9000 });
		expect(splitAddress(undefined)).toBeNull();
		expect(splitAddress('no-port')).toBeNull();
		expect(splitAddress('host:notaport')).toBeNull();
		expect(splitAddress('host:70000')).toBeNull();
	});
});

describe('createConnectRouter', () => {
	it('dispatches tcp and udp by port with the flow facts', async () => {
		const seen: string[] = [];
		const router = createConnectRouter<{ name: string }>({
			tcp: { 7000: (_s, flow, env) => void seen.push(`tcp ${flow.port} ${env.name}`) },
			udp: {
				7000: (_s, flow) =>
					void seen.push(`udp ${flow.port} ${flow.remoteAddress} ${flow.localAddress}`)
			}
		});
		await router(fakeInbound('tcp', '198.51.100.1:7000').socket, { name: 'e' }, {});
		await router(fakeInbound('udp', '198.51.100.1:7000').socket, { name: 'e' }, {});
		expect(seen).toEqual(['tcp 7000 e', 'udp 7000 203.0.113.9:5555 198.51.100.1:7000']);
	});

	it('passes an empty remoteAddress when the platform sent none', async () => {
		let got: FlowInfo | undefined;
		const router = createConnectRouter({
			tcp: {
				1: (_s, flow) => {
					got = flow;
				}
			}
		});
		await router(fakeInbound('tcp', '[::1]:1', null).socket, undefined, undefined);
		expect(got?.remoteAddress).toBe('');
		expect(got?.protocol).toBe('tcp');
	});

	it('closes an unknown port, a missing table and a missing localAddress without a reply', async () => {
		const router = createConnectRouter({ tcp: { 1: () => {} } });
		for (const [proto, addr] of [
			['tcp', '1.1.1.1:2'],
			['udp', '1.1.1.1:1'],
			['tcp', undefined],
			['tcp', 'garbage']
		] as const) {
			const f = fakeInbound(proto, addr);
			await router(f.socket, undefined, undefined);
			expect(f.closes).toBe(1);
			expect(f.written).toEqual([]);
		}
	});

	it('does not match inherited table keys', async () => {
		const router = createConnectRouter({ tcp: {} });
		const f = fakeInbound('tcp', '1.1.1.1:0');
		await router(f.socket, undefined, undefined);
		expect(f.closes).toBe(1);
	});

	it('closes the socket when opened rejects', async () => {
		const router = createConnectRouter({ tcp: { 1: () => {} } });
		const f = fakeInbound('tcp', '1.1.1.1:1');
		(f.socket as unknown as { opened: Promise<never> }).opened = Promise.reject(new Error('gone'));
		await router(f.socket, undefined, undefined);
		expect(f.closes).toBe(1);
	});

	it('lets a handler error reject the invocation', async () => {
		const router = createConnectRouter({
			tcp: {
				1: () => {
					throw new Error('boom');
				}
			}
		});
		await expect(
			router(fakeInbound('tcp', '1.1.1.1:1').socket, undefined, undefined)
		).rejects.toThrow('boom');
	});
});

// two in-memory duplex ends, a on one side and b on the other
function duplexPair() {
	const ab = new TransformStream<Uint8Array, Uint8Array>();
	const ba = new TransformStream<Uint8Array, Uint8Array>();
	return {
		a: { readable: ba.readable, writable: ab.writable },
		b: { readable: ab.readable, writable: ba.writable }
	};
}

async function drain(readable: ReadableStream<Uint8Array>): Promise<Uint8Array> {
	const parts: Uint8Array[] = [];
	for await (const c of readable) parts.push(c);
	const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
	let off = 0;
	for (const p of parts) {
		out.set(p, off);
		off += p.length;
	}
	return out;
}

describe('pipe', () => {
	it('carries a 1 MiB transfer both ways byte for byte', async () => {
		const left = duplexPair(); // client <-> a
		const right = duplexPair(); // b <-> server
		const piping = pipe(left.b, right.a);
		const data = new Uint8Array(1 << 20).map((_, i) => (i * 31 + 7) & 0xff);
		const back = new Uint8Array(1 << 20).map((_, i) => (i * 17 + 3) & 0xff);

		const clientWrites = (async () => {
			const w = left.a.writable.getWriter();
			for (let o = 0; o < data.length; o += 65536) await w.write(data.subarray(o, o + 65536));
			await w.close();
		})();
		const serverWrites = (async () => {
			const w = right.b.writable.getWriter();
			for (let o = 0; o < back.length; o += 65536) await w.write(back.subarray(o, o + 65536));
			await w.close();
		})();
		const [atServer, atClient] = await Promise.all([
			drain(right.b.readable),
			drain(left.a.readable)
		]);
		await Promise.all([clientWrites, serverWrites, piping]);
		expect(atServer).toEqual(data);
		expect(atClient).toEqual(back);
	});

	it('keeps the other direction running after one side half-closes', async () => {
		const left = duplexPair();
		const right = duplexPair();
		const piping = pipe(left.b, right.a);
		const request = left.a.writable.getWriter();
		await request.write(enc('ping'));
		await request.close(); // the client's end of stream, before any reply
		const server = right.b.readable.getReader();
		expect(dec((await server.read()).value!)).toBe('ping');
		expect((await server.read()).done).toBe(true); // the end reached the server
		const reply = right.b.writable.getWriter();
		await reply.write(enc('pong'));
		await reply.close();
		expect(dec(await drain(left.a.readable))).toBe('pong');
		await piping;
	});

	it('stalls the writer while the reader is not reading', async () => {
		const left = duplexPair();
		const right = duplexPair();
		void pipe(left.b, right.a).catch(() => {});
		const w = left.a.writable.getWriter();
		const chunk = new Uint8Array(64 * 1024);
		let accepted = 0;
		for (let i = 0; i < 400; i++) void w.write(chunk).then(() => accepted++);
		await tick();
		await tick();
		const stalledAt = accepted;
		// nothing reads at the far end, so only what the three queues hold was accepted
		expect(stalledAt).toBeLessThan(20);
		// reading drains it again
		void drain(right.b.readable);
		await new Promise((r) => setTimeout(r, 50));
		expect(accepted).toBeGreaterThan(stalledAt);
	});

	it('rejects with a ConnectionError and aborts both directions when one fails', async () => {
		const left = duplexPair();
		const right = duplexPair();
		const piping = pipe(left.b, right.a);
		const settled = piping.then(
			() => null,
			(e) => e
		);
		await left.a.writable.abort(new Error('reset by peer'));
		const err = await settled;
		expect(err).toBeInstanceOf(ConnectionError);
		expect((err as ConnectionError).cause).toBeInstanceOf(Error);
		// the server's read side no longer waits for more data
		const outcome = await Promise.race([
			right.b.readable
				.getReader()
				.read()
				.then(
					() => 'ended',
					() => 'errored'
				),
			new Promise((r) => setTimeout(() => r('hung'), 1000))
		]);
		expect(outcome).not.toBe('hung');
	});
});

describe('handOff', () => {
	it('gives the socket to the named method and stays pending until it returns', async () => {
		const received: InboundSocket[] = [];
		let release!: () => void;
		const held = new Promise<void>((r) => (release = r));
		const target = {
			accept: async (s: InboundSocket) => {
				received.push(s);
			},
			serve: async (s: InboundSocket) => {
				received.push(s);
				await held;
			}
		};
		const f = fakeInbound('tcp', '1.1.1.1:1');
		await handOff(() => target)(f.socket, flowOf('tcp'), undefined, undefined);
		let done = false;
		const serving = Promise.resolve(
			handOff(() => target, 'serve')(f.socket, flowOf('tcp'), undefined, undefined)
		);
		void serving.then(() => (done = true));
		await Promise.resolve();
		expect(received).toEqual([f.socket, f.socket]);
		expect(done).toBe(false);
		release();
		await serving;
		expect(done).toBe(true);
	});

	it('passes the flow after the socket so the object knows the peer', async () => {
		const seen: unknown[][] = [];
		const target = { accept: (...args: unknown[]) => void seen.push(args) };
		const f = fakeInbound('tcp', '1.1.1.1:1');
		await handOff(() => target)(f.socket, flowOf('tcp'), undefined, undefined);
		expect(seen).toEqual([[f.socket, flowOf('tcp')]]);
	});

	it('hands the pick function the flow and the env', async () => {
		let args: unknown[] = [];
		const handler = handOff<{ k: number }>((flow, env) => {
			args = [flow.port, env.k];
			return { accept: () => {} };
		});
		await handler(fakeInbound('tcp', '1.1.1.1:9').socket, flowOf('tcp', 9), { k: 4 }, undefined);
		expect(args).toEqual([9, 4]);
	});
});

function flowOf(protocol: 'tcp' | 'udp', port = 1): FlowInfo {
	return { protocol, port, localAddress: `1.1.1.1:${port}`, remoteAddress: '203.0.113.9:5555' };
}

// a loader whose connect() returns a socket backed by an in-memory upstream
function fakeLoader(upstream: ReturnType<typeof duplexPair>['b'], calls: unknown[] = []) {
	let closed = 0;
	const socket = {
		readable: upstream.readable,
		writable: upstream.writable,
		opened: Promise.resolve({}),
		closed: new Promise<void>(() => {}),
		close: async () => void closed++,
		startTls: () => {
			throw new Error('unused');
		}
	} as RuntimeSocket;
	return {
		closed: () => closed,
		load: async (): Promise<SocketsModule> => ({
			connect: (address, options) => {
				calls.push(address, options);
				return socket;
			}
		})
	};
}

describe('proxyTo', () => {
	it('opens the upstream with allowHalfOpen, pipes both ways and closes both sockets', async () => {
		const up = duplexPair();
		const calls: unknown[] = [];
		const loader = fakeLoader(up.a, calls);
		const handler = _proxyWith({ hostname: 'db.internal', port: 5432 }, loader.load);
		const f = fakeInbound('tcp', '1.1.1.1:1');
		const serving = handler(f.socket, flowOf('tcp'), undefined, undefined);

		f.push(enc('query'));
		f.end();
		const seen = up.b.readable.getReader();
		expect(dec((await seen.read()).value!)).toBe('query');
		expect((await seen.read()).done).toBe(true);
		const w = up.b.writable.getWriter();
		await w.write(enc('rows'));
		await w.close();
		await serving;

		expect(calls).toEqual([
			{ hostname: 'db.internal', port: 5432 },
			{ secureTransport: 'off', allowHalfOpen: true }
		]);
		expect(dec(f.written[0]!)).toBe('rows');
		expect(loader.closed()).toBe(1);
		expect(f.closes).toBe(1);
	});

	it('picks the upstream per connection', async () => {
		const up = duplexPair();
		const calls: unknown[] = [];
		const loader = fakeLoader(up.a, calls);
		const handler = _proxyWith<{ host: string }>(
			(flow, env) => ({ hostname: env.host, port: flow.port + 1 }),
			loader.load
		);
		const f = fakeInbound('tcp', '1.1.1.1:5');
		f.end();
		const serving = handler(f.socket, flowOf('tcp', 5), { host: 'x.test' }, undefined);
		await up.b.writable.close();
		await serving;
		expect(calls[0]).toEqual({ hostname: 'x.test', port: 6 });
	});

	it('fails with a ConnectionError when the runtime has no sockets module', async () => {
		const handler = _proxyWith({ hostname: 'h', port: 1 }, async () => {
			throw new Error('no module');
		});
		await expect(
			handler(fakeInbound('tcp', '1.1.1.1:1').socket, flowOf('tcp'), undefined, undefined)
		).rejects.toBeInstanceOf(ConnectionError);
	});
});

describe('UdpFlows', () => {
	it('replies to an open flow and frames each datagram', async () => {
		const flows = new UdpFlows();
		const stream = flows.open('a:1');
		flows.reply('a:1', enc('hi'));
		flows.reply('a:1', new Uint8Array(0));
		const r = stream.getReader();
		expect([...(await r.read()).value!]).toEqual([0, 2, 104, 105]);
		expect([...(await r.read()).value!]).toEqual([0, 0]);
		expect(flows.has('a:1')).toBe(true);
		expect(flows.size).toBe(1);
	});

	it('throws UdpNoFlowError for a client with no open flow, before and after close', () => {
		const flows = new UdpFlows();
		expect(() => flows.reply('nobody:1', enc('x'))).toThrow(UdpNoFlowError);
		flows.open('a:1');
		flows.close('a:1');
		flows.close('a:1'); // closing twice is safe
		let err: unknown;
		try {
			flows.reply('a:1', enc('x'));
		} catch (e) {
			err = e;
		}
		expect(err).toBeInstanceOf(UdpNoFlowError);
		expect(err).toBeInstanceOf(ConnectionError);
		expect((err as UdpNoFlowError).remoteAddress).toBe('a:1');
	});

	it('refuses a payload over the limit with a typed error and accepts exactly the limit', () => {
		const flows = new UdpFlows();
		flows.open('a:1');
		flows.reply('a:1', new Uint8Array(MAX_DATAGRAM_BYTES));
		let err: unknown;
		try {
			flows.reply('a:1', new Uint8Array(MAX_DATAGRAM_BYTES + 1));
		} catch (e) {
			err = e;
		}
		expect(err).toBeInstanceOf(UdpPayloadTooLargeError);
		expect(err).toBeInstanceOf(ProtocolError);
		expect((err as UdpPayloadTooLargeError).size).toBe(1201);
		expect((err as UdpPayloadTooLargeError).limit).toBe(1200);
		// the size check comes first, so an oversize reply to a missing flow reports the size
		expect(() => flows.reply('nobody:1', new Uint8Array(2000))).toThrow(UdpPayloadTooLargeError);
	});

	it('drops the flow when the reader cancels, and a new open supersedes an old one', async () => {
		const flows = new UdpFlows();
		const first = flows.open('a:1');
		await first.cancel();
		expect(flows.has('a:1')).toBe(false);
		const old = flows.open('b:1');
		const fresh = flows.open('b:1'); // the same client opened a new flow
		expect((await old.getReader().read()).done).toBe(true);
		await old.cancel().catch(() => {});
		expect(flows.has('b:1')).toBe(true); // cancelling the superseded stream kept the new one
		flows.reply('b:1', enc('z'));
		expect((await fresh.getReader().read()).value).toBeDefined();
	});
});

// an in-memory stand-in for a Durable Object stub
function objectWith(flows: UdpFlows, onDatagram: (p: Uint8Array, f: FlowInfo) => void) {
	const log: string[] = [];
	const target: UdpTarget = {
		openFlow: (flow) => {
			log.push(`open ${flow.remoteAddress}`);
			return flows.open(flow.remoteAddress);
		},
		datagram: (payload, flow) => onDatagram(payload, flow),
		closeFlow: (flow) => {
			log.push(`close ${flow.remoteAddress}`);
			flows.close(flow.remoteAddress);
		}
	};
	return { target, log };
}

const tick = () => new Promise((r) => setTimeout(r, 0));

describe('udpBridge', () => {
	it('writes replies on the flow in order, and each datagram is its own chunk', async () => {
		const flows = new UdpFlows();
		const { target, log } = objectWith(flows, (p, f) => {
			flows.reply(f.remoteAddress, p);
			flows.reply(f.remoteAddress, enc('!'));
		});
		const f = fakeInbound('udp', '1.1.1.1:9000');
		const run = udpBridge(() => target)(f.socket, flowOf('udp', 9000), undefined, undefined);
		f.push(enc('one'));
		f.push(enc('two'));
		await tick();
		await tick();
		f.end();
		await run;
		expect(f.written.map(dec)).toEqual(['one', '!', 'two', '!']);
		expect(log).toEqual(['open 203.0.113.9:5555', 'close 203.0.113.9:5555']);
	});

	it('lets the object push to a client with no datagram of its own pending', async () => {
		const flows = new UdpFlows();
		const { target } = objectWith(flows, () => {});
		const f = fakeInbound('udp', '1.1.1.1:9000');
		const run = udpBridge(() => target)(f.socket, flowOf('udp', 9000), undefined, undefined);
		f.push(enc('hello'));
		await tick();
		flows.reply('203.0.113.9:5555', enc('tick'));
		await tick();
		await tick();
		expect(f.written.map(dec)).toEqual(['tick']);
		f.end();
		await run;
		expect(() => flows.reply('203.0.113.9:5555', enc('late'))).toThrow(UdpNoFlowError);
	});

	it('delivers an empty datagram and does not take it for the end of the flow', async () => {
		const seen: number[] = [];
		const flows = new UdpFlows();
		const { target } = objectWith(flows, (p) => void seen.push(p.length));
		const f = fakeInbound('udp', '1.1.1.1:9000');
		const run = udpBridge(() => target)(f.socket, flowOf('udp', 9000), undefined, undefined);
		f.push(new Uint8Array(0));
		f.push(enc('x'));
		await tick();
		f.end();
		await run;
		expect(seen).toEqual([0, 1]);
	});

	it('ends the flow and rejects when the object throws on a datagram', async () => {
		const flows = new UdpFlows();
		const { target, log } = objectWith(flows, () => {
			throw new Error('object failed');
		});
		const f = fakeInbound('udp', '1.1.1.1:9000');
		const run = udpBridge(() => target)(f.socket, flowOf('udp', 9000), undefined, undefined);
		f.push(enc('x'));
		await expect(run).rejects.toThrow('object failed');
		expect(log.at(-1)).toBe('close 203.0.113.9:5555');
	});

	it('rejects with a ConnectionError when the flow cannot be written', async () => {
		const flows = new UdpFlows();
		const { target } = objectWith(flows, (p, f) => flows.reply(f.remoteAddress, p));
		const f = fakeInbound('udp', '1.1.1.1:9000');
		(f.socket as { writable: WritableStream<Uint8Array> }).writable = new WritableStream({
			write() {
				throw new Error('flow closed');
			}
		});
		const run = udpBridge(() => target)(f.socket, flowOf('udp', 9000), undefined, undefined);
		f.push(enc('x'));
		await expect(run).rejects.toBeInstanceOf(ConnectionError);
	});

	it('reassembles a reply that the stream split across chunks', async () => {
		// the object's stream hands back framed bytes in arbitrary pieces
		const framed = new Uint8Array([0, 5, 104, 101, 108, 108, 111, 0, 1, 33]);
		let ctl!: ReadableStreamDefaultController<Uint8Array>;
		const replies = new ReadableStream<Uint8Array>({ start: (c) => (ctl = c) });
		const target: UdpTarget = { openFlow: () => replies, datagram: () => {} };
		const f = fakeInbound('udp', '1.1.1.1:9000');
		const run = udpBridge(() => target)(f.socket, flowOf('udp', 9000), undefined, undefined);
		f.push(enc('go'));
		await tick();
		for (const piece of [framed.subarray(0, 1), framed.subarray(1, 4), framed.subarray(4)]) {
			ctl.enqueue(piece);
			await tick();
		}
		f.end();
		await run;
		expect(f.written.map(dec)).toEqual(['hello', '!']);
	});
});

describe('udpBridge over Datagram chunks', () => {
	it('reads the payload from data and writes Datagram instances', async () => {
		const flows = new UdpFlows();
		const seen: string[] = [];
		const { target } = objectWith(flows, (p, f) => {
			seen.push(dec(p));
			flows.reply(f.remoteAddress, p);
		});
		const f = fakeDatagramInbound('1.1.1.1:9000');
		const run = udpBridge(() => target)(f.socket, flowOf('udp', 9000), undefined, undefined);
		f.push(enc('one'));
		f.push(new Uint8Array(0));
		f.push(enc('two'));
		await tick();
		await tick();
		flows.reply('203.0.113.9:5555', enc('pushed'));
		await tick();
		f.end();
		await run;
		expect(seen).toEqual(['one', '', 'two']);
		expect(f.written.map(dec)).toEqual(['one', '', 'two', 'pushed']);
	});

	it('ends cleanly when the flow closes before any datagram', async () => {
		const flows = new UdpFlows();
		const { target, log } = objectWith(flows, () => {});
		const f = fakeDatagramInbound('1.1.1.1:9000');
		const run = udpBridge(() => target)(f.socket, flowOf('udp', 9000), undefined, undefined);
		f.end();
		await run;
		expect(f.written).toEqual([]);
		expect(log).toEqual(['open 203.0.113.9:5555', 'close 203.0.113.9:5555']);
	});

	it('serves the return-value variant in the same shape', async () => {
		const f = fakeDatagramInbound('1.1.1.1:9001');
		const run = _udpReturnBridge(() => ({
			datagram: (p) => (p.length === 1 ? undefined : [p, p])
		}))(f.socket, flowOf('udp', 9001), undefined, undefined);
		f.push(enc('a'));
		f.push(enc('bb'));
		await tick();
		f.end();
		await run;
		expect(f.written.map(dec)).toEqual(['bb', 'bb']);
	});
});

describe('return-value variant', () => {
	it('writes the returned reply or replies and nothing for void', async () => {
		const f = fakeInbound('udp', '1.1.1.1:9001');
		const run = _udpReturnBridge(() => ({
			datagram: (p) => (p.length === 1 ? undefined : p.length === 2 ? p : [p, p])
		}))(f.socket, flowOf('udp', 9001), undefined, undefined);
		f.push(enc('a'));
		f.push(enc('bb'));
		f.push(enc('ccc'));
		await tick();
		f.end();
		await run;
		expect(f.written.map(dec)).toEqual(['bb', 'ccc', 'ccc']);
	});

	it('refuses an oversize reply with the typed error', async () => {
		const f = fakeInbound('udp', '1.1.1.1:9001');
		const run = _udpReturnBridge(() => ({ datagram: () => new Uint8Array(1201) }))(
			f.socket,
			flowOf('udp', 9001),
			undefined,
			undefined
		);
		f.push(enc('a'));
		await expect(run).rejects.toBeInstanceOf(UdpPayloadTooLargeError);
	});
});

describe('udpResponder', () => {
	it('writes what the function returns and stays silent for nothing', async () => {
		const handler = udpResponder<{ k: string }>((p, flow, env) =>
			p.length === 0 ? undefined : p.length === 1 ? null : [enc(`${env.k}${flow.port}`), p]
		);
		const f = fakeInbound('udp', '1.1.1.1:9002');
		const run = handler(f.socket, flowOf('udp', 9002), { k: 'k' }, undefined);
		f.push(new Uint8Array(0));
		f.push(enc('a'));
		f.push(enc('bb'));
		await tick();
		f.end();
		await run;
		expect(f.written.map(dec)).toEqual(['k9002', 'bb']);
	});

	it('returns a single datagram as one reply, awaiting an async function', async () => {
		const replies = await serveUdp(
			udpResponder(async (p) => p),
			[enc('x'), enc('y')]
		);
		expect(replies.map(dec)).toEqual(['x', 'y']);
	});

	it('refuses a reply over the datagram limit with the typed error', async () => {
		const handler = udpResponder(() => new Uint8Array(1201));
		await expect(serveUdp(handler, [enc('a')])).rejects.toBeInstanceOf(UdpPayloadTooLargeError);
	});

	it('drops a datagram from a client over its limiter budget', async () => {
		const limiter = new PeerLimiter({ limit: 2, windowMs: 60_000 });
		const replies = await serveUdp(
			udpResponder((p) => p, { limiter }),
			[enc('1'), enc('2'), enc('3')]
		);
		expect(replies.map(dec)).toEqual(['1', '2']);
	});
});

describe('PeerLimiter', () => {
	it('counts hits per host in a fixed window and reports the peer count', () => {
		let now = 0;
		const limiter = new PeerLimiter({ limit: 2, windowMs: 1000, now: () => now });
		expect(peerHost('203.0.113.9:5555')).toBe('203.0.113.9');
		expect(peerHost('[2001:db8::1]:9')).toBe('2001:db8::1');
		expect(peerHost('nohost')).toBe('nohost');
		expect(peerHost('')).toBe('');
		expect([1, 2, 3].map(() => limiter.allow('203.0.113.9:1'))).toEqual([true, true, false]);
		// the source port does not matter; another host has its own budget
		expect(limiter.allow('203.0.113.9:2')).toBe(false);
		expect(limiter.allow('203.0.113.10:1')).toBe(true);
		expect(limiter.size).toBe(2);
		now = 1000;
		expect(limiter.allow('203.0.113.9:1')).toBe(true);
	});

	it('forgets one peer or all, and drops the oldest when the table is full', () => {
		const limiter = new PeerLimiter({ limit: 1, windowMs: 60_000, maxPeers: 2 });
		limiter.allow('a:1');
		limiter.allow('b:1');
		limiter.allow('c:1');
		expect(limiter.size).toBe(2);
		// a was evicted, so it starts over
		expect(limiter.allow('a:1')).toBe(true);
		expect(limiter.allow('b:1')).toBe(true);
		limiter.reset('b:9');
		expect(limiter.allow('b:1')).toBe(true);
		limiter.reset();
		expect(limiter.size).toBe(0);
	});

	it('defaults to the system clock and a 10,000-peer table', () => {
		const limiter = new PeerLimiter({ limit: 1, windowMs: 60_000 });
		expect(limiter.allow('x:1')).toBe(true);
		expect(limiter.allow('x:1')).toBe(false);
	});
});

describe('limitPeers', () => {
	it('closes a client over budget without calling the handler', async () => {
		const limiter = new PeerLimiter({ limit: 1, windowMs: 60_000 });
		let calls = 0;
		const handler = limitPeers(limiter, () => void calls++);
		const a = fakeInbound('tcp', '1.1.1.1:1');
		const b = fakeInbound('tcp', '1.1.1.1:1');
		await handler(a.socket, flowOf('tcp'), undefined, undefined);
		await handler(b.socket, flowOf('tcp'), undefined, undefined);
		expect(calls).toBe(1);
		expect(a.closes).toBe(0);
		expect(b.closes).toBe(1);
	});
});

describe('proxyHeader', () => {
	const hex = (b: Uint8Array) => [...b].map((x) => x.toString(16).padStart(2, '0')).join('');

	it('writes the version 1 text line for IPv4 and IPv6', () => {
		const v4 = proxyHeader({ version: 1, client: '203.0.113.9:5555', server: '192.0.2.1:7000' });
		expect(dec(v4)).toBe('PROXY TCP4 203.0.113.9 192.0.2.1 5555 7000\r\n');
		const v6 = proxyHeader({
			version: 1,
			client: '[2001:db8::1]:40000',
			server: '[2001:db8::2]:7000'
		});
		expect(dec(v6)).toBe('PROXY TCP6 2001:db8:0:0:0:0:0:1 2001:db8:0:0:0:0:0:2 40000 7000\r\n');
	});

	it('writes the version 2 binary header with the signature, family and ports', () => {
		const v4 = proxyHeader({ version: 2, client: '203.0.113.9:5555', server: '192.0.2.1:7000' });
		expect(hex(v4)).toBe(
			'0d0a0d0a000d0a515549540a' + '2111' + '000c' + 'cb007109' + 'c0000201' + '15b3' + '1b58'
		);
		const v6 = proxyHeader({ version: 2, client: '[2001:db8::1]:1', server: '[2001:db8::2]:2' });
		expect(v6.length).toBe(16 + 36);
		expect(v6[13]).toBe(0x21);
		expect(v6[15]).toBe(36);
	});

	it('falls back to UNKNOWN and LOCAL when an address is missing, not an IP, or mixed', () => {
		const cases = [
			{ client: undefined, server: '192.0.2.1:7000' },
			{ client: 'host.example:1', server: '192.0.2.1:7000' },
			{ client: '203.0.113.9:1', server: '[2001:db8::2]:7000' }
		];
		for (const c of cases) {
			expect(dec(proxyHeader({ version: 1, ...c }))).toBe('PROXY UNKNOWN\r\n');
			const local = proxyHeader({ version: 2, ...c });
			expect(local.length).toBe(16);
			expect(local[12]).toBe(0x20);
			expect(local[13]).toBe(0);
		}
	});
});

describe('parseBinaryAddress', () => {
	it('parses IPv4 and IPv6, folds IPv4-mapped to IPv4 and rejects the rest', () => {
		expect(parseBinaryAddress('203.0.113.9:5555')).toEqual({
			family: 4,
			bytes: Uint8Array.of(203, 0, 113, 9),
			port: 5555
		});
		expect(parseBinaryAddress('[::1]:9')?.family).toBe(6);
		expect(parseBinaryAddress('[::ffff:10.0.0.1]:9')).toEqual({
			family: 4,
			bytes: Uint8Array.of(10, 0, 0, 1),
			port: 9
		});
		expect(parseBinaryAddress('host.example:9')).toBeNull();
		expect(parseBinaryAddress('10.0.0.1')).toBeNull();
		expect(parseBinaryAddress(undefined)).toBeNull();
	});
});

describe('proxyTo with a PROXY header', () => {
	it('builds a handler from the public factory with the option set', () => {
		expect(typeof proxyTo({ hostname: 'h', port: 1, proxyProtocol: 2 })).toBe('function');
	});

	it.each([1, 2] as const)(
		'writes the version %i header before the client bytes',
		async (version) => {
			const up = duplexPair();
			const loader = fakeLoader(up.a);
			const handler = _proxyWith(
				{ hostname: 'db.internal', port: 5432, proxyProtocol: version },
				loader.load
			);
			const f = fakeInbound('tcp', '1.1.1.1:1');
			const serving = handler(f.socket, flowOf('tcp', 7000), undefined, undefined);
			f.push(enc('query'));
			f.end();
			const seen = up.b.readable.getReader();
			const header = (await seen.read()).value!;
			const expected = proxyHeader({
				version,
				client: '203.0.113.9:5555',
				server: '1.1.1.1:7000'
			});
			expect([...header.slice(0, expected.length)]).toEqual([...expected]);
			const rest =
				header.length > expected.length
					? header.slice(expected.length)
					: (await seen.read()).value!;
			expect(dec(rest)).toBe('query');
			await up.b.writable.close();
			await serving;
		}
	);
});
