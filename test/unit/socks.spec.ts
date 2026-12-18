import { describe, expect, it } from 'vitest';
import { AuthError, ConnectionError, ProtocolError } from '../../src/core/errors';
import type { RuntimeSocket, SocketsModule } from '../../src/core/socket';
import { _socks5With, socks5Server } from '../../src/inbound/index';
import { fakeInbound, flowOf } from '../mock-socket';

const enc = (s: string) => new TextEncoder().encode(s);
const dec = (b: Uint8Array) => new TextDecoder().decode(b);
const tick = () => new Promise((r) => setTimeout(r, 0));

function duplexPair() {
	const ab = new TransformStream<Uint8Array, Uint8Array>();
	const ba = new TransformStream<Uint8Array, Uint8Array>();
	return {
		a: { readable: ba.readable, writable: ab.writable },
		b: { readable: ab.readable, writable: ba.writable }
	};
}

// a loader whose connect() hands back an in-memory upstream, or throws when `fail` is set
function loaderFor(up: ReturnType<typeof duplexPair>['a'], calls: unknown[], fail = false) {
	let closed = 0;
	const socket = {
		...up,
		opened: Promise.resolve({}),
		closed: new Promise<void>(() => {}),
		close: async () => void closed++
	} as unknown as RuntimeSocket;
	return {
		closed: () => closed,
		load: async (): Promise<SocketsModule> => ({
			connect: (address, options) => {
				calls.push(address, options);
				if (fail) throw new Error('refused');
				return socket;
			}
		})
	};
}

const greet = (...methods: number[]) => Uint8Array.of(5, methods.length, ...methods);
const connectRequest = (atyp: number, addr: number[], port = 5432) =>
	Uint8Array.of(5, 1, 0, atyp, ...addr, port >> 8, port & 0xff);
const v4 = connectRequest(1, [10, 0, 0, 5]);

async function session(
	opts: Parameters<typeof _socks5With>[0],
	chunks: Uint8Array[],
	cfg: { fail?: boolean; end?: boolean } = {}
) {
	const up = duplexPair();
	const calls: unknown[] = [];
	const loader = loaderFor(up.a, calls, cfg.fail);
	const f = fakeInbound('tcp', '192.0.2.1:1080');
	const run = Promise.resolve(
		_socks5With(opts, loader.load)(f.socket, flowOf('tcp', '192.0.2.1:1080'), undefined, undefined)
	);
	const outcome = run.then(
		() => undefined,
		(error: unknown) => error
	);
	for (const c of chunks) f.push(c);
	if (cfg.end !== false) f.end();
	return { f, up, calls, loader, run, outcome };
}

describe('socks5Server', () => {
	it('answers the greeting and a CONNECT, dials the destination and relays both ways', async () => {
		const s = await session({}, [greet(0), Uint8Array.of(...v4, ...enc('early'))], { end: false });
		const seen = s.up.b.readable.getReader();
		expect(dec((await seen.read()).value!)).toBe('early');
		expect(s.calls).toEqual([
			{ hostname: '10.0.0.5', port: 5432 },
			{ secureTransport: 'off', allowHalfOpen: true }
		]);
		expect([...s.f.written[0]!]).toEqual([5, 0]);
		expect([...s.f.written[1]!]).toEqual([5, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
		const w = s.up.b.writable.getWriter();
		await w.write(enc('rows'));
		await tick();
		expect(dec(s.f.written[2]!)).toBe('rows');
		s.f.end();
		await w.close();
		await s.run;
		expect(s.loader.closed()).toBe(1);
		expect(s.f.closes).toBe(1);
	});

	it('passes a domain name and an IPv6 literal through to the dial', async () => {
		const name = enc('db.example');
		const a = await session({}, [greet(0), connectRequest(3, [name.length, ...name], 443)]);
		await a.up.b.writable.close();
		await a.run;
		expect(a.calls[0]).toEqual({ hostname: 'db.example', port: 443 });

		const groups = [0x2001, 0xdb8, 0, 0, 0, 0, 0, 1];
		const six = connectRequest(
			4,
			groups.flatMap((g) => [g >> 8, g & 0xff])
		);
		const b = await session({}, [greet(0), six]);
		await b.up.b.writable.close();
		await b.run;
		expect(b.calls[0]).toEqual({ hostname: '2001:db8:0:0:0:0:0:1', port: 5432 });
	});

	it('runs the username and password method and lets a good login through', async () => {
		const ok = Uint8Array.of(1, 3, ...enc('ops'), 3, ...enc('pw!'));
		let seen: unknown[] = [];
		const s = await session(
			{
				authenticate: (user, pass, flow) => {
					seen = [user, pass, flow.port];
					return user === 'ops' && pass === 'pw!';
				}
			},
			[greet(0, 2), ok, v4]
		);
		await s.up.b.writable.close();
		await s.run;
		expect(seen).toEqual(['ops', 'pw!', 1080]);
		expect([...s.f.written[0]!]).toEqual([5, 2]);
		expect([...s.f.written[1]!]).toEqual([1, 0]);
		expect([...s.f.written[2]!]).toEqual([5, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
	});

	it('rejects a bad login with status 1 and an AuthError, and never dials', async () => {
		const bad = Uint8Array.of(1, 3, ...enc('ops'), 2, ...enc('no'));
		const s = await session({ authenticate: () => false }, [greet(2), bad, v4]);
		expect(await s.outcome).toBeInstanceOf(AuthError);
		expect([...s.f.written[1]!]).toEqual([1, 1]);
		expect(s.calls).toEqual([]);
		expect(s.f.closes).toBe(1);
	});

	it('refuses a client that offers no usable method, in either direction', async () => {
		const noAuth = await session({ authenticate: () => true }, [greet(0)]);
		expect(await noAuth.outcome).toBeInstanceOf(ProtocolError);
		expect([...noAuth.f.written[0]!]).toEqual([5, 0xff]);
		const needAuth = await session({}, [greet(2)]);
		expect(await needAuth.outcome).toBeInstanceOf(ProtocolError);
		expect([...needAuth.f.written[0]!]).toEqual([5, 0xff]);
	});

	it('refuses an unknown authentication sub-negotiation version', async () => {
		const s = await session({ authenticate: () => true }, [
			greet(2),
			Uint8Array.of(2, 1, 65, 1, 66)
		]);
		expect(await s.outcome).toBeInstanceOf(ProtocolError);
	});

	it('answers connection-not-allowed when the destination filter refuses', async () => {
		let asked: unknown[] = [];
		const s = await session(
			{
				allow: (host, port, flow) => {
					asked = [host, port, flow.port];
					return false;
				}
			},
			[greet(0), v4]
		);
		expect(await s.outcome).toBeInstanceOf(ProtocolError);
		expect(asked).toEqual(['10.0.0.5', 5432, 1080]);
		expect(s.f.written[1]![1]).toBe(2);
		expect(s.calls).toEqual([]);
	});

	it('answers host-unreachable when the upstream cannot be opened', async () => {
		const s = await session({}, [greet(0), v4], { fail: true });
		expect(await s.outcome).toBeInstanceOf(ConnectionError);
		expect(s.f.written[1]![1]).toBe(4);
		expect(s.f.closes).toBe(1);
	});

	it('answers command-not-supported and address-type-not-supported', async () => {
		const bind = await session({}, [greet(0), Uint8Array.of(5, 2, 0, 1, 1, 2, 3, 4, 0, 80)]);
		expect(await bind.outcome).toBeInstanceOf(ProtocolError);
		expect(bind.f.written[1]![1]).toBe(7);
		const odd = await session({}, [greet(0), Uint8Array.of(5, 1, 0, 9)]);
		expect(await odd.outcome).toBeInstanceOf(ProtocolError);
		expect(odd.f.written[1]![1]).toBe(8);
	});

	it('refuses SOCKS4 and a client that leaves mid-handshake', async () => {
		const four = await session({}, [Uint8Array.of(4, 1, 0, 80, 1, 2, 3, 4, 0)]);
		expect(await four.outcome).toBeInstanceOf(ProtocolError);
		const cut = await session({}, [greet(0)]);
		expect(await cut.outcome).toBeInstanceOf(ConnectionError);
	});

	it('builds a handler from the public factory when it has a control or open: true', () => {
		expect(typeof socks5Server({ authenticate: () => true })).toBe('function');
		expect(typeof socks5Server({ allow: () => true })).toBe('function');
		expect(typeof socks5Server({ open: true, connectTimeoutMs: 1 })).toBe('function');
	});

	it('refuses to build with no authenticate, allow or open, which would be an open proxy', () => {
		expect(() => socks5Server()).toThrow(ProtocolError);
		expect(() => socks5Server({ connectTimeoutMs: 1 })).toThrow(ProtocolError);
	});
});
