import { describe, expect, it } from 'vitest';
import { AuthError, ConnectionError, ProtocolError } from '../../src/core/errors';
import type { FlowInfo } from '../../src/inbound/types';
import { dynamicForward, localForward, type SshChannelHandle } from '../../src/ssh/index';
import { fakeInbound } from '../mock-socket';

const enc = (s: string) => new TextEncoder().encode(s);
const dec = (b: Uint8Array) => new TextDecoder().decode(b);
const flow: FlowInfo = {
	protocol: 'tcp',
	port: 1080,
	localAddress: '1.1.1.1:1080',
	remoteAddress: '203.0.113.9:5555'
};

// a channel whose far end the test drives: `serve` pushes remote bytes, `sent` collects stdin
function fakeChannel() {
	let ctl!: ReadableStreamDefaultController<Uint8Array>;
	const sent: Uint8Array[] = [];
	const state = { eof: 0, closed: 0 };
	const handle = {
		stdout: new ReadableStream<Uint8Array>({ start: (c) => (ctl = c) }),
		stderr: new ReadableStream<Uint8Array>(),
		write: async (d: Uint8Array | string) => void sent.push(typeof d === 'string' ? enc(d) : d),
		eof: async () => void state.eof++,
		close: async () => void state.closed++,
		exit: new Promise<never>(() => {}),
		[Symbol.asyncDispose]: async () => {}
	} as unknown as SshChannelHandle;
	return {
		handle,
		push: (s: string) => ctl.enqueue(enc(s)),
		endRemote: () => ctl.close(),
		sent,
		state
	};
}

function forwarder(ch: ReturnType<typeof fakeChannel>, calls: [string, number][] = []) {
	return {
		forwardOut: async (host: string, port: number) => {
			calls.push([host, port]);
			return ch.handle;
		}
	};
}

const tick = () => new Promise((r) => setTimeout(r, 5));

describe('localForward', () => {
	it('carries bytes both ways to the fixed target and ends both sides', async () => {
		const ch = fakeChannel();
		const calls: [string, number][] = [];
		const f = fakeInbound('tcp', '1.1.1.1:15432');
		const run = localForward({ host: '10.0.0.5', port: 5432 }, { session: forwarder(ch, calls) })(
			f.socket,
			flow,
			undefined,
			undefined
		);
		f.push(enc('select 1'));
		ch.push('row');
		await tick();
		f.end();
		ch.endRemote();
		await run;
		expect(calls).toEqual([['10.0.0.5', 5432]]);
		expect(ch.sent.map(dec)).toEqual(['select 1']);
		expect(f.written.map(dec)).toEqual(['row']);
		expect(ch.state.eof).toBe(1);
		expect(ch.state.closed).toBe(1);
		expect(f.closes).toBe(1);
	});

	it('takes the session from a function with the flow and env', async () => {
		const ch = fakeChannel();
		const f = fakeInbound('tcp', '1.1.1.1:15432');
		let args: unknown[] = [];
		const run = localForward<{ k: number }>(
			{ host: 'h', port: 1 },
			{
				session: async (fl, env) => {
					args = [fl.port, env.k];
					return forwarder(ch);
				}
			}
		)(f.socket, flow, { k: 7 }, undefined);
		f.end();
		ch.endRemote();
		await run;
		expect(args).toEqual([1080, 7]);
	});

	it('closes the channel and rejects when the client resets', async () => {
		const ch = fakeChannel();
		const f = fakeInbound('tcp', '1.1.1.1:15432');
		const run = Promise.resolve(
			localForward({ host: 'h', port: 1 }, { session: forwarder(ch) })(
				f.socket,
				flow,
				undefined,
				undefined
			)
		);
		f.push(enc('x'));
		await tick();
		f.fail(new Error('reset by peer'));
		await expect(run).rejects.toBeInstanceOf(ConnectionError);
		expect(ch.state.closed).toBeGreaterThanOrEqual(1);
		expect(f.closes).toBe(1);
	});

	it('rejects, writing nothing, when the server refuses the forward', async () => {
		const f = fakeInbound('tcp', '1.1.1.1:15432');
		const refused = {
			forwardOut: async () => {
				throw new ConnectionError('channel open was refused');
			}
		};
		await expect(
			localForward({ host: 'h', port: 1 }, { session: refused })(
				f.socket,
				flow,
				undefined,
				undefined
			)
		).rejects.toBeInstanceOf(ConnectionError);
		expect(f.written).toEqual([]);
	});
});

describe('dynamicForward', () => {
	const greeting = new Uint8Array([5, 1, 0]);
	// the destinations these tests dial; the control refuses anything else
	const reachable = new Set([
		'10.0.0.5:5432',
		'db.internal:80',
		'2001:db8:0:0:0:0:0:1:443',
		'1.2.3.4:80'
	]);
	const control = { allow: (host: string, port: number) => reachable.has(`${host}:${port}`) };

	async function socks(request: number[], extra?: string) {
		const ch = fakeChannel();
		const calls: [string, number][] = [];
		const f = fakeInbound('tcp', '1.1.1.1:1080');
		const run = dynamicForward({ ...control, session: forwarder(ch, calls) })(
			f.socket,
			flow,
			undefined,
			undefined
		);
		const settled = Promise.resolve(run).then(
			() => null,
			(e: unknown) => e
		);
		f.push(greeting);
		f.push(new Uint8Array(request));
		if (extra) f.push(enc(extra)); // application bytes sent right behind the request
		await tick();
		return { ch, calls, f, run: settled };
	}

	it('connects to a literal IPv4 address and relays, including bytes sent with the request', async () => {
		const { ch, calls, f, run } = await socks([5, 1, 0, 1, 10, 0, 0, 5, 0x15, 0x38], 'early');
		expect(calls).toEqual([['10.0.0.5', 5432]]);
		expect([...f.written[0]!]).toEqual([5, 0]); // method selection
		expect([...f.written[1]!]).toEqual([5, 0, 0, 1, 0, 0, 0, 0, 0, 0]); // success
		f.push(enc('more'));
		ch.push('reply');
		await tick();
		f.end();
		ch.endRemote();
		expect(await run).toBeNull();
		expect(ch.sent.map(dec).join('')).toBe('earlymore');
		expect(dec(f.written[2]!)).toBe('reply');
	});

	it('forwards application bytes that arrived in the same chunk as the request', async () => {
		const ch = fakeChannel();
		const f = fakeInbound('tcp', '1.1.1.1:1080');
		const run = Promise.resolve(
			dynamicForward({ ...control, session: forwarder(ch) })(f.socket, flow, undefined, undefined)
		);
		f.push(new Uint8Array([5, 1, 0, 5, 1, 0, 1, 10, 0, 0, 5, 0x15, 0x38, ...enc('glued')]));
		await tick();
		f.push(enc('+later'));
		await tick();
		f.end();
		ch.endRemote();
		await run;
		expect(ch.sent.map(dec).join('')).toBe('glued+later');
	});

	it('passes a domain name through unresolved', async () => {
		const name = enc('db.internal');
		const { calls, f, ch, run } = await socks([5, 1, 0, 3, name.length, ...name, 0, 80]);
		expect(calls).toEqual([['db.internal', 80]]);
		f.end();
		ch.endRemote();
		await run;
	});

	it('formats an IPv6 address', async () => {
		const addr = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
		const { calls, f, ch, run } = await socks([5, 1, 0, 4, ...addr, 1, 0xbb]);
		expect(calls).toEqual([['2001:db8:0:0:0:0:0:1', 443]]);
		f.end();
		ch.endRemote();
		await run;
	});

	it('answers host unreachable when the forward is refused', async () => {
		const f = fakeInbound('tcp', '1.1.1.1:1080');
		const refused = {
			forwardOut: async () => {
				throw new ConnectionError('refused');
			}
		};
		const run = dynamicForward({ ...control, session: refused })(
			f.socket,
			flow,
			undefined,
			undefined
		);
		f.push(greeting);
		f.push(new Uint8Array([5, 1, 0, 1, 1, 2, 3, 4, 0, 80]));
		await expect(run).rejects.toBeInstanceOf(ConnectionError);
		expect(f.written[1]![1]).toBe(4);
		expect(f.closes).toBe(1);
	});

	it('refuses a client that offers no unauthenticated method', async () => {
		const f = fakeInbound('tcp', '1.1.1.1:1080');
		const run = dynamicForward({ ...control, session: forwarder(fakeChannel()) })(
			f.socket,
			flow,
			undefined,
			undefined
		);
		f.push(new Uint8Array([5, 1, 2])); // username and password only
		await expect(run).rejects.toBeInstanceOf(ProtocolError);
		expect([...f.written[0]!]).toEqual([5, 0xff]);
	});

	it('refuses SOCKS4 and other versions', async () => {
		const f = fakeInbound('tcp', '1.1.1.1:1080');
		const run = dynamicForward({ ...control, session: forwarder(fakeChannel()) })(
			f.socket,
			flow,
			undefined,
			undefined
		);
		f.push(new Uint8Array([4, 1, 0, 80, 1, 2, 3, 4, 0]));
		await expect(run).rejects.toBeInstanceOf(ProtocolError);
		expect(f.written).toEqual([]);
	});

	it('answers command not supported for BIND and UDP ASSOCIATE', async () => {
		for (const cmd of [2, 3]) {
			const { f, run } = await socks([5, cmd, 0, 1, 1, 2, 3, 4, 0, 80]);
			expect(await run).toBeInstanceOf(ProtocolError);
			expect(f.written[1]![1]).toBe(7);
		}
	});

	it('answers address type not supported for an unknown type', async () => {
		const { f, run } = await socks([5, 1, 0, 9]);
		expect(await run).toBeInstanceOf(ProtocolError);
		expect(f.written[1]![1]).toBe(8);
	});

	it('rejects with a ConnectionError when the client leaves mid-handshake', async () => {
		const f = fakeInbound('tcp', '1.1.1.1:1080');
		const run = dynamicForward({ ...control, session: forwarder(fakeChannel()) })(
			f.socket,
			flow,
			undefined,
			undefined
		);
		f.push(new Uint8Array([5]));
		f.end();
		await expect(run).rejects.toBeInstanceOf(ConnectionError);
	});

	it('refuses to build with no authenticate, allow or open, and builds with open: true', () => {
		expect(() => dynamicForward({ session: forwarder(fakeChannel()) })).toThrow(ProtocolError);
		expect(typeof dynamicForward({ session: forwarder(fakeChannel()), open: true })).toBe(
			'function'
		);
	});

	it('answers connection-not-allowed and opens no channel when allow refuses', async () => {
		const calls: [string, number][] = [];
		const f = fakeInbound('tcp', '1.1.1.1:1080');
		const run = dynamicForward({
			session: forwarder(fakeChannel(), calls),
			allow: () => false
		})(f.socket, flow, undefined, undefined);
		f.push(greeting);
		f.push(new Uint8Array([5, 1, 0, 1, 10, 0, 0, 5, 0x15, 0x38]));
		await expect(run).rejects.toBeInstanceOf(ProtocolError);
		expect(calls).toEqual([]);
		expect(f.written[1]![1]).toBe(2);
		expect(f.closes).toBe(1);
	});

	it('relays a client that logs in with the SOCKS username and password', async () => {
		const ch = fakeChannel();
		const calls: [string, number][] = [];
		const f = fakeInbound('tcp', '1.1.1.1:1080');
		const run = dynamicForward({
			session: forwarder(ch, calls),
			authenticate: (user, pass) => user === 'ops' && pass === 'pw!'
		})(f.socket, flow, undefined, undefined);
		f.push(new Uint8Array([5, 2, 0, 2]));
		f.push(Uint8Array.of(1, 3, ...enc('ops'), 3, ...enc('pw!')));
		f.push(new Uint8Array([5, 1, 0, 1, 10, 0, 0, 5, 0x15, 0x38]));
		await tick();
		f.end();
		ch.endRemote();
		await run;
		expect(calls).toEqual([['10.0.0.5', 5432]]);
		expect([...f.written[0]!]).toEqual([5, 2]);
		expect([...f.written[1]!]).toEqual([1, 0]);
	});

	it('refuses a bad login, and a client that offers no login method, before any channel', async () => {
		const calls: [string, number][] = [];
		const options = {
			session: forwarder(fakeChannel(), calls),
			authenticate: () => false
		};
		const bad = fakeInbound('tcp', '1.1.1.1:1080');
		const badRun = dynamicForward(options)(bad.socket, flow, undefined, undefined);
		bad.push(new Uint8Array([5, 1, 2]));
		bad.push(Uint8Array.of(1, 3, ...enc('ops'), 2, ...enc('no')));
		await expect(badRun).rejects.toBeInstanceOf(AuthError);
		expect([...bad.written[1]!]).toEqual([1, 1]);

		const none = fakeInbound('tcp', '1.1.1.1:1080');
		const noneRun = dynamicForward(options)(none.socket, flow, undefined, undefined);
		none.push(greeting);
		await expect(noneRun).rejects.toBeInstanceOf(ProtocolError);
		expect([...none.written[0]!]).toEqual([5, 0xff]);
		expect(calls).toEqual([]);
	});

	it('relays to any destination with open: true', async () => {
		const ch = fakeChannel();
		const calls: [string, number][] = [];
		const f = fakeInbound('tcp', '1.1.1.1:1080');
		const run = dynamicForward({ session: forwarder(ch, calls), open: true })(
			f.socket,
			flow,
			undefined,
			undefined
		);
		f.push(greeting);
		f.push(new Uint8Array([5, 1, 0, 1, 198, 51, 100, 7, 0, 80]));
		await tick();
		f.end();
		ch.endRemote();
		await run;
		expect(calls).toEqual([['198.51.100.7', 80]]);
	});
});
