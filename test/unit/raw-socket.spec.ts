import { describe, expect, it, vi } from 'vitest';
import { ConnectionError, TimeoutError } from '../../src/core/errors';
import { _connectRawWith, connectRaw, fromStreams } from '../../src/core/raw';
import type { SocketsLoader } from '../../src/core/socket';
import { rawConnection } from '../mock-socket';

const enc = (s: string) => new TextEncoder().encode(s);
const dec = (b: Uint8Array | null) => new TextDecoder().decode(b ?? new Uint8Array());
const tick = () => new Promise<void>((r) => setTimeout(r, 15));

// resolves true if the promise settles within a short real-time window
async function settles(p: Promise<unknown>): Promise<boolean> {
	return Promise.race([
		p.then(
			() => true,
			() => true
		),
		tick().then(() => false)
	]);
}

describe('RawSocket.readSome', () => {
	it('returns a whole chunk when it is no larger than max', async () => {
		const { socket, server } = rawConnection();
		await server.write('hello');
		expect(dec(await socket.readSome(64))).toBe('hello');
	});

	it('splits a chunk larger than max and serves the rest on the next calls', async () => {
		const { socket, server } = rawConnection();
		await server.write('0123456789');
		const sizes: number[] = [];
		let text = '';
		for (let i = 0; i < 4; i++) {
			const part = await socket.readSome(3);
			sizes.push(part?.length ?? -1);
			text += dec(part);
		}
		expect(sizes).toEqual([3, 3, 3, 1]);
		expect(text).toBe('0123456789');
	});

	it('serves the tail of a split chunk before reading the stream again', async () => {
		const { socket, server } = rawConnection();
		await server.write('abcd');
		expect(dec(await socket.readSome(3))).toBe('abc');
		await server.write('efg');
		expect(dec(await socket.readSome(10))).toBe('d');
		expect(dec(await socket.readSome(10))).toBe('efg');
	});

	it('never reuses a returned array', async () => {
		const { socket, server } = rawConnection();
		await server.write('abcdef');
		const first = (await socket.readSome(3))!;
		const second = (await socket.readSome(3))!;
		first[0] = 0x7a;
		expect(dec(second)).toBe('def');
	});

	it('skips empty chunks', async () => {
		const { socket, server } = rawConnection();
		await server.write(new Uint8Array(0));
		await server.write('x');
		expect(dec(await socket.readSome(8))).toBe('x');
	});

	it.each([0, -1, 1.5, Number.NaN, Number.POSITIVE_INFINITY])(
		'rejects max %s with a RangeError',
		async (max) => {
			const { socket } = rawConnection();
			await expect(socket.readSome(max)).rejects.toBeInstanceOf(RangeError);
		}
	);

	it('resolves null at the peer end, repeatedly, after the buffered bytes', async () => {
		const { socket, server } = rawConnection();
		await server.write('bye');
		await server.end();
		expect(dec(await socket.readSome(8))).toBe('bye');
		expect(await socket.readSome(8)).toBeNull();
		expect(await socket.readSome(8)).toBeNull();
	});

	it('rejects ConnectionError with the stream error as cause on a reset', async () => {
		const { socket, server } = rawConnection();
		const reset = new Error('reset by peer');
		await server.reset(reset);
		const err = await socket.readSome(8).catch((e: unknown) => e);
		expect(err).toBeInstanceOf(ConnectionError);
		expect((err as ConnectionError).cause).toBe(reset);
		await expect(socket.readSome(8)).rejects.toBeInstanceOf(ConnectionError);
	});

	it('returns bytes already buffered before it reports the reset', async () => {
		const { socket, server } = rawConnection();
		const reset = new Error('reset');
		await server.write('0123456789');
		expect(dec(await socket.readSome(3))).toBe('012');
		await server.reset(reset);
		expect(dec(await socket.readSome(7))).toBe('3456789');
		const err = await socket.readSome(1).catch((e: unknown) => e);
		expect((err as ConnectionError).cause).toBe(reset);
	});

	it('times out, keeps the in-flight read, and delivers late bytes once', async () => {
		const { socket, server } = rawConnection();
		await expect(socket.readSome(4, 20)).rejects.toBeInstanceOf(TimeoutError);
		await server.write('late!');
		expect(dec(await socket.readSome(4, 1000))).toBe('late');
		expect(dec(await socket.readSome(4, 1000))).toBe('!');
		await expect(socket.readSome(4, 20)).rejects.toBeInstanceOf(TimeoutError);
	});

	it('rejects a second call with a plain Error while one is waiting', async () => {
		const { socket, server } = rawConnection();
		const first = socket.readSome(8);
		const err = await socket.readSome(8).catch((e: unknown) => e);
		expect(err).toBeInstanceOf(Error);
		expect(Object.getPrototypeOf(err)).toBe(Error.prototype);
		expect((err as Error).message).toContain('already waiting');
		await server.write('ok');
		expect(dec(await first)).toBe('ok');
		await server.write('again');
		expect(dec(await socket.readSome(8))).toBe('again');
	});
});

describe('RawSocket.write', () => {
	it('writes bytes and strings as UTF-8', async () => {
		const { socket, server } = rawConnection();
		await socket.write(new Uint8Array([1, 2, 3]));
		await socket.write('€');
		expect([...(await server.read())!]).toEqual([1, 2, 3]);
		expect([...(await server.read())!]).toEqual([0xe2, 0x82, 0xac]);
	});

	it('waits for writer.ready, which shows backpressure through writer', async () => {
		const { socket, server } = rawConnection(1);
		const writes = [socket.write('a'), socket.write('b'), socket.write('c'), socket.write('d')];
		const last = writes[3]!;
		expect(await settles(last)).toBe(false);
		expect(socket.writer.desiredSize).toBeLessThanOrEqual(0);
		expect(await settles(socket.writer.ready)).toBe(false);
		const seen: string[] = [];
		for (let i = 0; i < 4; i++) seen.push(dec(await server.read(1000)));
		await Promise.all(writes);
		expect(seen.join('')).toBe('abcd');
		expect(socket.writer.desiredSize).toBeGreaterThan(0);
		expect(await settles(socket.writer.ready)).toBe(true);
	});

	it('rejects ConnectionError when the writable is closed', async () => {
		const { socket } = rawConnection();
		await socket.closeWrite();
		await expect(socket.write('x')).rejects.toBeInstanceOf(ConnectionError);
	});

	it('rejects ConnectionError when the peer cancelled its reads', async () => {
		const { socket, server } = rawConnection();
		const cancelled = new Error('peer gone');
		await server.cancelRead(cancelled);
		const err = await socket.write('x').catch((e: unknown) => e);
		expect(err).toBeInstanceOf(ConnectionError);
		expect((err as ConnectionError).cause).toBe(cancelled);
	});
});

describe('RawSocket.closeWrite', () => {
	it('ends the peer read and keeps reads working, twice over', async () => {
		const { socket, server } = rawConnection();
		await socket.write('req');
		await socket.closeWrite();
		await socket.closeWrite();
		expect(dec(await server.read())).toBe('req');
		expect(await server.read()).toBeNull();
		await server.write('reply');
		await server.end();
		expect(dec(await socket.readSome(16))).toBe('reply');
		expect(await socket.readSome(16)).toBeNull();
	});

	it('rejects ConnectionError when the writable had errored', async () => {
		const { socket, server } = rawConnection();
		await server.cancelRead(new Error('gone'));
		await expect(socket.closeWrite()).rejects.toBeInstanceOf(ConnectionError);
	});

	it('lets the peer half-close first and still write', async () => {
		const { socket, server } = rawConnection();
		await server.end();
		expect(await socket.readSome(8)).toBeNull();
		await socket.write('still open');
		expect(dec(await server.read())).toBe('still open');
	});
});

describe('RawSocket.abort and close', () => {
	it('abort drops the held bytes, ends reads and errors the peer both ways', async () => {
		const { socket, server } = rawConnection();
		const reason = new Error('stop');
		await server.write('0123456789');
		await socket.readSome(3);
		await socket.abort(reason);
		expect(await socket.readSome(8)).toBeNull();
		await expect(server.read()).rejects.toBe(reason);
		await expect(server.write('x')).rejects.toBeDefined();
		await expect(socket.write('x')).rejects.toBeInstanceOf(ConnectionError);
	});

	it('close ends the peer read, cancels the read side and resolves closed', async () => {
		const { socket, server } = rawConnection();
		await server.write('held');
		await socket.close();
		expect(await server.read()).toBeNull();
		// the read side was cancelled with no reason, so the rejection value is undefined
		const outcome = await server.write('x').then(
			() => 'resolved',
			() => 'rejected'
		);
		expect(outcome).toBe('rejected');
		expect(await socket.readSome(8)).toBeNull();
		await socket.closed;
	});

	it('close is idempotent and runs the close hook once', async () => {
		const close = vi.fn();
		const t = new TransformStream<Uint8Array, Uint8Array>();
		const socket = fromStreams(t.readable, t.writable, { close });
		const a = socket.close();
		const b = socket.close();
		expect(a).toBe(b);
		await a;
		await socket.abort();
		expect(close).toHaveBeenCalledTimes(1);
	});

	it('ignores a close hook that throws or rejects', async () => {
		const sync = fromStreams(new ReadableStream(), new WritableStream(), {
			close: () => {
				throw new Error('boom');
			}
		});
		await expect(sync.abort()).resolves.toBeUndefined();
		const async_ = fromStreams(new ReadableStream(), new WritableStream(), {
			close: () => Promise.reject(new Error('boom'))
		});
		await expect(async_.close()).resolves.toBeUndefined();
	});

	it('does not wait behind a writable close that only settles on the socket close', async () => {
		let release!: () => void;
		const gate = new Promise<void>((r) => (release = r));
		const stuck = new WritableStream<Uint8Array>({ close: () => gate });
		const socket = fromStreams(new ReadableStream(), stuck, { close: () => release() });
		await socket.close();
	});

	it('is an AsyncDisposable', async () => {
		const close = vi.fn();
		{
			await using socket = fromStreams(new ReadableStream(), new WritableStream(), { close });
			expect(socket).toBeDefined();
		}
		expect(close).toHaveBeenCalledTimes(1);
	});
});

describe('fromStreams', () => {
	it('defaults closed to both streams closing', async () => {
		const { socket, server } = rawConnection();
		expect(await settles(socket.closed)).toBe(false);
		await server.end();
		await socket.closeWrite();
		await socket.closed;
	});

	it('follows a supplied closed promise and never rejects', async () => {
		const ok = fromStreams(new ReadableStream(), new WritableStream(), {
			closed: Promise.resolve('done')
		});
		await expect(ok.closed).resolves.toBeUndefined();
		const bad = fromStreams(new ReadableStream(), new WritableStream(), {
			closed: Promise.reject(new Error('socket error'))
		});
		await expect(bad.closed).resolves.toBeUndefined();
	});
});

describe('connectRaw', () => {
	function fakeSockets() {
		// room for writes to finish before the client reads
		const strat = { highWaterMark: 16 };
		const c2s = new TransformStream<Uint8Array, Uint8Array>(undefined, strat, strat);
		const s2c = new TransformStream<Uint8Array, Uint8Array>(undefined, strat, strat);
		const calls: unknown[] = [];
		let resolveClosed!: () => void;
		const closed = new Promise<void>((r) => (resolveClosed = r));
		const runtime = {
			readable: s2c.readable,
			writable: c2s.writable,
			opened: Promise.resolve({}),
			closed,
			close: vi.fn(async () => resolveClosed()),
			startTls: vi.fn()
		};
		const load: SocketsLoader = async () => ({
			connect: (address, options) => {
				calls.push({ address, options });
				return runtime;
			}
		});
		return {
			load,
			calls,
			runtime,
			serverWrite: s2c.writable.getWriter(),
			serverRead: c2s.readable.getReader()
		};
	}

	it('opens with allowHalfOpen forced on and tls off by default', async () => {
		const { load, calls, serverWrite, serverRead } = fakeSockets();
		const socket = await _connectRawWith({ hostname: 'h.test', port: 7 }, load);
		expect(calls).toEqual([
			{
				address: { hostname: 'h.test', port: 7 },
				options: { secureTransport: 'off', allowHalfOpen: true }
			}
		]);
		await serverWrite.write(enc('hi'));
		expect(dec(await socket.readSome(8))).toBe('hi');
		await socket.write('yo');
		expect(dec((await serverRead.read()).value ?? null)).toBe('yo');
	});

	it("passes tls 'on' and closes the runtime socket on close", async () => {
		const { load, calls, runtime } = fakeSockets();
		const socket = await _connectRawWith({ hostname: 'h.test', port: 443, tls: 'on' }, load);
		expect(calls[0]).toMatchObject({ options: { secureTransport: 'on', allowHalfOpen: true } });
		await socket.close();
		expect(runtime.close).toHaveBeenCalledTimes(1);
		await socket.closed;
	});

	it('maps an open failure to ConnectionError and a stalled open to TimeoutError', async () => {
		const failing = fakeSockets();
		failing.runtime.opened = Promise.reject(new Error('refused'));
		await expect(
			_connectRawWith({ hostname: 'h.test', port: 7 }, failing.load)
		).rejects.toBeInstanceOf(ConnectionError);
		const stalled = fakeSockets();
		stalled.runtime.opened = new Promise(() => {});
		await expect(
			_connectRawWith({ hostname: 'h.test', port: 7, connectTimeoutMs: 20 }, stalled.load)
		).rejects.toBeInstanceOf(TimeoutError);
	});

	it('rejects ConnectionError when the runtime has no cloudflare:sockets', async () => {
		const missing = new Error('no such module');
		const err = await _connectRawWith({ hostname: 'h.test', port: 7 }, () =>
			Promise.reject(missing)
		).catch((e: unknown) => e);
		expect(err).toBeInstanceOf(ConnectionError);
		expect((err as ConnectionError).message).toContain('cloudflare:sockets');
		expect((err as ConnectionError).cause).toBe(missing);
	});

	it('public connectRaw loads the real module and refuses an out-of-range port up front', async () => {
		await expect(connectRaw({ hostname: '127.0.0.1', port: 70000 })).rejects.toBeInstanceOf(
			ConnectionError
		);
	});
});
