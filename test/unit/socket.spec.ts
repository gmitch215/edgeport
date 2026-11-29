import { describe, expect, it, vi } from 'vitest';
import { ConnectionError, TimeoutError } from '../../src/core/errors';
import { _connectWith, connect, type SocketsLoader } from '../../src/core/socket';

const dec = (b: Uint8Array) => new TextDecoder().decode(b);

// a runtime socket over two in-memory pipes, with the calls the loader saw
function fakeRuntime() {
	// room for writes to finish before the client reads
	const strat = { highWaterMark: 16 };
	const c2s = new TransformStream<Uint8Array, Uint8Array>(undefined, strat, strat);
	const s2c = new TransformStream<Uint8Array, Uint8Array>(undefined, strat, strat);
	let resolveClosed!: () => void;
	const closed = new Promise<void>((r) => (resolveClosed = r));
	const calls: { address: unknown; options: unknown }[] = [];
	const upgraded = { readable: new ReadableStream(), writable: new WritableStream() };
	const runtime = {
		readable: s2c.readable,
		writable: c2s.writable,
		opened: Promise.resolve({}) as Promise<unknown>,
		closed,
		close: vi.fn(async () => resolveClosed()),
		startTls: vi.fn((_options: unknown) => ({
			...upgraded,
			opened: Promise.resolve({}),
			closed,
			close: runtime.close,
			startTls: runtime.startTls
		}))
	};
	const load: SocketsLoader = async () => ({
		connect: (address, options) => {
			calls.push({ address, options });
			return runtime;
		}
	});
	return {
		runtime,
		load,
		calls,
		server: { write: s2c.writable.getWriter(), read: c2s.readable.getReader() }
	};
}

describe('connect through the module loader', () => {
	it('rejects ConnectionError naming cloudflare:sockets and fromStreams when the load fails', async () => {
		const missing = new Error('unsupported scheme');
		const err = await _connectWith({ hostname: 'h.test', port: 80 }, () =>
			Promise.reject(missing)
		).catch((e: unknown) => e);
		expect(err).toBeInstanceOf(ConnectionError);
		expect((err as ConnectionError).message).toContain('cloudflare:sockets');
		expect((err as ConnectionError).message).toContain('fromStreams');
		expect((err as ConnectionError).cause).toBe(missing);
	});

	it('maps a throwing runtime connect to ConnectionError', async () => {
		const boom = new Error('invalid address');
		const err = await _connectWith({ hostname: 'h.test', port: 80 }, async () => ({
			connect: () => {
				throw boom;
			}
		})).catch((e: unknown) => e);
		expect(err).toBeInstanceOf(ConnectionError);
		expect((err as ConnectionError).message).toContain('h.test:80');
		expect((err as ConnectionError).cause).toBe(boom);
	});

	it('maps a failed open to ConnectionError and closes the socket', async () => {
		const { runtime, load } = fakeRuntime();
		runtime.opened = Promise.reject(new Error('refused'));
		await expect(_connectWith({ hostname: 'h.test', port: 80 }, load)).rejects.toBeInstanceOf(
			ConnectionError
		);
		expect(runtime.close).toHaveBeenCalledTimes(1);
	});

	it('maps a stalled open to TimeoutError and closes the socket, even if close rejects', async () => {
		const { runtime, load } = fakeRuntime();
		runtime.opened = new Promise(() => {});
		runtime.close.mockRejectedValueOnce(new Error('already closed'));
		await expect(
			_connectWith({ hostname: 'h.test', port: 80, connectTimeoutMs: 20 }, load)
		).rejects.toBeInstanceOf(TimeoutError);
		expect(runtime.close).toHaveBeenCalledTimes(1);
	});

	it('passes the address and options, with allowHalfOpen off by default', async () => {
		const plain = fakeRuntime();
		await _connectWith({ hostname: 'h.test', port: 80 }, plain.load);
		const secure = fakeRuntime();
		await _connectWith(
			{ hostname: 'h.test', port: 81, tls: 'on', allowHalfOpen: true },
			secure.load
		);
		expect(plain.calls).toEqual([
			{
				address: { hostname: 'h.test', port: 80 },
				options: { secureTransport: 'off', allowHalfOpen: false }
			}
		]);
		expect(secure.calls).toEqual([
			{
				address: { hostname: 'h.test', port: 81 },
				options: { secureTransport: 'on', allowHalfOpen: true }
			}
		]);
	});

	it('returns a CoreSocket whose reader, writer and close work', async () => {
		const { runtime, load, server } = fakeRuntime();
		const socket = await _connectWith({ hostname: 'h.test', port: 80 }, load);
		await server.write.write(new TextEncoder().encode('220 hi\r\n'));
		expect(await socket.reader.readLine()).toBe('220 hi');
		await socket.writer.writeLine('EHLO');
		expect(dec((await server.read.read()).value!)).toBe('EHLO\r\n');
		await socket.close();
		runtime.close.mockRejectedValueOnce(new Error('again'));
		await expect(socket.close()).resolves.toBeUndefined();
		await socket.closed;
	});

	it('is an AsyncDisposable', async () => {
		const { runtime, load } = fakeRuntime();
		{
			await using socket = await _connectWith({ hostname: 'h.test', port: 80 }, load);
			expect(socket.reader).toBeDefined();
		}
		expect(runtime.close).toHaveBeenCalledTimes(1);
	});
});

describe('startTls', () => {
	it('upgrades a starttls socket once and releases the old locks', async () => {
		const { runtime, load, calls } = fakeRuntime();
		const socket = await _connectWith({ hostname: 'h.test', port: 25, tls: 'starttls' }, load);
		expect(calls[0]).toMatchObject({ options: { secureTransport: 'starttls' } });
		const upgraded = socket.startTls({ expectedServerHostname: 'h.test' });
		expect(runtime.startTls).toHaveBeenCalledWith({ expectedServerHostname: 'h.test' });
		expect(upgraded.reader).toBeDefined();
		expect(() => upgraded.startTls()).toThrow(ConnectionError);
	});

	it('uses default options when none are given', async () => {
		const { runtime, load } = fakeRuntime();
		const socket = await _connectWith({ hostname: 'h.test', port: 25, tls: 'starttls' }, load);
		socket.startTls();
		expect(runtime.startTls).toHaveBeenCalledWith({});
	});

	it("rejects a socket that was not opened with tls: 'starttls'", async () => {
		const { load } = fakeRuntime();
		const socket = await _connectWith({ hostname: 'h.test', port: 25 }, load);
		expect(() => socket.startTls()).toThrow(ConnectionError);
	});
});

describe('connect', () => {
	it('is the loader-backed connect with the real module', async () => {
		// the test pool is workerd, so the module loads; an out-of-range port is refused up front
		await expect(connect({ hostname: '127.0.0.1', port: 70000 })).rejects.toBeInstanceOf(
			ConnectionError
		);
	});
});
