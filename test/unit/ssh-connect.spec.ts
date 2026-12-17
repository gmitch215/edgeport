import { afterEach, beforeEach, describe, expect, it, vi, type MockInstance } from 'vitest';
import { authenticate } from '../../src/auth';
import { Msg } from '../../src/constants';
import { ConnectionError } from '../../src/core/errors';
import { connect as coreConnect } from '../../src/core/socket';
import { connect } from '../../src/ssh';
import { SshTransport } from '../../src/ssh/transport/transport';
import { mockConnection } from '../mock-socket';

// connect() past the network: the socket, the kex and authentication are stubbed, so the session
// it builds and the keepalive it starts can be checked without a server
vi.mock('../../src/core/socket', async (importOriginal) => ({
	...(await importOriginal<typeof import('../../src/core/socket')>()),
	connect: vi.fn()
}));
vi.mock('../../src/auth', async (importOriginal) => ({
	...(await importOriginal<typeof import('../../src/auth')>()),
	authenticate: vi.fn()
}));

const target = { hostname: 'ssh.test', username: 'u', password: 'p' };

describe('ssh connect', () => {
	let handshake: MockInstance<SshTransport['handshake']>;

	beforeEach(() => {
		vi.useFakeTimers();
		vi.mocked(coreConnect).mockResolvedValue(mockConnection().socket);
		vi.mocked(authenticate).mockResolvedValue(undefined);
		handshake = vi.spyOn(SshTransport.prototype, 'handshake').mockResolvedValue();
	});
	afterEach(() => {
		vi.useRealTimers();
		vi.restoreAllMocks();
		vi.mocked(coreConnect).mockReset();
		vi.mocked(authenticate).mockReset();
	});

	it('connects, runs the handshake and authenticates, then returns a session', async () => {
		const hostKey = { verify: async () => true };
		const session = await connect({
			...target,
			port: 2200,
			timeoutMs: 5000,
			rekeyThresholdBytes: 4096,
			hostKey
		});
		expect(coreConnect).toHaveBeenCalledWith({
			hostname: 'ssh.test',
			port: 2200,
			tls: 'off',
			connectTimeoutMs: 5000
		});
		expect(handshake).toHaveBeenCalledWith({ algorithms: undefined, hostKey });
		const transport = handshake.mock.contexts[0] as SshTransport;
		expect(transport.rekeyThresholdBytes).toBe(4096);
		expect(authenticate).toHaveBeenCalledWith(
			transport,
			expect.objectContaining({ username: 'u', password: 'p' })
		);
		expect(vi.getTimerCount()).toBe(0); // keepalive is off by default
		await session.close();
	});

	it('starts the keepalive it is given and stops it on close', async () => {
		const sendData = vi.spyOn(SshTransport.prototype, 'sendData');
		const session = await connect({ ...target, keepaliveIntervalMs: 1000 });
		expect(vi.getTimerCount()).toBe(1);
		await vi.advanceTimersByTimeAsync(1000);
		expect(sendData).toHaveBeenCalledOnce();
		expect(sendData.mock.calls[0]![0][0]).toBe(Msg.GLOBAL_REQUEST);
		await session.close();
		expect(vi.getTimerCount()).toBe(0);
	});

	it('closes the socket and rethrows when the handshake fails', async () => {
		const close = vi.spyOn(SshTransport.prototype, 'close');
		handshake.mockRejectedValue(new ConnectionError('host key rejected by verifier'));
		await expect(connect({ ...target, keepaliveIntervalMs: 1000 })).rejects.toThrow(
			'host key rejected by verifier'
		);
		expect(close).toHaveBeenCalledOnce();
		expect(authenticate).not.toHaveBeenCalled();
		expect(vi.getTimerCount()).toBe(0);
	});
});
