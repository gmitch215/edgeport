import { beforeAll, describe, expect, it, vi } from 'vitest';
import { Disconnect, Msg } from '../../src/constants';
import { AuthError, ConnectionError, ProtocolError } from '../../src/core/errors';
import { StreamFramedReader, StreamFramedWriter } from '../../src/core/framing';
import { connect as coreConnect, type CoreSocket } from '../../src/core/socket';
import { generateHostKey, loadUserKey, type GeneratedHostKey } from '../../src/crypto/index';
import { NoneCipher } from '../../src/crypto/packet';
import { PeerLimiter } from '../../src/inbound/limit';
import type { FlowInfo } from '../../src/inbound/types';
import { buildKexInit } from '../../src/kex/kexinit';
import { connect, type SshAuthEvent, type SshServerOptions } from '../../src/ssh/index';
import { _sshServerOver, _toCoreSocket, sshServer } from '../../src/ssh/server';
import { SshTransport } from '../../src/ssh/transport/transport';
import { SshReader, SshWriter } from '../../src/wire';
import { fakeInbound, flowOf } from '../mock-socket';

vi.mock('../../src/core/socket', async (importOriginal) => ({
	...(await importOriginal<typeof import('../../src/core/socket')>()),
	connect: vi.fn()
}));

const enc = (s: string) => new TextEncoder().encode(s);
const flow: FlowInfo = flowOf('tcp', '192.0.2.1:2222');

function core(readable: ReadableStream<Uint8Array>, writable: WritableStream<Uint8Array>) {
	const writer = new StreamFramedWriter(writable);
	let resolve!: () => void;
	const closed = new Promise<void>((r) => (resolve = r));
	const socket: CoreSocket = {
		reader: new StreamFramedReader(readable),
		writer,
		closed,
		// a socket closes both directions
		close: async () => {
			await writer.close();
			await socket.reader.cancel().catch(() => {});
			resolve();
		},
		startTls() {
			throw new Error('no tls');
		},
		[Symbol.asyncDispose]() {
			return this.close();
		}
	};
	return socket;
}

function pair() {
	// buffered like a socket: both ends write their identification before either reads
	const buffered = { highWaterMark: 1 << 20 };
	const up = new TransformStream<Uint8Array, Uint8Array>({}, buffered, buffered);
	const down = new TransformStream<Uint8Array, Uint8Array>({}, buffered, buffered);
	return {
		client: core(down.readable, up.writable),
		server: core(up.readable, down.writable)
	};
}

let ed: GeneratedHostKey;
let ecdsa: GeneratedHostKey;
let rsa: GeneratedHostKey;
beforeAll(async () => {
	[ed, ecdsa, rsa] = await Promise.all([
		generateHostKey(),
		generateHostKey('ecdsa-sha2-nistp256'),
		generateHostKey('rsa-sha2-512')
	]);
});

function options(extra: Partial<SshServerOptions> = {}): SshServerOptions {
	return {
		hostKeys: [{ pem: ed.pem }],
		authenticatePassword: (user, password) => user === 'ops' && password === 'pw',
		keepAliveMs: 0,
		exec: async (s) => {
			switch (s.command) {
				case 'hello':
					await s.write('hi\n');
					await s.writeError('warn\n');
					return 3;
				case 'cat':
					for await (const chunk of s.stdin) await s.write(chunk);
					return 0;
				case 'boom':
					throw new Error('secret detail');
				case 'who':
					await s.write(`${s.user}@${s.flow.remoteAddress} ${JSON.stringify(s.env)}`);
					return;
				default:
					return 127;
			}
		},
		...extra
	};
}

// starts a server over an in-memory pair and points the client connect() at it
function serve(opts: SshServerOptions = options()) {
	const { client, server } = pair();
	vi.mocked(coreConnect).mockResolvedValue(client);
	const done = _sshServerOver(server, flow, {}, {}, opts);
	return { done, client, server };
}

const login = { hostname: 'ssh.test', username: 'ops', password: 'pw' };

describe('sshServer sessions', () => {
	it('runs an exec handler: stdout, stderr and the exit status', async () => {
		const { done } = serve();
		await using ssh = await connect(login);
		const r = await ssh.exec('hello');
		expect(r.stdoutText).toBe('hi\n');
		expect(r.stderrText).toBe('warn\n');
		expect(r.code).toBe(3);
		await ssh.close();
		await done;
	});

	it('streams stdin to the handler and back', async () => {
		const { done } = serve();
		await using ssh = await connect(login);
		await using ch = await ssh.execStream('cat');
		await ch.write('one ');
		await ch.write('two');
		await ch.eof();
		const chunks: string[] = [];
		for await (const c of ch.stdout) chunks.push(new TextDecoder().decode(c));
		expect(chunks.join('')).toBe('one two');
		await ssh.close();
		await done;
	});

	it('answers a throwing handler with status 1 and no message', async () => {
		const { done } = serve();
		await using ssh = await connect(login);
		const r = await ssh.exec('boom');
		expect(r.code).toBe(1);
		expect(r.stderrText).not.toContain('secret');
		expect(r.stdoutText).not.toContain('secret');
		await ssh.close();
		await done;
	});

	it('gives the handler the user, the client address and no env that was not accepted', async () => {
		const { done } = serve(options({ acceptEnv: ['LANG'] }));
		await using ssh = await connect(login);
		const r = await ssh.exec('who');
		expect(r.stdoutText).toBe('ops@203.0.113.9:5555 {}');
		await ssh.close();
		await done;
	});

	it('refuses an exec when no handler serves it and an unknown subsystem', async () => {
		const { done } = serve(options({ exec: undefined }));
		await using ssh = await connect(login);
		await expect(ssh.exec('hello')).rejects.toThrow(/rejected/);
		await expect(ssh.subsystem('nope')).rejects.toThrow(/rejected/);
		await ssh.close();
		await done;
	});

	it('serves a shell with a pty and reports a resize', async () => {
		const seen: unknown[] = [];
		const { done } = serve(
			options({
				shell: async (s) => {
					s.onResize((size) => seen.push(size));
					await s.write(`pty ${s.pty?.term} ${s.pty?.cols}x${s.pty?.rows}\n`);
					for await (const _ of s.stdin) break;
					return 0;
				}
			})
		);
		await using ssh = await connect(login);
		await using sh = await ssh.shell({ pty: { term: 'vt100', cols: 100, rows: 30 } });
		const reader = sh.stdout.getReader();
		const first = await reader.read();
		expect(new TextDecoder().decode(first.value)).toBe('pty vt100 100x30\n');
		await sh.resize(120, 40);
		await sh.write('x');
		await sh.exit;
		expect(seen).toEqual([{ term: 'vt100', cols: 120, rows: 40, width: 0, height: 0 }]);
		await ssh.close();
		await done;
	});

	it('survives a client-initiated rekey mid-session', async () => {
		const { done } = serve();
		await using ssh = await connect(login);
		expect((await ssh.exec('hello')).code).toBe(3);
		await ssh.rekey();
		expect((await ssh.exec('hello')).stdoutText).toBe('hi\n');
		await ssh.close();
		await done;
	});

	it('starts a re-exchange itself once rekeyThresholdBytes of traffic has passed', async () => {
		const rekey = vi.spyOn(SshTransport.prototype, 'requestRekey');
		try {
			// large enough that login finishes first; the echo of the stream then crosses it
			const { done } = serve(options({ rekeyThresholdBytes: 4000 }));
			await using ssh = await connect(login);
			await using ch = await ssh.execStream('cat');
			const body = new Uint8Array(16_000).fill(0x61);
			await ch.write(body);
			await ch.eof();
			let got = 0;
			for await (const c of ch.stdout) got += c.length;
			expect(got).toBe(body.length);
			expect(rekey).toHaveBeenCalled();
			expect((await ssh.exec('hello')).code).toBe(3);
			await ssh.close();
			await done;
		} finally {
			rekey.mockRestore();
		}
	});

	it('refuses a channel past maxChannels', async () => {
		const { done } = serve(options({ maxChannels: 1 }));
		await using ssh = await connect(login);
		const first = await ssh.execStream('cat');
		await expect(ssh.execStream('cat')).rejects.toThrow(/refused/);
		await first.eof();
		await first.exit;
		await ssh.close();
		await done;
	});

	it('closes a connection that goes silent when keepalives are on', async () => {
		// a bare transport answers no keepalive, so the server's own timer ends the connection
		const { t, done } = await raw(options({ keepAliveMs: 10, keepAliveCountMax: 1 }));
		await t.send(new SshWriter().byte(Msg.SERVICE_REQUEST).string('ssh-userauth').bytes());
		await t.read();
		await t.send(
			userauth('ops', 'ssh-connection', 'password', (w) => void w.boolean(false).string('pw'))
		);
		await t.read();
		await done;
	});
});

describe('sshServer authentication', () => {
	it('refuses a wrong password with an AuthError listing the methods', async () => {
		const { done } = serve();
		await expect(connect({ ...login, password: 'nope' })).rejects.toBeInstanceOf(AuthError);
		await done;
	});

	it('logs a public-key client in, and reports events without secrets', async () => {
		const client = await generateHostKey();
		const key = await loadUserKey({ pem: client.pem });
		const events: SshAuthEvent[] = [];
		const { done } = serve(
			options({
				authenticatePassword: undefined,
				authenticatePublicKey: (user, k) => user === 'ops' && k.fingerprint === client.fingerprint,
				onAuth: (e) => void events.push(e)
			})
		);
		await using ssh = await connect({
			hostname: 'ssh.test',
			username: 'ops',
			privateKey: { pem: client.pem }
		});
		expect((await ssh.exec('hello')).code).toBe(3);
		expect(events).toEqual([
			{
				user: 'ops',
				method: 'publickey',
				success: true,
				remoteAddress: flow.remoteAddress,
				fingerprint: client.fingerprint
			}
		]);
		expect(JSON.stringify(events)).not.toContain(client.pem);
		void key;
		await ssh.close();
		await done;
	});

	it('reports a failed password without the password', async () => {
		const events: SshAuthEvent[] = [];
		const { done } = serve(
			options({
				onAuth: (e) => {
					events.push(e);
					throw new Error('a hook that throws changes nothing');
				}
			})
		);
		await expect(connect({ ...login, password: 'wrong-secret' })).rejects.toBeInstanceOf(AuthError);
		await done;
		expect(events).toEqual([
			{ user: 'ops', method: 'password', success: false, remoteAddress: flow.remoteAddress }
		]);
		expect(JSON.stringify(events)).not.toContain('wrong-secret');
	});

	it('refuses an unauthorized key and a verifier that throws', async () => {
		const k = await generateHostKey();
		const first = serve(
			options({ authenticatePassword: undefined, authenticatePublicKey: () => false })
		);
		await expect(
			connect({ hostname: 'h', username: 'ops', privateKey: { pem: k.pem } })
		).rejects.toBeInstanceOf(AuthError);
		await first.done;
		const second = serve(
			options({
				authenticatePassword: undefined,
				authenticatePublicKey: () => {
					throw new Error('db down');
				}
			})
		);
		await expect(
			connect({ hostname: 'h', username: 'ops', privateKey: { pem: k.pem } })
		).rejects.toBeInstanceOf(AuthError);
		await second.done;
	});

	it('serves ecdsa and rsa host keys and ecdsa and rsa user keys', async () => {
		const userEcdsa = await generateHostKey('ecdsa-sha2-nistp256');
		const userRsa = rsa;
		for (const [hostKey, user, alg] of [
			[ecdsa, userEcdsa, 'ecdsa-sha2-nistp256'],
			[rsa, userRsa, 'rsa-sha2-512']
		] as const) {
			const { done } = serve(
				options({
					hostKeys: [{ pem: hostKey.pem }],
					authenticatePassword: undefined,
					authenticatePublicKey: (_u, k) =>
						k.algorithm === alg && k.fingerprint === user.fingerprint
				})
			);
			await using ssh = await connect({
				hostname: 'h',
				username: 'ops',
				privateKey: { pem: user.pem },
				hostKey: { verify: async (_t, blob) => blob.length > 0 }
			});
			expect((await ssh.exec('hello')).code).toBe(3);
			await ssh.close();
			await done;
		}
	});

	it('shows the client the host key the generator printed', async () => {
		const seen: string[] = [];
		const { done } = serve();
		await using ssh = await connect({
			...login,
			hostKey: {
				verify: async (type, blob) => {
					const { publicKeyFingerprint } = await import('../../src/crypto/hostkey');
					seen.push(type, await publicKeyFingerprint(blob));
					return true;
				}
			}
		});
		expect(seen).toEqual(['ssh-ed25519', ed.fingerprint]);
		await ssh.close();
		await done;
	});

	it('serves the first key of each algorithm and reads keys from a function', async () => {
		const { done } = serve(
			options({ hostKeys: async () => [{ pem: ed.pem }, { pem: ed.pem }, { pem: ecdsa.pem }] })
		);
		const seen: string[] = [];
		await using ssh = await connect({
			...login,
			algorithms: { hostKey: ['ecdsa-sha2-nistp256', 'ssh-ed25519'] },
			hostKey: {
				verify: async (type) => {
					seen.push(type);
					return true;
				}
			}
		});
		expect(seen).toEqual(['ecdsa-sha2-nistp256']);
		await ssh.close();
		await done;
	});

	it('throws a fixed message for a host key that cannot be loaded, without the key', async () => {
		const { client, server } = pair();
		const bad = '-----BEGIN PRIVATE KEY-----\nQUJDREVGRw==\n-----END PRIVATE KEY-----';
		const run = _sshServerOver(server, flow, {}, {}, options({ hostKeys: [{ pem: bad }] }));
		await expect(run).rejects.toThrow('ssh host key could not be loaded');
		await run.catch((e: Error) =>
			expect(e.message + String(e.cause ?? '')).not.toContain('QUJDREVGRw')
		);
		await client.close();
		const none = _sshServerOver(pair().server, flow, {}, {}, options({ hostKeys: [] }));
		await expect(none).rejects.toThrow('no host key');
	});

	it('needs a verifier', () => {
		expect(() => sshServer({ hostKeys: [{ pem: ed.pem }] })).toThrow(ProtocolError);
	});
});

// a transport-level client for packets the real client never sends
async function raw(
	opts: SshServerOptions = options(),
	algorithms?: { kex?: string[]; cipher?: string[] }
) {
	const { done, client } = serve(opts);
	const t = new SshTransport(client);
	await t.handshake({ algorithms });
	return { t, done, client };
}

const userauth = (
	user: string,
	service: string,
	method: string,
	...rest: ((w: SshWriter) => void)[]
) => {
	const w = new SshWriter().byte(Msg.USERAUTH_REQUEST).string(user).string(service).string(method);
	for (const f of rest) f(w);
	return w.bytes();
};

describe('sshServer protocol checks', () => {
	it('answers none and an unknown method with the method list', async () => {
		const { t, done } = await raw();
		await t.send(new SshWriter().byte(Msg.SERVICE_REQUEST).string('ssh-userauth').bytes());
		expect((await t.read())[0]).toBe(Msg.SERVICE_ACCEPT);
		for (const method of ['none', 'hostbased']) {
			await t.send(userauth('ops', 'ssh-connection', method));
			const r = new SshReader(await t.read());
			expect(r.byte()).toBe(Msg.USERAUTH_FAILURE);
			expect(r.nameList()).toEqual(['password']);
		}
		await t.send(
			userauth('ops', 'other-service', 'password', (w) => void w.boolean(false).string('pw'))
		);
		expect((await t.read())[0]).toBe(Msg.USERAUTH_FAILURE);
		await t.send(
			userauth(
				'ops',
				'ssh-connection',
				'password',
				(w) => void w.boolean(true).string('pw').string('new')
			)
		);
		expect((await t.read())[0]).toBe(Msg.USERAUTH_FAILURE);
		await t.send(
			userauth('ops', 'ssh-connection', 'password', (w) => void w.boolean(false).string('pw'))
		);
		expect((await t.read())[0]).toBe(Msg.USERAUTH_SUCCESS);
		await t.close();
		await done;
	});

	it('disconnects after maxAuthTries failures', async () => {
		const { t, done } = await raw(options({ maxAuthTries: 2 }));
		await t.send(new SshWriter().byte(Msg.SERVICE_REQUEST).string('ssh-userauth').bytes());
		await t.read();
		const bad = userauth(
			'ops',
			'ssh-connection',
			'password',
			(w) => void w.boolean(false).string('x')
		);
		await t.send(bad);
		expect((await t.read())[0]).toBe(Msg.USERAUTH_FAILURE);
		await t.send(bad);
		await expect(t.read()).rejects.toThrow(/too many authentication failures/);
		await done;
	});

	it('does not count none or a public-key query toward the limit', async () => {
		const k = await generateHostKey();
		const user = await loadUserKey({ pem: k.pem });
		const { t, done } = await raw(options({ maxAuthTries: 1, authenticatePublicKey: () => false }));
		await t.send(new SshWriter().byte(Msg.SERVICE_REQUEST).string('ssh-userauth').bytes());
		await t.read();
		for (let i = 0; i < 3; i++) {
			await t.send(userauth('ops', 'ssh-connection', 'none'));
			expect((await t.read())[0]).toBe(Msg.USERAUTH_FAILURE);
		}
		await t.send(
			userauth(
				'ops',
				'ssh-connection',
				'publickey',
				(w) => void w.boolean(false).string(user.algorithm).string(user.publicBlob)
			)
		);
		expect((await t.read())[0]).toBe(Msg.USERAUTH_FAILURE);
		await t.close();
		await done;
	});

	it('answers PK_OK to a query for an authorized key, and refuses a bad signature, ssh-rsa and a weak key', async () => {
		const k = await generateHostKey();
		const user = await loadUserKey({ pem: k.pem });
		const { t, done } = await raw(options({ authenticatePublicKey: () => true, maxAuthTries: 10 }));
		await t.send(new SshWriter().byte(Msg.SERVICE_REQUEST).string('ssh-userauth').bytes());
		await t.read();
		const asKey = (w: SshWriter) => void w.string(user.algorithm).string(user.publicBlob);
		await t.send(userauth('ops', 'ssh-connection', 'publickey', (w) => w.boolean(false), asKey));
		const ok = new SshReader(await t.read());
		expect(ok.byte()).toBe(Msg.USERAUTH_PK_OK);
		expect(ok.stringUtf8()).toBe('ssh-ed25519');
		// a signature over the wrong data
		const wrong = await user.sign(enc('not the signed blob'));
		await t.send(
			userauth(
				'ops',
				'ssh-connection',
				'publickey',
				(w) => w.boolean(true),
				asKey,
				(w) => void w.string(wrong)
			)
		);
		expect((await t.read())[0]).toBe(Msg.USERAUTH_FAILURE);
		// a signature naming another algorithm than the request
		const other = new SshWriter().string('ssh-rsa').string(new Uint8Array(64)).bytes();
		await t.send(
			userauth(
				'ops',
				'ssh-connection',
				'publickey',
				(w) => w.boolean(true),
				asKey,
				(w) => void w.string(other)
			)
		);
		expect((await t.read())[0]).toBe(Msg.USERAUTH_FAILURE);
		// SHA-1 ssh-rsa is not accepted
		await t.send(
			userauth('ops', 'ssh-connection', 'publickey', (w) =>
				w.boolean(false).string('ssh-rsa').string(user.publicBlob)
			)
		);
		expect((await t.read())[0]).toBe(Msg.USERAUTH_FAILURE);
		// an RSA key under 2048 bits
		const weak = new SshWriter()
			.string('ssh-rsa')
			.mpint(Uint8Array.of(1, 0, 1))
			.mpint(new Uint8Array(128).fill(7))
			.bytes();
		await t.send(
			userauth('ops', 'ssh-connection', 'publickey', (w) =>
				w.boolean(false).string('rsa-sha2-512').string(weak)
			)
		);
		expect((await t.read())[0]).toBe(Msg.USERAUTH_FAILURE);
		// a request that does not parse
		await t.send(userauth('ops', 'ssh-connection', 'publickey'));
		expect((await t.read())[0]).toBe(Msg.USERAUTH_FAILURE);
		await t.close();
		await done;
	});

	it('disconnects a client that skips ssh-userauth or sends something else first', async () => {
		const a = await raw();
		await a.t.send(new SshWriter().byte(Msg.SERVICE_REQUEST).string('ssh-connection').bytes());
		await expect(a.t.read()).rejects.toThrow(/ssh-userauth required/);
		await a.done;
		const b = await raw();
		await b.t.send(new SshWriter().byte(Msg.SERVICE_REQUEST).string('ssh-userauth').bytes());
		await b.t.read();
		await b.t.send(new SshWriter().byte(Msg.CHANNEL_OPEN).bytes());
		await expect(b.t.read()).rejects.toThrow(/expected a user authentication request/);
		await b.done;
		void Disconnect;
	});

	it('refuses direct-tcpip and unknown channel types, and replies only to wanted global requests', async () => {
		const { t, done } = await raw();
		await t.send(new SshWriter().byte(Msg.SERVICE_REQUEST).string('ssh-userauth').bytes());
		await t.read();
		await t.send(
			userauth('ops', 'ssh-connection', 'password', (w) => void w.boolean(false).string('pw'))
		);
		await t.read();
		await t.send(
			new SshWriter()
				.byte(Msg.CHANNEL_OPEN)
				.string('direct-tcpip')
				.uint32(0)
				.uint32(1000)
				.uint32(1000)
				.string('h')
				.uint32(1)
				.string('o')
				.uint32(2)
				.bytes()
		);
		let r = new SshReader(await t.read());
		expect(r.byte()).toBe(Msg.CHANNEL_OPEN_FAILURE);
		r.uint32();
		expect(r.uint32()).toBe(1);
		await t.send(
			new SshWriter().byte(Msg.CHANNEL_OPEN).string('x11').uint32(1).uint32(1).uint32(1).bytes()
		);
		r = new SshReader(await t.read());
		r.byte();
		r.uint32();
		expect(r.uint32()).toBe(3);
		// no reply to a request that does not want one, a failure for one that does
		await t.send(
			new SshWriter()
				.byte(Msg.GLOBAL_REQUEST)
				.string('no-more-sessions@openssh.com')
				.boolean(false)
				.bytes()
		);
		await t.send(
			new SshWriter()
				.byte(Msg.GLOBAL_REQUEST)
				.string('tcpip-forward')
				.boolean(true)
				.string('0.0.0.0')
				.uint32(80)
				.bytes()
		);
		expect((await t.read())[0]).toBe(Msg.REQUEST_FAILURE);
		await t.close();
		await done;
	});

	it('negotiates strict key exchange with the edgeport client and survives a rekey under every cipher family', async () => {
		for (const cipher of [
			'aes256-gcm@openssh.com',
			'chacha20-poly1305@openssh.com',
			'aes256-ctr'
		]) {
			const { t, done } = await raw(options(), { cipher: [cipher] });
			expect(t.strictKex).toBe(true);
			const request = new SshWriter().byte(Msg.SERVICE_REQUEST).string('ssh-userauth').bytes();
			await t.send(request);
			expect((await t.read())[0]).toBe(Msg.SERVICE_ACCEPT);
			// the exchange after login keeps strict sequence numbers; a read drives the server's KEXINIT
			const reading = t.read();
			await t.requestRekey();
			await t.sendData(userauth('ops', 'ssh-connection', 'none'));
			expect((await reading)[0]).toBe(Msg.USERAUTH_FAILURE);
			await t.close();
			await done;
		}
	});

	it('refuses IGNORE, DEBUG and other messages inside a strict exchange', async () => {
		const none = new NoneCipher();
		const attempt = async (kex: string[], inject: Uint8Array) => {
			const { client, server } = pair();
			const done = _sshServerOver(server, flow, {}, {}, options());
			await client.writer.writeLine('SSH-2.0-test');
			await client.writer.write(await none.seal(0, buildKexInit({ kex })));
			await client.writer.write(await none.seal(1, inject));
			// the server answers with its identification and KEXINIT, then reads our packets
			await done;
			await client.close();
		};
		const strict = ['curve25519-sha256', 'kex-strict-c-v00@openssh.com'];
		for (const inject of [
			new SshWriter().byte(Msg.IGNORE).string('').bytes(),
			new SshWriter().byte(Msg.DEBUG).boolean(false).string('').string('').bytes(),
			new SshWriter().byte(Msg.GLOBAL_REQUEST).string('x').boolean(false).bytes()
		]) {
			await attempt(strict, inject);
		}
	});

	it('sends server-sig-algs to a client that offers ext-info-c, and only to that client', async () => {
		const withInfo = await raw(options(), { kex: ['curve25519-sha256', 'ext-info-c'] });
		const r = new SshReader(await withInfo.t.read());
		expect(r.byte()).toBe(Msg.EXT_INFO);
		expect(r.uint32()).toBe(1);
		expect(r.stringUtf8()).toBe('server-sig-algs');
		expect(r.stringUtf8().split(',')).toEqual([
			'ssh-ed25519',
			'ecdsa-sha2-nistp256',
			'rsa-sha2-512',
			'rsa-sha2-256'
		]);
		await withInfo.t.close();
		await withInfo.done;
		const without = await raw();
		await without.t.send(new SshWriter().byte(Msg.SERVICE_REQUEST).string('ssh-userauth').bytes());
		expect((await without.t.read())[0]).toBe(Msg.SERVICE_ACCEPT);
		await without.t.close();
		await without.done;
	});

	it('refuses a strict client whose first packet was not KEXINIT', async () => {
		const { client, server } = pair();
		const done = _sshServerOver(server, flow, {}, {}, options());
		await client.writer.writeLine('SSH-2.0-test');
		const none = new NoneCipher();
		await client.writer.write(
			await none.seal(0, new SshWriter().byte(Msg.IGNORE).string('').bytes())
		);
		const strict = buildKexInit({ kex: ['curve25519-sha256', 'kex-strict-c-v00@openssh.com'] });
		await client.writer.write(await none.seal(1, strict));
		await done;
		await client.close();
	});

	it('closes a client that sends an oversize or unterminated identification', async () => {
		const { client, server } = pair();
		const done = _sshServerOver(server, flow, {}, {}, options());
		await client.writer.write(new Uint8Array(400).fill(0x41));
		await done;
		await client.close();
	});

	it('ignores UNIMPLEMENTED and refuses malformed keys and signatures', async () => {
		const k = await generateHostKey();
		const user = await loadUserKey({ pem: k.pem });
		const { t, done } = await raw(options({ authenticatePublicKey: () => true, maxAuthTries: 10 }));
		await t.send(new SshWriter().byte(Msg.SERVICE_REQUEST).string('ssh-userauth').bytes());
		await t.read();
		await t.send(new SshWriter().byte(Msg.UNIMPLEMENTED).uint32(0).bytes());
		const key = (w: SshWriter) => void w.string(user.algorithm).string(user.publicBlob);
		await t.send(
			userauth(
				'ops',
				'ssh-connection',
				'publickey',
				(w) => w.boolean(true),
				key,
				(w) => void w.string(new Uint8Array(3))
			)
		);
		expect((await t.read())[0]).toBe(Msg.USERAUTH_FAILURE);
		await t.send(
			userauth(
				'ops',
				'ssh-connection',
				'publickey',
				(w) => void w.boolean(false).string('ssh-ed25519').string(new Uint8Array(2))
			)
		);
		expect((await t.read())[0]).toBe(Msg.USERAUTH_FAILURE);
		await t.close();
		await done;
	});

	it('serves channel requests in order: env, pty, resize, exec once, nothing after start', async () => {
		const names = Array.from({ length: 70 }, (_, i) => `V${i}`);
		const { t, done } = await raw(options({ acceptEnv: ['LANG', ...names] }));
		await t.send(new SshWriter().byte(Msg.SERVICE_REQUEST).string('ssh-userauth').bytes());
		await t.read();
		await t.send(
			userauth('ops', 'ssh-connection', 'password', (w) => void w.boolean(false).string('pw'))
		);
		await t.read();
		const open = async (id: number) => {
			await t.send(
				new SshWriter()
					.byte(Msg.CHANNEL_OPEN)
					.string('session')
					.uint32(id)
					.uint32(1 << 20)
					.uint32(32768)
					.bytes()
			);
			const r = new SshReader(await t.read());
			expect(r.byte()).toBe(Msg.CHANNEL_OPEN_CONFIRMATION);
			r.uint32();
			return r.uint32();
		};
		const ask = async (server: number, type: string, extra: (w: SshWriter) => void = () => {}) => {
			const w = new SshWriter().byte(Msg.CHANNEL_REQUEST).uint32(server).string(type).boolean(true);
			extra(w);
			await t.send(w.bytes());
			return (await t.read())[0] === Msg.CHANNEL_SUCCESS;
		};
		const env =
			(name: string, value = 'x') =>
			(w: SshWriter) =>
				void w.string(name).string(value);
		const first = await open(0);
		expect(await ask(first, 'env', env('LANG', 'C'))).toBe(true);
		expect(await ask(first, 'env', env('SECRET'))).toBe(false);
		expect(await ask(first, 'env', env('LANG', 'x'.repeat(5000)))).toBe(false);
		for (let i = 1; i < 64; i++) expect(await ask(first, 'env', env(`V${i}`))).toBe(true);
		expect(await ask(first, 'env', env('V64'))).toBe(false);
		expect(await ask(first, 'x11-req')).toBe(false);
		expect(
			await ask(first, 'window-change', (w) => void w.uint32(1).uint32(1).uint32(0).uint32(0))
		).toBe(false);
		const term = (w: SshWriter) =>
			void w.string('xterm').uint32(80).uint32(24).uint32(0).uint32(0).string(new Uint8Array(1));
		expect(await ask(first, 'pty-req', term)).toBe(true);
		expect(
			await ask(first, 'window-change', (w) => void w.uint32(90).uint32(30).uint32(0).uint32(0))
		).toBe(true);
		expect(await ask(first, 'exec', (w) => void w.string('cat'))).toBe(true);
		expect(await ask(first, 'exec', (w) => void w.string('cat'))).toBe(false);
		expect(await ask(first, 'pty-req', term)).toBe(false);
		expect(await ask(first, 'env', env('LANG'))).toBe(false);
		await t.close();
		await done;
	});

	it('starts keepalives by default and stops them with the connection', async () => {
		const { t, done } = await raw(options({ keepAliveMs: undefined }));
		await t.send(new SshWriter().byte(Msg.SERVICE_REQUEST).string('ssh-userauth').bytes());
		await t.read();
		await t.send(
			userauth('ops', 'ssh-connection', 'password', (w) => void w.boolean(false).string('pw'))
		);
		await t.read();
		await t.close();
		await done;
	});

	it('rethrows a failure that is not the client misbehaving', async () => {
		const { client, server } = pair();
		const run = _sshServerOver(server, flow, {}, {}, options({ algorithms: { kex: 5 as never } }));
		await client.writer.writeLine('SSH-2.0-test');
		await expect(run).rejects.toBeInstanceOf(TypeError);
		await client.close();
	});

	it('closes a client that offers no common algorithm', async () => {
		const { done, client } = serve();
		const t = new SshTransport(client);
		await expect(t.handshake({ algorithms: { cipher: ['3des-cbc'] } })).rejects.toThrow();
		await client.close();
		await done;
	});

	it('times out a client that never logs in', async () => {
		const { client, server } = pair();
		const done = _sshServerOver(server, flow, {}, {}, options({ authTimeoutMs: 20 }));
		await done;
		await client.close();
	});
});

describe('sshServer handler', () => {
	it('shapes an inbound socket as a core socket that cannot start TLS', async () => {
		const f = fakeInbound('tcp', '192.0.2.1:2222');
		const socket = _toCoreSocket(f.socket);
		expect(() => socket.startTls()).toThrow(ConnectionError);
		await socket[Symbol.asyncDispose]();
		expect(f.closes).toBe(1);
	});

	it('closes a client over its limiter budget without speaking', async () => {
		const limiter = new PeerLimiter({ limit: 1, windowMs: 60_000 });
		const handler = sshServer(options({ limiter }));
		const first = fakeInbound('tcp', '192.0.2.1:2222');
		first.end();
		await handler(first.socket, flow, {}, {});
		const second = fakeInbound('tcp', '192.0.2.1:2222');
		await handler(second.socket, flow, {}, {});
		expect(second.closes).toBe(1);
		expect(second.written).toEqual([]);
	});

	it('serves a client over an inbound socket and rethrows a handler bug', async () => {
		const f = fakeInbound('tcp', '192.0.2.1:2222');
		const handler = sshServer(options());
		const run = handler(f.socket, flow, {}, {});
		f.end();
		await run;
		expect(new TextDecoder().decode(f.written[0])).toMatch(/^SSH-2\.0-edgeport/);
		const bug = sshServer(options({ hostKeys: () => Promise.reject(new TypeError('config bug')) }));
		const g = fakeInbound('tcp', '192.0.2.1:2222');
		await expect(bug(g.socket, flow, {}, {})).rejects.toThrow('config bug');
		expect(g.closes).toBe(1);
		void ConnectionError;
	});
});
