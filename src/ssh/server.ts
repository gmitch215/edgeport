/**
 * @fileoverview An SSH server for an inbound TCP port.
 *
 * Spectrum forwards one declared TCP port to a Worker's `connect()` handler. {@link sshServer}
 * runs the SSH transport as the server on that socket: key exchange signed with a host key the
 * caller supplies, user authentication through caller-supplied verifiers, and `session` channels
 * whose `exec`, `shell` and `subsystem` requests go to caller handlers. The SFTP subsystem is
 * `sftpSubsystem` in `edgeport/sftp`. Keep one connection in one Durable Object, so the socket,
 * the handler streams and the storage behind them share one I/O context.
 *
 * @author Gregory Mitchell
 * @since 1.2.0
 */
import { Disconnect, Msg } from '../constants.js';
import { AuthError, ConnectionError, ProtocolError, TimeoutError } from '../core/errors.js';
import { StreamFramedReader, StreamFramedWriter } from '../core/framing.js';
import type { CoreSocket } from '../core/socket.js';
import { publicKeyFingerprint } from '../crypto/hostkey.js';
import { loadUserKey, verifyHostSignature, type UserKey } from '../crypto/keys.js';
import type { PeerLimiter } from '../inbound/limit.js';
import type { FlowInfo, InboundHandler, InboundSocket } from '../inbound/types.js';
import type { ServerAlgorithms } from '../kex/kexinit.js';
import { withTimeout } from '../util/timeout.js';
import { SshReader, SshWriter } from '../wire.js';
import { SshConnection, type SshChannel } from './connection.js';
import { SshTransport } from './transport/transport.js';

const SERVICE = 'ssh-connection';
const noop = () => {};
const MAX_ENV = 64;
const MAX_ENV_VALUE = 4096;
// signing algorithms a client key may use; ssh-rsa (SHA-1) is not among them
const KEY_BLOB_TYPE: Record<string, string> = {
	'ssh-ed25519': 'ssh-ed25519',
	'ecdsa-sha2-nistp256': 'ecdsa-sha2-nistp256',
	'rsa-sha2-256': 'ssh-rsa',
	'rsa-sha2-512': 'ssh-rsa'
};
const MIN_RSA_BITS = 2048;

/**
 * A host key for {@link sshServer}: a PEM (PKCS#8 or OpenSSH format) with its optional
 * passphrase, or an extractable private `CryptoKey`. Take the PEM from a secret binding.
 *
 * @since 1.2.0
 */
export type SshHostKeyInput =
	| {
			/** The private key text, PKCS#8 or OpenSSH format. */
			pem: string;
			/** Decrypts an encrypted key. */
			passphrase?: string;
	  }
	| CryptoKey;

/**
 * A public key a client offered for authentication. The signature is verified before
 * {@link SshServerOptions.authenticatePublicKey} is asked about a signed request.
 *
 * @since 1.2.0
 */
export interface SshPublicKey {
	/** The signing algorithm: `ssh-ed25519`, `ecdsa-sha2-nistp256`, `rsa-sha2-256` or `rsa-sha2-512`. */
	algorithm: string;
	/** The SSH public-key blob, as found in `authorized_keys` after base64 decoding. */
	blob: Uint8Array;
	/** The `SHA256:` fingerprint of the blob. */
	fingerprint: string;
}

/**
 * One authentication attempt, passed to {@link SshServerOptions.onAuth}. It never carries a
 * password or a key blob.
 *
 * @since 1.2.0
 */
export interface SshAuthEvent {
	/** The user name the client gave. */
	user: string;
	/** `'password'` or `'publickey'`. */
	method: 'password' | 'publickey';
	/** Whether the attempt succeeded. */
	success: boolean;
	/** The client address from the flow. */
	remoteAddress: string;
	/** The offered key's fingerprint, for a public-key attempt. */
	fingerprint?: string;
}

/**
 * The pseudo-terminal a client asked for with `pty-req`.
 *
 * @since 1.2.0
 */
export interface SshServerPty {
	/** The `TERM` value. */
	term: string;
	/** Width in columns. */
	cols: number;
	/** Height in rows. */
	rows: number;
	/** Width in pixels, or 0. */
	width: number;
	/** Height in pixels, or 0. */
	height: number;
}

/**
 * What a handler sees of one `exec`, `shell` or `subsystem` request.
 *
 * @since 1.2.0
 */
export interface SshServerSession {
	/** The authenticated user. */
	readonly user: string;
	/** The connection's flow facts, including the client address. */
	readonly flow: FlowInfo;
	/** Which request started this handler. */
	readonly kind: 'exec' | 'shell' | 'subsystem';
	/** The command line of an `exec` request. */
	readonly command?: string;
	/** The subsystem name of a `subsystem` request. */
	readonly subsystem?: string;
	/** The terminal the client requested, when it sent `pty-req` first. */
	readonly pty?: SshServerPty;
	/** Environment variables the client sent that {@link SshServerOptions.acceptEnv} allows. */
	readonly env: Readonly<Record<string, string>>;
	/** Bytes the client sends. Read it to keep the client's send window open. */
	readonly stdin: ReadableStream<Uint8Array>;
	/** Aborts when the channel closes, whichever side closed it. */
	readonly signal: AbortSignal;
	/** Writes to the client's stdout. Waits for the client's send window. */
	write(data: Uint8Array | string): Promise<void>;
	/** Writes to the client's stderr. */
	writeError(data: Uint8Array | string): Promise<void>;
	/** Calls `listener` when the client resizes its terminal (`window-change`). */
	onResize(listener: (size: SshServerPty) => void): void;
}

/**
 * Serves one `exec`, `shell` or `subsystem` request. The channel ends when it settles; a
 * returned number is the exit status (default 0), and a throw ends it with status 1 without
 * sending the error to the client.
 *
 * @typeParam Env - The Worker's bindings.
 * @typeParam Ctx - The execution context type.
 * @since 1.2.0
 */
export type SshSessionHandler<Env = unknown, Ctx = unknown> = (
	session: SshServerSession,
	env: Env,
	ctx: Ctx
) => number | void | Promise<number | void>;

/**
 * Options for {@link sshServer}.
 *
 * @typeParam Env - The Worker's bindings.
 * @typeParam Ctx - The execution context type.
 * @since 1.2.0
 */
export interface SshServerOptions<Env = unknown, Ctx = unknown> {
	/**
	 * The keys the server signs with, one per algorithm (the first of an algorithm wins). Give a
	 * function to read them from `env` at connect time.
	 */
	hostKeys:
		| SshHostKeyInput[]
		| ((flow: FlowInfo, env: Env) => SshHostKeyInput[] | Promise<SshHostKeyInput[]>);
	/**
	 * Decides a password login. Return `true` to accept. A throw counts as a refusal. Compare in
	 * constant time and keep the stored value hashed.
	 */
	authenticatePassword?: (
		user: string,
		password: string,
		flow: FlowInfo,
		env: Env
	) => boolean | Promise<boolean>;
	/** Decides whether `key` may log in as `user`; the server checks the signature itself. */
	authenticatePublicKey?: (
		user: string,
		key: SshPublicKey,
		flow: FlowInfo,
		env: Env
	) => boolean | Promise<boolean>;
	/** Serves `exec` requests. Without it they are refused. */
	exec?: SshSessionHandler<Env, Ctx>;
	/** Serves `shell` requests. Without it they are refused. */
	shell?: SshSessionHandler<Env, Ctx>;
	/** Serves `subsystem` requests by name, for example `{ sftp: sftpSubsystem(fs) }`. */
	subsystems?: Record<string, SshSessionHandler<Env, Ctx>>;
	/** Environment variable names a client may set; every other `env` request is refused. */
	acceptEnv?: string[];
	/** Narrows the offered key exchange, cipher and MAC lists. */
	algorithms?: Omit<ServerAlgorithms, 'hostKey'>;
	/** Failed attempts before the client is disconnected (default 6). */
	maxAuthTries?: number;
	/** Time allowed for the handshake and login together, in milliseconds (default 30000). */
	authTimeoutMs?: number;
	/** Most channels open at once on one connection (default 10). */
	maxChannels?: number;
	/** Milliseconds between keepalive requests, and 0 for none (default 30000). */
	keepAliveMs?: number;
	/** Silent keepalive intervals before the connection closes (default 3). */
	keepAliveCountMax?: number;
	/**
	 * Bytes of traffic after which the server starts a key re-exchange, and 0 for never (default
	 * 1 GiB, the OpenSSH default). The client can also start one at any time.
	 */
	rekeyThresholdBytes?: number;
	/** Counts connections per client address; a client over its budget is closed unanswered. */
	limiter?: PeerLimiter;
	/** Called after every password and public-key attempt. A throw is ignored. */
	onAuth?: (event: SshAuthEvent) => void;
}

interface ChannelState {
	env: Record<string, string>;
	pty?: SshServerPty;
	started: boolean;
	resize: ((size: SshServerPty) => void)[];
	abort: AbortController;
}

/**
 * Shapes the socket a `connect()` handler receives as a core socket.
 *
 * @internal
 */
export function _toCoreSocket(socket: InboundSocket): CoreSocket {
	return {
		reader: new StreamFramedReader(socket.readable),
		writer: new StreamFramedWriter(socket.writable),
		closed: socket.closed,
		close: () => socket.close().catch(noop),
		startTls() {
			throw new ConnectionError('startTls is not available on an inbound socket');
		},
		[Symbol.asyncDispose]() {
			return this.close();
		}
	};
}

async function loadHostKeys(
	opts: SshServerOptions<any, any>,
	flow: FlowInfo,
	env: unknown
): Promise<UserKey[]> {
	const inputs =
		typeof opts.hostKeys === 'function' ? await opts.hostKeys(flow, env) : opts.hostKeys;
	const keys = new Map<string, UserKey>();
	for (const input of inputs) {
		let key: UserKey;
		try {
			key = await loadUserKey(input);
		} catch {
			// the cause is dropped on purpose: nothing about the key material belongs in an error
			throw new ProtocolError('ssh host key could not be loaded', { protocol: 'ssh' });
		}
		if (!keys.has(key.algorithm)) keys.set(key.algorithm, key);
	}
	if (keys.size === 0) throw new ProtocolError('ssh server has no host key', { protocol: 'ssh' });
	return [...keys.values()];
}

// true when the blob is a key of the type the algorithm signs for, and an RSA key is not weak
function acceptableKeyBlob(algorithm: string, blob: Uint8Array): boolean {
	try {
		const r = new SshReader(blob);
		if (r.stringUtf8() !== KEY_BLOB_TYPE[algorithm]) return false;
		if (algorithm.startsWith('rsa-')) {
			r.mpint();
			const n = r.mpint();
			let i = 0;
			while (i < n.length && n[i] === 0) i++;
			return (n.length - i) * 8 >= MIN_RSA_BITS - 7;
		}
		return true;
	} catch {
		return false;
	}
}

/**
 * Builds a handler that serves SSH on an inbound TCP port.
 *
 * The handler reads the client's identification, negotiates and signs the key exchange with the
 * host keys, runs user authentication through `authenticatePassword` and
 * `authenticatePublicKey`, and then serves `session` channels. It resolves when the connection
 * ends. Anything a client does wrong (a bad packet, a failed login, a timeout) ends that
 * connection quietly; only a host key that cannot be loaded throws, because that is a
 * deployment mistake.
 *
 * Run it in a Durable Object: hand the socket over with `handOff` and call the handler from the
 * object's `accept(socket, flow)`. Everything a session touches then shares one I/O context.
 *
 * @typeParam Env - The Worker's bindings.
 * @typeParam Ctx - The execution context type.
 * @param opts - Host keys, verifiers, session handlers and limits.
 * @returns A handler for a `createConnectRouter` table.
 * @throws {ProtocolError} At call time, if no verifier is given.
 * @since 1.2.0
 * @example
 * ```typescript
 * import { DurableObject } from 'cloudflare:workers';
 * import { createConnectRouter, handOff } from 'edgeport/inbound';
 * import { sshServer } from 'edgeport/ssh';
 * import { memorySftpFileSystem, sftpSubsystem } from 'edgeport/sftp';
 *
 * export class Sshd extends DurableObject<Env> {
 * 	#serve = sshServer<Env>({
 * 		hostKeys: (flow, env) => [{ pem: env.SSH_HOST_KEY }],
 * 		authenticatePassword: (user, pass, flow, env) => user === 'ops' && pass === env.OPS_PASSWORD,
 * 		subsystems: { sftp: sftpSubsystem(memorySftpFileSystem()) },
 * 		exec: async (session) => {
 * 			await session.write(`you ran: ${session.command}\n`);
 * 		}
 * 	});
 * 	accept(socket: Socket, flow: FlowInfo) {
 * 		return this.#serve(socket, flow, this.env, this.ctx);
 * 	}
 * }
 *
 * export default {
 * 	connect: createConnectRouter<Env>({
 * 		tcp: { 2222: handOff((flow, env) => env.SSHD.getByName('main')) }
 * 	})
 * };
 * ```
 */
export function sshServer<Env = unknown, Ctx = unknown>(
	opts: SshServerOptions<Env, Ctx>
): InboundHandler<Env, Ctx> {
	if (!opts.authenticatePassword && !opts.authenticatePublicKey) {
		throw new ProtocolError('sshServer needs authenticatePassword or authenticatePublicKey', {
			protocol: 'ssh'
		});
	}
	return async (socket, flow, env, ctx) => {
		if (opts.limiter && !opts.limiter.allow(flow.remoteAddress)) {
			await socket.close().catch(noop);
			return;
		}
		await _sshServerOver(_toCoreSocket(socket), flow, env, ctx, opts);
	};
}

/**
 * {@link sshServer} over an already wrapped socket.
 *
 * @internal
 */
export async function _sshServerOver<Env, Ctx>(
	core: CoreSocket,
	flow: FlowInfo,
	env: Env,
	ctx: Ctx,
	opts: SshServerOptions<Env, Ctx>
): Promise<void> {
	let hostKeys: UserKey[];
	try {
		hostKeys = await loadHostKeys(opts, flow, env);
	} catch (error) {
		await core.close();
		throw error;
	}
	const transport = new SshTransport(core);
	if (opts.rekeyThresholdBytes !== undefined)
		transport.rekeyThresholdBytes = opts.rekeyThresholdBytes;
	try {
		const user = await withTimeout(
			(async () => {
				await transport.serverHandshake({ hostKeys, algorithms: opts.algorithms });
				return authenticateClient(transport, opts, flow, env);
			})(),
			opts.authTimeoutMs ?? 30_000,
			'ssh login'
		);
		await serveSessions(transport, user, opts, flow, env, ctx);
	} catch (error) {
		// a client that misbehaves or goes away ends its own connection; a bug in a handler does not
		if (!(
			error instanceof ConnectionError ||
			error instanceof ProtocolError ||
			error instanceof AuthError ||
			error instanceof TimeoutError
		)) {
			throw error;
		}
	} finally {
		await transport.close().catch(noop);
	}
}

// answers the ssh-userauth service and loops over requests until one succeeds; returns the user
async function authenticateClient<Env, Ctx>(
	t: SshTransport,
	opts: SshServerOptions<Env, Ctx>,
	flow: FlowInfo,
	env: Env
): Promise<string> {
	const maxTries = opts.maxAuthTries ?? 6;
	const methods = [
		...(opts.authenticatePublicKey ? ['publickey'] : []),
		...(opts.authenticatePassword ? ['password'] : [])
	];
	const request = new SshReader(await t.read());
	if (request.byte() !== Msg.SERVICE_REQUEST || request.stringUtf8() !== 'ssh-userauth') {
		await t.disconnect(Disconnect.SERVICE_NOT_AVAILABLE, 'ssh-userauth required');
		throw new ProtocolError('client did not request ssh-userauth', { protocol: 'ssh' });
	}
	await t.send(new SshWriter().byte(Msg.SERVICE_ACCEPT).string('ssh-userauth').bytes());

	const fail = () =>
		t.send(new SshWriter().byte(Msg.USERAUTH_FAILURE).nameList(methods).boolean(false).bytes());
	const report = (event: SshAuthEvent) => {
		try {
			opts.onAuth?.(event);
		} catch {
			// a reporting hook must not decide the login
		}
	};
	let failures = 0;
	for (;;) {
		const p = await t.read();
		if (p[0] === Msg.UNIMPLEMENTED) continue;
		const r = new SshReader(p);
		if (r.byte() !== Msg.USERAUTH_REQUEST) {
			await t.disconnect(Disconnect.PROTOCOL_ERROR, 'expected a user authentication request');
			throw new ProtocolError('unexpected packet before authentication', { protocol: 'ssh' });
		}
		const user = r.stringUtf8();
		const service = r.stringUtf8();
		const method = r.stringUtf8();
		let ok = false;
		let counted = true;
		let fingerprint: string | undefined;
		try {
			if (service !== SERVICE) {
				ok = false;
			} else if (method === 'password' && opts.authenticatePassword) {
				const change = r.boolean();
				const password = r.stringUtf8();
				if (!change) ok = (await opts.authenticatePassword(user, password, flow, env)) === true;
				report({ user, method: 'password', success: ok, remoteAddress: flow.remoteAddress });
			} else if (method === 'publickey' && opts.authenticatePublicKey) {
				const signed = r.boolean();
				const algorithm = r.stringUtf8();
				const blob = r.string();
				if (acceptableKeyBlob(algorithm, blob)) {
					fingerprint = await publicKeyFingerprint(blob);
					const key: SshPublicKey = { algorithm, blob, fingerprint };
					const authorized = (await opts.authenticatePublicKey(user, key, flow, env)) === true;
					if (!signed) {
						// the query form: tell the client whether signing with this key is worth a try
						counted = false;
						if (authorized) {
							await t.send(
								new SshWriter().byte(Msg.USERAUTH_PK_OK).string(algorithm).string(blob).bytes()
							);
							continue;
						}
					} else if (authorized) {
						const signature = r.string();
						const data = new SshWriter()
							.string(t.sessionId)
							.byte(Msg.USERAUTH_REQUEST)
							.string(user)
							.string(service)
							.string('publickey')
							.boolean(true)
							.string(algorithm)
							.string(blob)
							.bytes();
						ok = await verifySignature(algorithm, blob, signature, data);
					}
					report({
						user,
						method: 'publickey',
						success: ok,
						remoteAddress: flow.remoteAddress,
						fingerprint
					});
				}
			} else if (method === 'none') {
				counted = false;
			}
		} catch {
			// a verifier that throws, or a request that does not parse, is a refusal
			ok = false;
		}
		if (ok) {
			await t.send(new SshWriter().byte(Msg.USERAUTH_SUCCESS).bytes());
			return user;
		}
		if (counted && ++failures >= maxTries) {
			await t.disconnect(
				Disconnect.NO_MORE_AUTH_METHODS_AVAILABLE,
				'too many authentication failures'
			);
			throw new AuthError('too many authentication failures', { methods });
		}
		await fail();
	}
}

async function verifySignature(
	algorithm: string,
	blob: Uint8Array,
	signature: Uint8Array,
	data: Uint8Array
): Promise<boolean> {
	try {
		if (new SshReader(signature).stringUtf8() !== algorithm) return false;
		return await verifyHostSignature(algorithm, blob, signature, data);
	} catch {
		return false;
	}
}

// the connection layer in server mode: runs until the client disconnects or the transport fails
async function serveSessions<Env, Ctx>(
	t: SshTransport,
	user: string,
	opts: SshServerOptions<Env, Ctx>,
	flow: FlowInfo,
	env: Env,
	ctx: Ctx
): Promise<void> {
	const states = new WeakMap<SshChannel, ChannelState>();
	const accepted = new Set(opts.acceptEnv ?? []);

	const start = (
		ch: SshChannel,
		state: ChannelState,
		handler: SshSessionHandler<Env, Ctx>,
		kind: SshServerSession['kind'],
		extra: { command?: string; subsystem?: string }
	) => {
		state.started = true;
		const session: SshServerSession = {
			user,
			flow,
			kind,
			...extra,
			pty: state.pty,
			env: { ...state.env },
			stdin: ch.stdout,
			signal: state.abort.signal,
			write: (data) => ch.write(data),
			writeError: (data) => ch.writeError(data),
			onResize: (listener) => void state.resize.push(listener)
		};
		void (async () => {
			let code = 0;
			try {
				code = (await handler(session, env, ctx)) ?? 0;
			} catch {
				code = 1;
			}
			try {
				await ch.sendExitStatus(code);
				await ch.eof();
				await ch.close();
			} catch {
				// the channel or connection is already gone
			}
		})();
	};

	const conn = new SshConnection(t, {
		maxChannels: opts.maxChannels ?? 10,
		onSession(ch) {
			const state: ChannelState = {
				env: {},
				started: false,
				resize: [],
				abort: new AbortController()
			};
			states.set(ch, state);
			void ch.exit.then(() => state.abort.abort());
		},
		onRequest(ch, type, r) {
			const state = states.get(ch)!;
			switch (type) {
				case 'pty-req': {
					if (state.started) return false;
					const term = r.stringUtf8();
					state.pty = {
						term,
						cols: r.uint32(),
						rows: r.uint32(),
						width: r.uint32(),
						height: r.uint32()
					};
					return true;
				}
				case 'env': {
					const name = r.stringUtf8();
					const value = r.stringUtf8();
					if (state.started || !accepted.has(name) || value.length > MAX_ENV_VALUE) return false;
					if (Object.keys(state.env).length >= MAX_ENV) return false;
					state.env[name] = value;
					return true;
				}
				case 'window-change': {
					if (!state.pty) return false;
					state.pty = {
						...state.pty,
						cols: r.uint32(),
						rows: r.uint32(),
						width: r.uint32(),
						height: r.uint32()
					};
					for (const listener of state.resize) listener(state.pty);
					return true;
				}
				case 'exec':
				case 'shell':
				case 'subsystem': {
					if (state.started) return false;
					const command = type === 'exec' ? r.stringUtf8() : undefined;
					const subsystem = type === 'subsystem' ? r.stringUtf8() : undefined;
					const handler =
						type === 'exec'
							? opts.exec
							: type === 'shell'
								? opts.shell
								: Object.hasOwn(opts.subsystems ?? {}, subsystem!)
									? opts.subsystems![subsystem!]
									: undefined;
					if (!handler) return false;
					start(ch, state, handler, type, { command, subsystem });
					return true;
				}
				default:
					return false;
			}
		}
	});
	conn._keepAlive(opts.keepAliveMs ?? 30_000, opts.keepAliveCountMax ?? 3);
	await conn.done;
	await conn.close().catch(noop);
}
