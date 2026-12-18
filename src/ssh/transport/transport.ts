/**
 * @fileoverview The SSH transport layer: version exchange, key exchange (initial and
 * in-session re-exchange), NEWKEYS, and encrypted packet I/O with per-direction sequence
 * numbers (RFC 4253, including section 9 rekeying).
 *
 * The kex flow is shared between the initial handshake and rekey. On rekey the session
 * identifier stays the first H; new keys derive from the new K/H. `read()` transparently
 * handles an inbound KEXINIT (server-initiated rekey); a byte threshold or `requestRekey()`
 * drives client-initiated rekey. Sends are serialized (seal + write + sequence number must
 * be atomic) and application data is held while a rekey is in flight, per section 7.1.
 *
 * @author Gregory Mitchell
 * @since 1.0.0
 */
import { Msg, SERVER_IDENTIFICATION } from '../../constants.js';
import { ConnectionError, ProtocolError } from '../../core/errors.js';
import type { FramedReader, FramedWriter } from '../../core/framing.js';
import type { CoreSocket } from '../../core/socket.js';
import { cipherSizes, createPacketCipher } from '../../crypto/cipher.js';
import { verifyHostSignature, type UserKey } from '../../crypto/keys.js';
import { NoneCipher, type PacketCipher } from '../../crypto/packet.js';
import { computeExchangeHash, deriveSessionKeys } from '../../kex/exchange-hash.js';
import { createKex } from '../../kex/index.js';
import {
	buildKexInit,
	buildServerKexInit,
	firstKexPacketFollows,
	negotiate,
	negotiateServer,
	parseKexInit,
	STRICT_KEX_CLIENT,
	STRICT_KEX_SERVER,
	type AlgorithmPrefs,
	type ServerAlgorithms
} from '../../kex/kexinit.js';
import { SshReader, SshWriter } from '../../wire.js';
import { readIdentification, sendIdentification } from './identification.js';

/** Host-key verification hook for pinning (TOFU by default). */
export interface HostKeyVerifier {
	/** Returns whether to trust the server's host key (e.g. compare against a pinned key). */
	verify(keyType: string, key: Uint8Array): boolean | Promise<boolean>;
}

/** Options controlling the transport handshake. */
export interface TransportOptions {
	algorithms?: AlgorithmPrefs;
	hostKey?: HostKeyVerifier;
}

/** Options controlling the server side of the transport handshake. */
export interface ServerTransportOptions {
	/** The keys the server signs with; the offered host-key algorithms are theirs. */
	hostKeys: UserKey[];
	/** Optional narrowing of the offered kex, cipher and MAC lists. */
	algorithms?: Omit<ServerAlgorithms, 'hostKey'>;
}

// in-flight rekey bookkeeping
interface Rekey {
	ourKexInit: Uint8Array;
	sent: boolean;
	promise: Promise<void>;
	resolve: () => void;
	reject: (e: unknown) => void;
}

/** 1 GiB: a conservative default rekey threshold (OpenSSH's RekeyLimit default). */
const DEFAULT_REKEY_BYTES = 1 << 30;

/** The SSH transport: owns the socket, the active ciphers, and the packet sequence. */
export class SshTransport {
	readonly #reader: FramedReader;
	readonly #writer: FramedWriter;
	#tx: PacketCipher = new NoneCipher();
	#rx: PacketCipher = new NoneCipher();
	#txSeq = 0;
	#rxSeq = 0;
	#opts: TransportOptions = {};
	#vClient: Uint8Array = new Uint8Array(0);
	#vServer: Uint8Array = new Uint8Array(0);
	#installed = false;
	#bytesSinceKex = 0;
	#rekey: Rekey | null = null;
	#rekeyGate: Promise<void> | null = null;
	#writeChain: Promise<void> = Promise.resolve();
	#packetsRead = 0;
	#serverOpts: ServerTransportOptions | null = null;
	#strict = false;
	#inKex = false;
	/** Re-exchange keys after roughly this many bytes flow; 0 disables auto-rekey. */
	rekeyThresholdBytes = DEFAULT_REKEY_BYTES;
	/** The session identifier (H of the first kex); set after the handshake. */
	sessionId!: Uint8Array;

	/**
	 * @internal packets read from the server so far, including those {@link read} handles itself
	 * (kex, IGNORE, DEBUG); keepalive treats any of them as a sign the server is alive.
	 */
	get packetsRead(): number {
		return this.#packetsRead;
	}

	/**
	 * Whether strict key exchange (the Terrapin mitigation, CVE-2023-48795) was negotiated: both
	 * sides offered it in their first KEXINIT. Meaningful after the handshake.
	 *
	 * @since 1.2.0
	 */
	get strictKex(): boolean {
		return this.#strict;
	}

	constructor(private readonly socket: CoreSocket) {
		this.#reader = socket.reader;
		this.#writer = socket.writer;
	}

	/**
	 * Sends one binary packet. Seal + write + sequence-number increment run atomically (no
	 * two packets may interleave), and kex/control packets are never gated.
	 */
	send(payload: Uint8Array): Promise<void> {
		const task = this.#writeChain.then(async () => {
			await this.#writer.write(await this.#tx.seal(this.#txSeq, payload));
			this.#txSeq = (this.#txSeq + 1) >>> 0;
			this.#account(payload.length);
		});
		this.#writeChain = task.catch(() => {});
		return task;
	}

	/** Sends application (channel) data, holding it until any in-flight rekey completes. */
	async sendData(payload: Uint8Array): Promise<void> {
		if (this.#rekeyGate) await this.#rekeyGate;
		return this.send(payload);
	}

	// low-level read: decrypt one packet, advance the sequence, surface DISCONNECT, skip noise
	async #readRaw(): Promise<Uint8Array> {
		for (;;) {
			const payload = await this.#rx.open(this.#rxSeq, this.#reader);
			this.#rxSeq = (this.#rxSeq + 1) >>> 0;
			this.#packetsRead++;
			this.#account(payload.length);
			const type = payload[0];
			if (type === Msg.IGNORE || type === Msg.DEBUG) {
				// strict key exchange allows no extra packets before the keys are installed
				if (this.#strict && this.#inKex)
					throw new ProtocolError('unexpected packet during strict kex');
				continue;
			}
			if (type === Msg.DISCONNECT) {
				const r = new SshReader(payload);
				r.byte();
				const who = this.#serverOpts ? 'client' : 'server';
				throw new ConnectionError(`${who} disconnected (${r.uint32()}): ${r.stringUtf8()}`, {
					protocol: 'ssh'
				});
			}
			return payload;
		}
	}

	/** Reads one packet, transparently performing a rekey if the server sends KEXINIT. */
	async read(): Promise<Uint8Array> {
		for (;;) {
			const p = await this.#readRaw();
			if (p[0] === Msg.KEXINIT) {
				await this.#doRekey(p);
				continue;
			}
			return p;
		}
	}

	// reads until a specific kex/control message; answers global requests so we don't stall
	async #expect(type: number): Promise<Uint8Array> {
		for (;;) {
			const p = await this.#readRaw();
			if (p[0] === type) return p;
			if (this.#strict && this.#inKex) {
				throw new ProtocolError(`strict kex: unexpected message ${p[0]}, wanted ${type}`);
			}
			if (p[0] === Msg.GLOBAL_REQUEST) {
				await this.send(new SshWriter().byte(Msg.REQUEST_FAILURE).bytes());
				continue;
			}
			if (p[0] === Msg.UNIMPLEMENTED) continue;
			throw new ProtocolError(`expected SSH message ${type}, got ${p[0]}`);
		}
	}

	/** Runs the full client handshake to the point of installed session keys. */
	async handshake(opts: TransportOptions = {}): Promise<void> {
		this.#opts = opts;
		this.#inKex = true;
		this.#vClient = await sendIdentification(this.#writer);
		this.#vServer = await readIdentification(this.#reader);

		const iClient = buildKexInit(opts.algorithms, true);
		await this.send(iClient);
		const iServer = await this.#expect(Msg.KEXINIT);
		this.#strict = parseKexInit(iServer).kex.includes(STRICT_KEX_SERVER);
		// a packet ahead of the server's KEXINIT is how the Terrapin attack shifts the sequence numbers
		if (this.#strict && this.#packetsRead !== 1) {
			throw new ProtocolError('strict kex: the first packet was not KEXINIT');
		}
		await this.#completeKex(iClient, iServer, true);
		this.#inKex = false;
	}

	/**
	 * Runs the full server handshake to the point of installed session keys: sends our
	 * identification, offers the host keys' algorithms, and signs the exchange hash.
	 *
	 * @param opts - The host keys and optional algorithm lists.
	 * @since 1.2.0
	 */
	async serverHandshake(opts: ServerTransportOptions): Promise<void> {
		this.#serverOpts = opts;
		this.#inKex = true;
		this.#vServer = await sendIdentification(this.#writer, SERVER_IDENTIFICATION);
		this.#vClient = await readIdentification(this.#reader, { preamble: 1, maxLine: 255 });
		const iServer = this.#serverKexInit();
		await this.send(iServer);
		const iClient = await this.#expect(Msg.KEXINIT);
		// the first packet of a strict client must be its KEXINIT, so nothing was skipped before it
		if (parseKexInit(iClient).kex.includes(STRICT_KEX_CLIENT) && this.#packetsRead !== 1) {
			throw new ProtocolError('strict kex: the first packet was not KEXINIT');
		}
		await this.#completeKexServer(iClient, iServer, true);
		this.#inKex = false;
	}

	#serverKexInit(): Uint8Array {
		const o = this.#serverOpts!;
		return buildServerKexInit({ ...o.algorithms, hostKey: o.hostKeys.map((k) => k.algorithm) });
	}

	// the server's half of the shared kex flow: read Q_C, answer with K_S, Q_S and the signature over H
	async #completeKexServer(
		iClient: Uint8Array,
		iServer: Uint8Array,
		initial: boolean
	): Promise<void> {
		const o = this.#serverOpts!;
		const offered = { ...o.algorithms, hostKey: o.hostKeys.map((k) => k.algorithm) };
		const lists = parseKexInit(iClient);
		const neg = negotiateServer(lists, offered);
		if (initial) this.#strict = lists.kex.includes(STRICT_KEX_CLIENT);
		// a client that guessed wrong and sent its kex packet anyway: that packet is dropped (4253 7.1)
		if (
			firstKexPacketFollows(iClient) &&
			(lists.kex[0] !== neg.kex || lists.hostKey[0] !== neg.hostKey)
		) {
			await this.#readRaw();
		}
		const key = o.hostKeys.find((k) => k.algorithm === neg.hostKey)!;
		const init = new SshReader(await this.#expect(Msg.KEX_ECDH_INIT));
		init.byte();
		const qClient = init.string();
		const kex = await createKex(neg.kex);
		const sharedSecret = await kex.deriveSecret(qClient);
		const h = await computeExchangeHash(kex.hash, {
			vClient: this.#vClient,
			vServer: this.#vServer,
			iClient,
			iServer,
			hostKey: key.publicBlob,
			qClient,
			qServer: kex.publicKey,
			sharedSecret
		});
		const signature = await key.sign(h);
		await this.send(
			new SshWriter()
				.byte(Msg.KEX_ECDH_REPLY)
				.string(key.publicBlob)
				.string(kex.publicKey)
				.string(signature)
				.bytes()
		);
		if (initial) this.sessionId = h;

		await this.send(new SshWriter().byte(Msg.NEWKEYS).bytes());
		if (this.#strict) this.#txSeq = 0;
		await this.#expect(Msg.NEWKEYS);
		if (this.#strict) this.#rxSeq = 0;

		const keysC2S = await deriveSessionKeys(
			kex.hash,
			sharedSecret,
			h,
			this.sessionId,
			cipherSizes(neg.cipherC2S, neg.macC2S)
		);
		const keysS2C = await deriveSessionKeys(
			kex.hash,
			sharedSecret,
			h,
			this.sessionId,
			cipherSizes(neg.cipherS2C, neg.macS2C)
		);
		this.#tx = await createPacketCipher(neg.cipherS2C, neg.macS2C, keysS2C.s2c);
		this.#rx = await createPacketCipher(neg.cipherC2S, neg.macC2S, keysC2S.c2s);
		this.#installed = true;
		this.#bytesSinceKex = 0;
		// RFC 8308: without server-sig-algs, OpenSSH signs an RSA login with SHA-1 ssh-rsa, which is refused
		if (initial && lists.kex.includes('ext-info-c')) {
			const sigAlgs = ['ssh-ed25519', 'ecdsa-sha2-nistp256', 'rsa-sha2-512', 'rsa-sha2-256'];
			await this.send(
				new SshWriter()
					.byte(Msg.EXT_INFO)
					.uint32(1)
					.string('server-sig-algs')
					.string(sigAlgs.join(','))
					.bytes()
			);
		}
	}

	/**
	 * Sends SSH_MSG_DISCONNECT and closes the socket. Failures are swallowed: the peer may be gone.
	 *
	 * @param reason - The RFC 4253 section 11.1 reason code.
	 * @param description - A short text for the peer; never put a secret in it.
	 * @since 1.2.0
	 */
	async disconnect(reason: number, description: string): Promise<void> {
		await this.send(
			new SshWriter().byte(Msg.DISCONNECT).uint32(reason).string(description).string('').bytes()
		).catch(() => {});
		await this.close().catch(() => {});
	}

	// the shared kex flow: ECDH -> verify host signature over H -> NEWKEYS -> install keys
	async #completeKex(iClient: Uint8Array, iServer: Uint8Array, initial: boolean): Promise<void> {
		const neg = negotiate(parseKexInit(iServer), this.#opts.algorithms);
		const kex = await createKex(neg.kex);
		await this.send(new SshWriter().byte(Msg.KEX_ECDH_INIT).string(kex.publicKey).bytes());

		const reply = new SshReader(await this.#expect(Msg.KEX_ECDH_REPLY));
		reply.byte();
		const hostKey = reply.string();
		const qServer = reply.string();
		const signature = reply.string();

		const sharedSecret = await kex.deriveSecret(qServer);
		const h = await computeExchangeHash(kex.hash, {
			vClient: this.#vClient,
			vServer: this.#vServer,
			iClient,
			iServer,
			hostKey,
			qClient: kex.publicKey,
			qServer,
			sharedSecret
		});

		if (!(await verifyHostSignature(neg.hostKey, hostKey, signature, h))) {
			throw new ProtocolError('server host key signature verification failed');
		}
		if (initial) {
			this.sessionId = h;
			if (this.#opts.hostKey && !(await this.#opts.hostKey.verify(neg.hostKey, hostKey))) {
				throw new ConnectionError('host key rejected by verifier', { protocol: 'ssh' });
			}
		}

		await this.send(new SshWriter().byte(Msg.NEWKEYS).bytes());
		if (this.#strict) this.#txSeq = 0;
		await this.#expect(Msg.NEWKEYS);
		if (this.#strict) this.#rxSeq = 0;

		// both directions derive from the same K/H but always the original session id
		const keysC2S = await deriveSessionKeys(
			kex.hash,
			sharedSecret,
			h,
			this.sessionId,
			cipherSizes(neg.cipherC2S, neg.macC2S)
		);
		const keysS2C = await deriveSessionKeys(
			kex.hash,
			sharedSecret,
			h,
			this.sessionId,
			cipherSizes(neg.cipherS2C, neg.macS2C)
		);
		this.#tx = await createPacketCipher(neg.cipherC2S, neg.macC2S, keysC2S.c2s);
		this.#rx = await createPacketCipher(neg.cipherS2C, neg.macS2C, keysS2C.s2c);
		this.#installed = true;
		this.#bytesSinceKex = 0;
	}

	// counts traffic and triggers a client-initiated rekey past the byte threshold
	#account(n: number): void {
		if (!this.#installed) return;
		this.#bytesSinceKex += n;
		if (
			this.rekeyThresholdBytes > 0 &&
			this.#bytesSinceKex > this.rekeyThresholdBytes &&
			!this.#rekey
		) {
			this.#bytesSinceKex = 0;
			// auto-rekey failures surface via the read/write path; don't leak an unhandled rejection
			void this.requestRekey().catch(() => {});
		}
	}

	#beginRekey(): Rekey {
		let resolve!: () => void;
		let reject!: (e: unknown) => void;
		const promise = new Promise<void>((res, rej) => {
			resolve = res;
			reject = rej;
		});
		const rekey: Rekey = {
			ourKexInit: this.#serverOpts ? this.#serverKexInit() : buildKexInit(this.#opts.algorithms),
			sent: false,
			promise,
			resolve,
			reject
		};
		this.#rekey = rekey;
		this.#rekeyGate = promise; // hold application data until rekey resolves
		return rekey;
	}

	/**
	 * Initiates a key re-exchange (client-side), or returns the in-flight one. Resolves once
	 * new keys are installed.
	 *
	 * @returns A promise that settles when the rekey completes.
	 * @since 1.0.0
	 */
	requestRekey(): Promise<void> {
		const rekey = this.#rekey ?? this.#beginRekey();
		if (!rekey.sent) {
			rekey.sent = true;
			this.send(rekey.ourKexInit).catch((e) => this.#finishRekey(rekey, e));
		}
		return rekey.promise;
	}

	#finishRekey(rekey: Rekey, err?: unknown): void {
		if (this.#rekey !== rekey) return;
		this.#rekey = null;
		this.#rekeyGate = null;
		if (err) rekey.reject(err);
		else rekey.resolve();
	}

	// drives a key re-exchange after a KEXINIT arrives (server- or client-initiated)
	async #doRekey(serverKexInit: Uint8Array): Promise<void> {
		const rekey = this.#rekey ?? this.#beginRekey();
		if (!rekey.sent) {
			rekey.sent = true;
			await this.send(rekey.ourKexInit);
		}
		try {
			// the argument is the peer's KEXINIT: the server's when we are the client, the client's when we serve
			if (this.#serverOpts) await this.#completeKexServer(serverKexInit, rekey.ourKexInit, false);
			else await this.#completeKex(rekey.ourKexInit, serverKexInit, false);
			this.#finishRekey(rekey);
		} catch (err) {
			this.#finishRekey(rekey, err);
			throw err;
		}
	}

	/** Closes the underlying socket. */
	close(): Promise<void> {
		return this.socket.close();
	}
}
