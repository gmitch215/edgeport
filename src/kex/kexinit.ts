/**
 * @fileoverview SSH_MSG_KEXINIT build/parse and algorithm negotiation (RFC 4253 7.1).
 *
 * Negotiation is a pure function over the two algorithm name-lists, so it is fully
 * unit-tested - including the clean failure when no cipher is shared (never a hang).
 *
 * @author Gregory Mitchell
 * @since 1.0.0
 */
import { Msg } from '../constants.js';
import { ProtocolError } from '../core/errors.js';
import { randomBytes } from '../crypto/primitives.js';
import { SshReader, SshWriter } from '../wire.js';

/** Our supported algorithms, in client preference order. */
export const CLIENT_ALGORITHMS = {
	/** Key exchange methods. */
	kex: ['curve25519-sha256', 'curve25519-sha256@libssh.org', 'ecdh-sha2-nistp256'],
	/** Host key signature algorithms. */
	hostKey: ['ssh-ed25519', 'ecdsa-sha2-nistp256', 'rsa-sha2-512', 'rsa-sha2-256'],
	/** Ciphers, for both directions. */
	cipher: [
		'aes256-gcm@openssh.com',
		'aes128-gcm@openssh.com',
		'chacha20-poly1305@openssh.com',
		'aes256-ctr',
		'aes128-ctr'
	],
	/** MACs for the ciphers that need one. */
	mac: ['hmac-sha2-256', 'hmac-sha2-512'],
	/** Compression methods; only `none`. */
	compression: ['none']
} as const;

/** Algorithm preference overrides for a connection, in preference order. */
export interface AlgorithmPrefs {
	/** Key exchange methods. */
	kex?: string[];
	/** Host key signature algorithms. */
	hostKey?: string[];
	/** Ciphers, for both directions. */
	cipher?: string[];
	/** MACs, for both directions. */
	mac?: string[];
}

/** The algorithm name-lists parsed from a peer's KEXINIT. */
export interface KexInitLists {
	/** Key exchange methods, including pseudo entries such as the strict key exchange marker. */
	kex: string[];
	/** Host key signature algorithms. */
	hostKey: string[];
	/** Ciphers, client to server. */
	cipherC2S: string[];
	/** Ciphers, server to client. */
	cipherS2C: string[];
	/** MACs, client to server. */
	macC2S: string[];
	/** MACs, server to client. */
	macS2C: string[];
	/** Compression methods, client to server. */
	compC2S: string[];
	/** Compression methods, server to client. */
	compS2C: string[];
}

/** The algorithms chosen by negotiation. */
export interface Negotiated {
	/** The key exchange method. */
	kex: string;
	/** The host key signature algorithm. */
	hostKey: string;
	/** The cipher, client to server. */
	cipherC2S: string;
	/** The cipher, server to client. */
	cipherS2C: string;
	/** The MAC, client to server; empty for an AEAD cipher. */
	macC2S: string;
	/** The MAC, server to client; empty for an AEAD cipher. */
	macS2C: string;
	/** The compression method, client to server. */
	compC2S: string;
	/** The compression method, server to client. */
	compS2C: string;
}

/**
 * Builds our SSH_MSG_KEXINIT payload using the given preferences.
 *
 * @param prefs - Algorithm preference overrides.
 * @param strict - Adds the strict key exchange marker to the kex list. Only the first KEXINIT of
 *   a connection carries it.
 * @returns The KEXINIT payload.
 * @since 1.0.0
 */
export function buildKexInit(prefs: AlgorithmPrefs = {}, strict = false): Uint8Array {
	const kex = [...(prefs.kex ?? CLIENT_ALGORITHMS.kex), ...(strict ? [STRICT_KEX_CLIENT] : [])];
	const hostKey = prefs.hostKey ?? [...CLIENT_ALGORITHMS.hostKey];
	const cipher = prefs.cipher ?? [...CLIENT_ALGORITHMS.cipher];
	const mac = prefs.mac ?? [...CLIENT_ALGORITHMS.mac];
	const comp = [...CLIENT_ALGORITHMS.compression];
	return new SshWriter()
		.byte(Msg.KEXINIT)
		.raw(randomBytes(16))
		.nameList(kex)
		.nameList(hostKey)
		.nameList(cipher)
		.nameList(cipher)
		.nameList(mac)
		.nameList(mac)
		.nameList(comp)
		.nameList(comp)
		.nameList([])
		.nameList([])
		.boolean(false)
		.uint32(0)
		.bytes();
}

/** Pseudo algorithm a client adds to its kex list to ask for strict key exchange. */
export const STRICT_KEX_CLIENT = 'kex-strict-c-v00@openssh.com';
/** Pseudo algorithm a server adds to its kex list to agree to strict key exchange. */
export const STRICT_KEX_SERVER = 'kex-strict-s-v00@openssh.com';

/**
 * What an SSH server offers. Only `hostKey` has no default, because it follows the keys the server
 * holds.
 *
 * @since 1.2.0
 */
export interface ServerAlgorithms {
	/** Host-key algorithms, one per key the server can sign with. */
	hostKey: string[];
	/** Key exchange methods (default: the client set). */
	kex?: string[];
	/** Ciphers (default: the client set). */
	cipher?: string[];
	/** MACs for non-AEAD ciphers (default: the client set). */
	mac?: string[];
}

/** Builds a server SSH_MSG_KEXINIT payload; it always offers strict key exchange. */
export function buildServerKexInit(algs: ServerAlgorithms): Uint8Array {
	const kex = algs.kex ?? [...CLIENT_ALGORITHMS.kex];
	const cipher = algs.cipher ?? [...CLIENT_ALGORITHMS.cipher];
	const mac = algs.mac ?? [...CLIENT_ALGORITHMS.mac];
	const comp = [...CLIENT_ALGORITHMS.compression];
	return new SshWriter()
		.byte(Msg.KEXINIT)
		.raw(randomBytes(16))
		.nameList([...kex, STRICT_KEX_SERVER])
		.nameList(algs.hostKey)
		.nameList(cipher)
		.nameList(cipher)
		.nameList(mac)
		.nameList(mac)
		.nameList(comp)
		.nameList(comp)
		.nameList([])
		.nameList([])
		.boolean(false)
		.uint32(0)
		.bytes();
}

/**
 * Negotiates as the server: the client's preference order wins (RFC 4253 section 7.1).
 *
 * @param client - The client's parsed KEXINIT lists.
 * @param algs - What this server offers.
 * @returns The chosen algorithms.
 * @throws {ProtocolError} If a category has no common algorithm.
 * @since 1.2.0
 */
export function negotiateServer(client: KexInitLists, algs: ServerAlgorithms): Negotiated {
	const ours = {
		kex: algs.kex ?? CLIENT_ALGORITHMS.kex,
		cipher: algs.cipher ?? CLIENT_ALGORITHMS.cipher,
		mac: algs.mac ?? CLIENT_ALGORITHMS.mac
	};
	const cipherC2S = pick('cipher c2s', client.cipherC2S, ours.cipher as string[]);
	const cipherS2C = pick('cipher s2c', client.cipherS2C, ours.cipher as string[]);
	return {
		kex: pick('kex', client.kex, ours.kex as string[]),
		hostKey: pick('host key', client.hostKey, algs.hostKey),
		cipherC2S,
		cipherS2C,
		macC2S: isAead(cipherC2S) ? '' : pick('mac c2s', client.macC2S, ours.mac as string[]),
		macS2C: isAead(cipherS2C) ? '' : pick('mac s2c', client.macS2C, ours.mac as string[]),
		compC2S: pick('compression c2s', client.compC2S, [...CLIENT_ALGORITHMS.compression]),
		compS2C: pick('compression s2c', client.compS2C, [...CLIENT_ALGORITHMS.compression])
	};
}

/** Reads the `first_kex_packet_follows` flag of a peer SSH_MSG_KEXINIT payload. */
export function firstKexPacketFollows(payload: Uint8Array): boolean {
	const r = new SshReader(payload);
	r.byte();
	r.raw(16);
	for (let i = 0; i < 10; i++) r.nameList();
	return r.boolean();
}

/** Parses a peer SSH_MSG_KEXINIT payload into its name-lists. */
export function parseKexInit(payload: Uint8Array): KexInitLists {
	const r = new SshReader(payload);
	if (r.byte() !== Msg.KEXINIT) throw new ProtocolError('expected SSH_MSG_KEXINIT');
	r.raw(16); // cookie
	const lists: KexInitLists = {
		kex: r.nameList(),
		hostKey: r.nameList(),
		cipherC2S: r.nameList(),
		cipherS2C: r.nameList(),
		macC2S: r.nameList(),
		macS2C: r.nameList(),
		compC2S: r.nameList(),
		compS2C: r.nameList()
	};
	r.nameList(); // languages c2s
	r.nameList(); // languages s2c
	return lists;
}

// first client-preferred name that the server also offers
function pick(category: string, client: readonly string[], server: string[]): string {
	const match = client.find((name) => server.includes(name));
	if (!match) {
		throw new ProtocolError(
			`no common ${category}: offered [${client.join(', ')}], server has [${server.join(', ')}]`
		);
	}
	return match;
}

// AEAD ciphers carry their own MAC, so no separate mac algorithm is negotiated for them
function isAead(cipher: string): boolean {
	return cipher.endsWith('-gcm@openssh.com') || cipher === 'chacha20-poly1305@openssh.com';
}

/**
 * Negotiates the algorithm set from the server's KEXINIT and our preferences. Client
 * preference order wins (as a client should).
 *
 * @param server - The server's parsed KEXINIT lists.
 * @param prefs - Optional client preference overrides.
 * @returns The negotiated algorithms.
 * @throws {ProtocolError} If any required category has no common algorithm.
 * @since 1.0.0
 */
export function negotiate(server: KexInitLists, prefs: AlgorithmPrefs = {}): Negotiated {
	const cKex = prefs.kex ?? CLIENT_ALGORITHMS.kex;
	const cHost = prefs.hostKey ?? CLIENT_ALGORITHMS.hostKey;
	const cCipher = prefs.cipher ?? CLIENT_ALGORITHMS.cipher;
	const cMac = prefs.mac ?? CLIENT_ALGORITHMS.mac;

	const cipherC2S = pick('cipher c2s', cCipher, server.cipherC2S);
	const cipherS2C = pick('cipher s2c', cCipher, server.cipherS2C);
	return {
		kex: pick('kex', cKex, server.kex),
		hostKey: pick('host key', cHost, server.hostKey),
		cipherC2S,
		cipherS2C,
		macC2S: isAead(cipherC2S) ? '' : pick('mac c2s', cMac, server.macC2S),
		macS2C: isAead(cipherS2C) ? '' : pick('mac s2c', cMac, server.macS2C),
		compC2S: pick('compression c2s', CLIENT_ALGORITHMS.compression, server.compC2S),
		compS2C: pick('compression s2c', CLIENT_ALGORITHMS.compression, server.compS2C)
	};
}
