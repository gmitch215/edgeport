import {
	createCipheriv,
	createDecipheriv,
	createHash,
	createHmac,
	createPublicKey,
	diffieHellman,
	generateKeyPairSync,
	randomBytes,
	sign,
	verify,
	type KeyObject
} from 'node:crypto';
import { beforeAll, describe, expect, it } from 'vitest';
import { Msg } from '../../src/constants';
import { ProtocolError } from '../../src/core/errors';
import { StreamFramedReader, StreamFramedWriter } from '../../src/core/framing';
import type { CoreSocket } from '../../src/core/socket';
import { generateHostKey, type GeneratedHostKey } from '../../src/crypto/index';
import { STRICT_KEX_CLIENT, STRICT_KEX_SERVER } from '../../src/kex/kexinit';
import { _sshServerOver } from '../../src/ssh/server';
import { SshTransport } from '../../src/ssh/transport/transport';

// an SSH peer written with node:crypto only, so the sequence numbers edgeport uses after NEWKEYS
// are checked against numbers kept by code that shares nothing with it: aes128-ctr with
// hmac-sha2-256 puts the packet's sequence number in every MAC

const u32 = (n: number) =>
	Buffer.from([(n >>> 24) & 255, (n >>> 16) & 255, (n >>> 8) & 255, n & 255]);
const str = (b: Uint8Array | string) => {
	const x = Buffer.from(b);
	return Buffer.concat([u32(x.length), x]);
};
const mpint = (b: Uint8Array) => {
	let v = Buffer.from(b);
	while (v.length > 0 && v[0] === 0) v = v.subarray(1);
	return str(v.length > 0 && v[0]! & 0x80 ? Buffer.concat([Buffer.from([0]), v]) : v);
};
const nameList = (l: string[]) => str(l.join(','));
const sha256 = (...parts: Uint8Array[]) =>
	createHash('sha256').update(Buffer.concat(parts)).digest();
const X25519_SPKI = Buffer.from('302a300506032b656e032100', 'hex');
const ED25519_SPKI = Buffer.from('302a300506032b6570032100', 'hex');
const rawPublic = (key: KeyObject) =>
	(key.export({ format: 'der', type: 'spki' }) as Buffer).subarray(12);

function pipePair() {
	const buffered = { highWaterMark: 1 << 20 };
	const up = new TransformStream<Uint8Array, Uint8Array>({}, buffered, buffered);
	const down = new TransformStream<Uint8Array, Uint8Array>({}, buffered, buffered);
	const core = (readable: ReadableStream<Uint8Array>, writable: WritableStream<Uint8Array>) => {
		const writer = new StreamFramedWriter(writable);
		let resolve!: () => void;
		const closed = new Promise<void>((r) => (resolve = r));
		const socket: CoreSocket = {
			reader: new StreamFramedReader(readable),
			writer,
			closed,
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
	};
	return { edgeport: core(down.readable, up.writable), peer: core(up.readable, down.writable) };
}

interface Directional {
	cipher: { update(data: Uint8Array): Buffer };
	macKey: Buffer;
}

class Peer {
	txSeq = 0;
	rxSeq = 0;
	#tx: Directional | null = null;
	#rx: Directional | null = null;
	constructor(readonly sock: CoreSocket) {}

	async send(payload: Buffer) {
		const block = this.#tx ? 16 : 8;
		let pad = block - ((5 + payload.length) % block);
		if (pad < 4) pad += block;
		const plain = Buffer.concat([
			u32(1 + payload.length + pad),
			Buffer.from([pad]),
			payload,
			randomBytes(pad)
		]);
		let out = plain;
		if (this.#tx) {
			const mac = createHmac('sha256', this.#tx.macKey).update(u32(this.txSeq)).update(plain);
			out = Buffer.concat([this.#tx.cipher.update(plain), mac.digest()]);
		}
		this.txSeq++;
		await this.sock.writer.write(out);
	}

	async recv(): Promise<Buffer> {
		const r = this.sock.reader;
		let plain: Buffer;
		if (this.#rx) {
			const dec = this.#rx.cipher;
			const first = Buffer.from(dec.update(await r.readN(16)));
			const rest = Buffer.from(dec.update(await r.readN(first.readUInt32BE(0) + 4 - 16)));
			plain = Buffer.concat([first, rest]);
			const mac = await r.readN(32);
			const want = createHmac('sha256', this.#rx.macKey).update(u32(this.rxSeq)).update(plain);
			if (!want.digest().equals(Buffer.from(mac))) {
				throw new Error(`bad MAC at sequence number ${this.rxSeq}`);
			}
		} else {
			const len = Buffer.from(await r.readN(4)).readUInt32BE(0);
			plain = Buffer.concat([u32(len), Buffer.from(await r.readN(len))]);
		}
		this.rxSeq++;
		return plain.subarray(5, 4 + plain.readUInt32BE(0) - plain[4]!);
	}

	install(opts: { tx: Directional; rx: Directional }) {
		this.#tx = opts.tx;
		this.#rx = opts.rx;
	}
}

const kexInit = (strictMarker: string | null) =>
	Buffer.concat([
		Buffer.from([Msg.KEXINIT]),
		randomBytes(16),
		nameList(['curve25519-sha256', ...(strictMarker ? [strictMarker] : [])]),
		nameList(['ssh-ed25519']),
		nameList(['aes128-ctr']),
		nameList(['aes128-ctr']),
		nameList(['hmac-sha2-256']),
		nameList(['hmac-sha2-256']),
		nameList(['none']),
		nameList(['none']),
		nameList([]),
		nameList([]),
		Buffer.from([0]),
		u32(0)
	]);

const kexNames = (payload: Buffer) => {
	const len = payload.readUInt32BE(17);
	return payload
		.subarray(21, 21 + len)
		.toString()
		.split(',');
};

// RFC 4253 7.2 for one 32-byte hash block per value
function directionals(k: Buffer, h: Buffer, session: Buffer) {
	const derive = (letter: string) => sha256(mpint(k), h, Buffer.from(letter), session);
	const dir = (iv: string, key: string, mac: string) => ({
		iv: derive(iv).subarray(0, 16),
		key: derive(key).subarray(0, 16),
		macKey: derive(mac)
	});
	return { c2s: dir('A', 'C', 'E'), s2c: dir('B', 'D', 'F') };
}

const encrypting = (d: { iv: Buffer; key: Buffer; macKey: Buffer }): Directional => ({
	cipher: createCipheriv('aes-128-ctr', d.key, d.iv),
	macKey: d.macKey
});
const decrypting = (d: { iv: Buffer; key: Buffer; macKey: Buffer }): Directional => ({
	cipher: createDecipheriv('aes-128-ctr', d.key, d.iv),
	macKey: d.macKey
});

let hostKey: { privateKey: KeyObject; publicKey: KeyObject };
let edgeportHostKey: GeneratedHostKey;
beforeAll(async () => {
	hostKey = generateKeyPairSync('ed25519');
	edgeportHostKey = await generateHostKey();
});

interface Script {
	// what the peer's KEXINIT carries in its kex list
	marker: string | null;
	// zeroes the peer's sequence numbers at NEWKEYS, as strict key exchange requires
	reset: boolean;
	// a packet the peer slips in at the named point of the exchange
	inject?: { at: 'before-kexinit' | 'after-kexinit'; payload: Buffer };
}

// the peer as the SSH server, against edgeport's client
async function serverPeer(peer: Peer, script: Script) {
	const idLine = 'SSH-2.0-peer_server';
	await peer.sock.writer.writeLine(idLine);
	const vClient = await peer.sock.reader.readLine();
	if (script.inject?.at === 'before-kexinit') await peer.send(script.inject.payload);
	const iServer = kexInit(script.marker);
	await peer.send(iServer);
	const iClient = await peer.recv();
	const init = await peer.recv();
	if (script.inject?.at === 'after-kexinit') await peer.send(script.inject.payload);
	const qClient = init.subarray(5, 5 + init.readUInt32BE(1));
	const ephemeral = generateKeyPairSync('x25519');
	const qServer = rawPublic(ephemeral.publicKey);
	const k = diffieHellman({
		privateKey: ephemeral.privateKey,
		publicKey: createPublicKey({
			key: Buffer.concat([X25519_SPKI, qClient]),
			format: 'der',
			type: 'spki'
		})
	});
	const hostBlob = Buffer.concat([str('ssh-ed25519'), str(rawPublic(hostKey.publicKey))]);
	const h = sha256(
		str(vClient),
		str(idLine),
		str(iClient),
		str(iServer),
		str(hostBlob),
		str(qClient),
		str(qServer),
		mpint(k)
	);
	await peer.send(
		Buffer.concat([
			Buffer.from([Msg.KEX_ECDH_REPLY]),
			str(hostBlob),
			str(qServer),
			str(Buffer.concat([str('ssh-ed25519'), str(sign(null, h, hostKey.privateKey))]))
		])
	);
	await peer.send(Buffer.from([Msg.NEWKEYS]));
	if (script.reset) peer.txSeq = 0;
	await peer.recv();
	if (script.reset) peer.rxSeq = 0;
	const { c2s, s2c } = directionals(k, h, h);
	peer.install({ tx: encrypting(s2c), rx: decrypting(c2s) });
	return { clientOffered: kexNames(iClient) };
}

// the peer as the SSH client, against edgeport's server
async function clientPeer(peer: Peer, script: Script) {
	const idLine = 'SSH-2.0-peer_client';
	await peer.sock.writer.writeLine(idLine);
	const vServer = await peer.sock.reader.readLine();
	const iClient = kexInit(script.marker);
	await peer.send(iClient);
	if (script.inject?.at === 'after-kexinit') await peer.send(script.inject.payload);
	const iServer = await peer.recv();
	const ephemeral = generateKeyPairSync('x25519');
	const qClient = rawPublic(ephemeral.publicKey);
	await peer.send(Buffer.concat([Buffer.from([Msg.KEX_ECDH_INIT]), str(qClient)]));
	const reply = await peer.recv();
	let at = 1;
	const field = () => {
		const n = reply.readUInt32BE(at);
		return reply.subarray((at += 4 + n) - n, at);
	};
	const hostBlobBytes = field();
	const qServer = field();
	const signature = field();
	const k = diffieHellman({
		privateKey: ephemeral.privateKey,
		publicKey: createPublicKey({
			key: Buffer.concat([X25519_SPKI, qServer]),
			format: 'der',
			type: 'spki'
		})
	});
	const h = sha256(
		str(idLine),
		str(vServer),
		str(iClient),
		str(iServer),
		str(hostBlobBytes),
		str(qClient),
		str(qServer),
		mpint(k)
	);
	// the server's signature over H, checked with the public key it sent
	const serverKey = createPublicKey({
		key: Buffer.concat([ED25519_SPKI, hostBlobBytes.subarray(hostBlobBytes.length - 32)]),
		format: 'der',
		type: 'spki'
	});
	const sigRaw = signature.subarray(signature.length - 64);
	expect(verify(null, h, serverKey, sigRaw)).toBe(true);
	await peer.send(Buffer.from([Msg.NEWKEYS]));
	if (script.reset) peer.txSeq = 0;
	await peer.recv();
	if (script.reset) peer.rxSeq = 0;
	const { c2s, s2c } = directionals(k, h, h);
	peer.install({ tx: encrypting(c2s), rx: decrypting(s2c) });
	return { serverOffered: kexNames(iServer) };
}

const serviceRequest = Buffer.concat([Buffer.from([Msg.SERVICE_REQUEST]), str('ssh-userauth')]);
const algorithms = { cipher: ['aes128-ctr'], mac: ['hmac-sha2-256'] };
const ignore = Buffer.concat([Buffer.from([Msg.IGNORE]), str('')]);
const globalRequest = Buffer.concat([
	Buffer.from([Msg.GLOBAL_REQUEST]),
	str('keepalive@openssh.com'),
	Buffer.from([0])
]);

// edgeport as the client; resolves with what the handshake did
async function clientRun(script: Script) {
	const { edgeport, peer: sock } = pipePair();
	const peer = new Peer(sock);
	const t = new SshTransport(edgeport);
	const peerDone = serverPeer(peer, script);
	peerDone.catch(() => {});
	const handshake = t.handshake({ algorithms });
	handshake.catch(() => {});
	return { t, peer, peerDone, handshake, edgeport, sock };
}

describe('strict key exchange, client role, against an independent peer', () => {
	it('offers the marker, restarts both sequence numbers at NEWKEYS and talks to the peer after', async () => {
		const { t, peer, peerDone, handshake } = await clientRun({
			marker: STRICT_KEX_SERVER,
			reset: true
		});
		await handshake;
		expect((await peerDone).clientOffered).toContain(STRICT_KEX_CLIENT);
		expect(t.strictKex).toBe(true);
		// client sent KEXINIT, KEX_ECDH_INIT and NEWKEYS before this packet; the peer expects it at 0
		await t.send(serviceRequest);
		expect(await peer.recv()).toEqual(serviceRequest);
		expect(peer.rxSeq).toBe(1);
		await peer.send(Buffer.from([Msg.SERVICE_ACCEPT, ...str('ssh-userauth')]));
		expect((await t.read())[0]).toBe(Msg.SERVICE_ACCEPT);
		await t.close();
	});

	it('keeps counting when the peer did not offer strict key exchange', async () => {
		const { t, peer, peerDone, handshake } = await clientRun({ marker: null, reset: false });
		await handshake;
		await peerDone;
		expect(t.strictKex).toBe(false);
		await t.send(serviceRequest);
		expect(await peer.recv()).toEqual(serviceRequest);
		expect(peer.rxSeq).toBe(4);
		await peer.send(Buffer.from([Msg.SERVICE_ACCEPT, ...str('ssh-userauth')]));
		expect((await t.read())[0]).toBe(Msg.SERVICE_ACCEPT);
		await t.close();
	});

	it('refuses a packet ahead of the peer KEXINIT, the packet Terrapin inserts', async () => {
		const { handshake, edgeport } = await clientRun({
			marker: STRICT_KEX_SERVER,
			reset: true,
			inject: { at: 'before-kexinit', payload: ignore }
		});
		await expect(handshake).rejects.toThrow(/first packet was not KEXINIT/);
		await edgeport.close();
	});

	it('refuses IGNORE and any other message inside the exchange', async () => {
		for (const payload of [ignore, globalRequest]) {
			const { handshake, edgeport } = await clientRun({
				marker: STRICT_KEX_SERVER,
				reset: true,
				inject: { at: 'after-kexinit', payload }
			});
			await expect(handshake).rejects.toBeInstanceOf(ProtocolError);
			await edgeport.close();
		}
	});

	it('still tolerates IGNORE inside the exchange when the peer is not strict', async () => {
		const { t, handshake, peerDone } = await clientRun({
			marker: null,
			reset: false,
			inject: { at: 'after-kexinit', payload: ignore }
		});
		await handshake;
		await peerDone;
		expect(t.strictKex).toBe(false);
		await t.close();
	});
});

describe('strict key exchange, server role, against an independent peer', () => {
	const flow = {
		protocol: 'tcp' as const,
		port: 22,
		localAddress: '0.0.0.0:22',
		remoteAddress: '192.0.2.1:2222'
	};

	function serverRun(script: Script) {
		const { edgeport, peer: sock } = pipePair();
		const peer = new Peer(sock);
		const done = _sshServerOver(
			edgeport,
			flow,
			{},
			{},
			{
				hostKeys: [{ pem: edgeportHostKey.pem }],
				authenticatePassword: () => false,
				keepAliveMs: 0,
				algorithms
			}
		);
		const peerDone = clientPeer(peer, script);
		peerDone.catch(() => {});
		return { peer, done, peerDone };
	}

	it('offers its marker, restarts both sequence numbers at NEWKEYS and answers the peer', async () => {
		const { peer, done, peerDone } = serverRun({ marker: STRICT_KEX_CLIENT, reset: true });
		expect((await peerDone).serverOffered).toContain(STRICT_KEX_SERVER);
		await peer.send(serviceRequest);
		expect((await peer.recv())[0]).toBe(Msg.SERVICE_ACCEPT);
		expect(peer.rxSeq).toBe(1);
		await peer.sock.close();
		await done;
	});

	it('keeps counting when the peer did not offer strict key exchange', async () => {
		const { peer, done, peerDone } = serverRun({ marker: null, reset: false });
		await peerDone;
		await peer.send(serviceRequest);
		expect((await peer.recv())[0]).toBe(Msg.SERVICE_ACCEPT);
		expect(peer.rxSeq).toBe(4);
		await peer.sock.close();
		await done;
	});

	it('ends the connection when a strict peer sends IGNORE or another message inside the exchange', async () => {
		for (const payload of [ignore, globalRequest]) {
			const { peer, done } = serverRun({
				marker: STRICT_KEX_CLIENT,
				reset: true,
				inject: { at: 'after-kexinit', payload }
			});
			await done;
			await peer.sock.close().catch(() => {});
		}
	});
});
