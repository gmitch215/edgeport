import { describe, expect, it } from 'vitest';
import { computeExchangeHash, deriveSessionKeys } from '../../src/kex/exchange-hash';
import { fromHex, toHex } from '../../src/util/encoding';

// computed outside edgeport with node:crypto from the RFC 7748 section 6.1 public keys and shared
// secret (Q_C is Alice's key, Q_S is Bob's) and the RFC 8032 test 1 public key as K_S, so a server
// supplying Q_S and signing H hashes the same bytes a client verifying it does
const enc = (s: string) => new TextEncoder().encode(s);
const inputs = {
	vClient: enc('SSH-2.0-OpenSSH_9.6'),
	vServer: enc('SSH-2.0-edgeport_1.2'),
	iClient: fromHex('1401010101010101010101010101010101636c69656e742d6b6578696e6974'),
	iServer: fromHex('14020202020202020202020202020202027365727665722d6b6578696e6974'),
	hostKey: fromHex(
		'0000000b7373682d6564323535313900000020d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a'
	),
	qClient: fromHex('8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a'),
	qServer: fromHex('de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f'),
	sharedSecret: fromHex('4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742')
};
const H = '5a528565ac401b33fcc74743994562102ac4aed715f77fe8784e16e43144b32e';

describe('ssh server key exchange KAT', () => {
	it('hashes the server-role transcript to the known H', async () => {
		expect(toHex(await computeExchangeHash('SHA-256', inputs))).toBe(H);
	});

	it('changes H when the two ephemeral keys swap places', async () => {
		const swapped = { ...inputs, qClient: inputs.qServer, qServer: inputs.qClient };
		expect(toHex(await computeExchangeHash('SHA-256', swapped))).not.toBe(H);
	});

	it('derives the per-direction keys and IVs a server installs (S2C to send, C2S to read)', async () => {
		const h = fromHex(H);
		const keys = await deriveSessionKeys('SHA-256', inputs.sharedSecret, h, h, {
			ivLen: 12,
			keyLen: 32,
			macKeyLen: 0
		});
		expect(toHex(keys.c2s.iv)).toBe('73374ecd5c076670ca0f7e19');
		expect(toHex(keys.s2c.iv)).toBe('43e13451118d2329759ef8f2');
		expect(toHex(keys.c2s.key)).toBe(
			'c76e1a9ce6a2e11fca727486dabb681d3510d1df97abae03fea4f21c3839ec84'
		);
		expect(toHex(keys.s2c.key)).toBe(
			'47c1d7665c053ba2ed83f06e701c2eaa7eb559b2f4d48fce9ecc84091e0d80ff'
		);
	});
});
