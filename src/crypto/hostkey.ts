/**
 * @fileoverview Host-key helpers for an SSH server: generate a key pair once, store the PEM in
 * a secret, and print the public line and fingerprint a client pins.
 *
 * @author Gregory Mitchell
 * @since 1.2.0
 */
import { toBase64 } from '../util/encoding.js';
import { loadUserKey } from './keys.js';
import { sha256 } from './primitives.js';

/**
 * A generated host key: the secret PEM and the public values for `known_hosts`.
 *
 * @since 1.2.0
 */
export interface GeneratedHostKey {
	/** The negotiated host-key algorithm name. */
	algorithm: string;
	/** The private key as an unencrypted PKCS#8 PEM. Store it in a secret and never log it. */
	pem: string;
	/** The public key as an OpenSSH line (`ssh-ed25519 AAAA...`), without a comment. */
	publicKey: string;
	/** The `SHA256:` fingerprint a client shows and pins. */
	fingerprint: string;
}

/**
 * Computes the `SHA256:` fingerprint of an SSH public-key blob, as `ssh-keygen -l` prints it.
 *
 * @param blob - The public-key blob (the base64 part of an OpenSSH public key line, decoded).
 * @returns `SHA256:` followed by unpadded base64.
 * @since 1.2.0
 * @example
 * ```typescript
 * const fingerprint = await publicKeyFingerprint(publicBlob); // 'SHA256:...'
 * ```
 */
export async function publicKeyFingerprint(blob: Uint8Array): Promise<string> {
	return `SHA256:${toBase64(await sha256(blob), { pad: false })}`;
}

function toPem(der: Uint8Array): string {
	const body = toBase64(der)
		.match(/.{1,64}/g)!
		.join('\n');
	return `-----BEGIN PRIVATE KEY-----\n${body}\n-----END PRIVATE KEY-----\n`;
}

/**
 * Generates a host key for `sshServer` (`edgeport/ssh`). Run it once outside the Worker and put the PEM in a
 * secret (`wrangler secret put SSH_HOST_KEY`); a key made at request time would change on every
 * start and every client would see a host-key warning.
 *
 * @param algorithm - `'ssh-ed25519'` (default), `'ecdsa-sha2-nistp256'` or `'rsa-sha2-512'`
 *   (3072-bit).
 * @returns The PEM and the public values.
 * @since 1.2.0
 * @example
 * ```typescript
 * import { generateHostKey } from 'edgeport/crypto';
 *
 * const key = await generateHostKey();
 * console.log(key.publicKey, key.fingerprint); // share these, store key.pem as a secret
 * ```
 */
export async function generateHostKey(
	algorithm: 'ssh-ed25519' | 'ecdsa-sha2-nistp256' | 'rsa-sha2-512' = 'ssh-ed25519'
): Promise<GeneratedHostKey> {
	const params =
		algorithm === 'ssh-ed25519'
			? { name: 'Ed25519' }
			: algorithm === 'ecdsa-sha2-nistp256'
				? { name: 'ECDSA', namedCurve: 'P-256' }
				: {
						name: 'RSASSA-PKCS1-v1_5',
						modulusLength: 3072,
						publicExponent: new Uint8Array([1, 0, 1]),
						hash: 'SHA-512'
					};
	const pair = (await crypto.subtle.generateKey(params, true, ['sign', 'verify'])) as CryptoKeyPair;
	const pem = toPem(new Uint8Array(await crypto.subtle.exportKey('pkcs8', pair.privateKey)));
	const key = await loadUserKey({ pem });
	const blob = key.publicBlob;
	const type = key.algorithm.startsWith('rsa-') ? 'ssh-rsa' : key.algorithm;
	return {
		algorithm: key.algorithm,
		pem,
		publicKey: `${type} ${toBase64(blob)}`,
		fingerprint: await publicKeyFingerprint(blob)
	};
}
