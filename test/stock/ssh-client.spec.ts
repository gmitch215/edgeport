import { execFile } from 'node:child_process';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { HOST } from './run';

// the edgeport client, running in the test worker, against OpenSSH 9.6 in a container with debug
// logging: the container's log says whether strict key exchange was negotiated
const IMAGE = 'edgeport-openssh96:local';
const NAME = `edgeport-openssh96-${process.pid}`;
const WORKER = `http://${HOST}:18787`;

function docker(...args: string[]): Promise<string> {
	return new Promise((resolve, reject) => {
		execFile('docker', args, { timeout: 30_000, maxBuffer: 1 << 24 }, (err, stdout, stderr) =>
			err ? reject(err) : resolve(stdout + stderr)
		);
	});
}

let port: string;

beforeAll(async () => {
	await docker(
		'run',
		'-d',
		'--rm',
		'--name',
		NAME,
		'-p',
		`${HOST}::2224`,
		'--memory',
		'128m',
		'--cpus',
		'1',
		IMAGE
	);
	port = (await docker('port', NAME, '2224/tcp')).trim().split('\n')[0]!.split(':').pop()!;
	for (let i = 0; i < 40; i++) {
		if ((await docker('logs', NAME)).includes('Server listening')) return;
		await new Promise((r) => setTimeout(r, 250));
	}
	throw new Error('sshd did not start');
}, 30_000);

afterAll(async () => {
	await docker('stop', NAME).catch(() => {});
});

describe('edgeport ssh client against OpenSSH 9.6', () => {
	for (const cipher of ['chacha20-poly1305@openssh.com', 'aes256-ctr', 'aes256-gcm@openssh.com']) {
		it(`negotiates strict key exchange and rekeys under ${cipher}`, async () => {
			const strictCount = async () =>
				(await docker('logs', NAME)).split('will use strict KEX ordering').length - 1;
			const was = await strictCount();
			const res = await fetch(`${WORKER}/ssh-client?port=${port}&cipher=${cipher}`);
			expect(await res.json()).toEqual({ before: 'before\n', after: 'after\n' });
			expect(await strictCount()).toBe(was + 1);
		});
	}
});
