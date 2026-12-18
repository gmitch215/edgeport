import { spawn } from 'node:child_process';
import { createHash } from 'node:crypto';
import { chmod, mkdtemp, readFile, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { HOST } from './run';

// the test worker serves SSH on 2210 through a Durable Object; stock ssh, sftp, scp and ssh-keyscan
// connect to it. its host key is made on first use, and /ssh-authorize adds a client key
const PORT = '2210';
const WORKER = `http://${HOST}:18787`;

interface Result {
	code: number;
	out: Buffer;
	err: string;
}

function run(
	cmd: string,
	args: string[],
	opts: { input?: string; env?: Record<string, string>; timeout?: number } = {}
): Promise<Result> {
	return new Promise((resolve) => {
		const child = spawn(cmd, args, { env: { ...process.env, ...opts.env } });
		const out: Buffer[] = [];
		let err = '';
		child.stdout.on('data', (d: Buffer) => out.push(d));
		child.stderr.on('data', (d: Buffer) => (err += d));
		const timer = setTimeout(() => child.kill('SIGKILL'), opts.timeout ?? 30_000);
		child.on('close', (code) => {
			clearTimeout(timer);
			resolve({ code: code ?? 255, out: Buffer.concat(out), err });
		});
		child.stdin.on('error', () => {});
		child.stdin.end(opts.input ?? '');
	});
}

let dir: string;
let common: string[];
let askpass: Record<string, string>;
const keys: Record<string, string> = {};

const fingerprintOf = async (pub: string) =>
	(await run('ssh-keygen', ['-lf', pub])).out.toString().split(' ')[1]!;

beforeAll(async () => {
	dir = await mkdtemp(join(tmpdir(), 'edgeport-sshd-'));
	common = [
		'-o',
		'StrictHostKeyChecking=no',
		'-o',
		`UserKnownHostsFile=${join(dir, 'known_hosts')}`,
		'-o',
		'LogLevel=ERROR',
		'-o',
		'ConnectTimeout=10'
	];
	const script = join(dir, 'askpass.sh');
	await writeFile(script, '#!/bin/sh\necho "$EDGEPORT_PW"\n');
	await chmod(script, 0o755);
	askpass = { SSH_ASKPASS: script, SSH_ASKPASS_REQUIRE: 'force', DISPLAY: '' };
	for (const [name, args] of [
		['ed25519', ['-t', 'ed25519']],
		['ecdsa', ['-t', 'ecdsa', '-b', '256']],
		['rsa', ['-t', 'rsa', '-b', '3072']]
	] as const) {
		const file = join(dir, `id_${name}`);
		await run('ssh-keygen', [...args, '-N', '', '-q', '-f', file]);
		keys[name] = file;
		const fp = await fingerprintOf(`${file}.pub`);
		await fetch(`${WORKER}/ssh-authorize?fp=${encodeURIComponent(fp)}`);
	}
});

const password = (pw: string) => ({ ...askpass, EDGEPORT_PW: pw });
const passwordOpts = [
	'-o',
	'PreferredAuthentications=password',
	'-o',
	'PubkeyAuthentication=no',
	'-o',
	'NumberOfPasswordPrompts=1'
];
const keyOpts = (name: string) => [
	'-i',
	keys[name]!,
	'-o',
	'IdentitiesOnly=yes',
	'-o',
	'PasswordAuthentication=no',
	'-o',
	'BatchMode=yes'
];
// options first and the remote command last, with the host between them; a last argument that
// starts with a dash is an option, so the call has no command (a shell)
function sshArgs(...rest: string[]): string[] {
	const command = rest.length > 0 && !rest[rest.length - 1]!.startsWith('-') ? rest.pop()! : null;
	return ['-p', PORT, ...common, ...rest, `tester@${HOST}`, ...(command ? [command] : [])];
}

describe('ssh server half against stock OpenSSH clients', () => {
	afterAll(async () => {
		// the temp dir holds only throwaway client keys; the OS clears it
	});

	it('shows the host key the server generated to ssh-keyscan', async () => {
		const expected = (await (await fetch(`${WORKER}/ssh-hostkey`)).json()) as {
			publicKey: string;
			fingerprint: string;
		};
		const { out } = await run('ssh-keyscan', ['-p', PORT, '-T', '10', '-t', 'ed25519', HOST]);
		const line = out
			.toString()
			.split('\n')
			.find((l) => l.includes('ssh-ed25519'));
		expect(line).toBeDefined();
		expect(line!.split(' ').slice(1, 3).join(' ')).toBe(expected.publicKey);
		const keyFile = join(dir, 'scanned.pub');
		await writeFile(keyFile, `${expected.publicKey}\n`);
		expect(await fingerprintOf(keyFile)).toBe(expected.fingerprint);
	});

	it('logs in with a password and runs an exec handler', async () => {
		const r = await run('ssh', sshArgs(...passwordOpts, 'echo hello world'), {
			env: password('testpass')
		});
		expect(r.out.toString()).toBe('hello world\n');
		expect(r.code).toBe(0);
		expect(
			(
				await run('ssh', sshArgs(...passwordOpts, 'whoami'), { env: password('testpass') })
			).out.toString()
		).toBe('tester\n');
	});

	it('returns the handler exit status, stderr, and refuses an unknown command', async () => {
		const env = password('testpass');
		expect((await run('ssh', sshArgs(...passwordOpts, 'exit 7'), { env })).code).toBe(7);
		const e = await run('ssh', sshArgs(...passwordOpts, 'stderr'), { env });
		expect(e.err).toContain('to stderr');
		expect((await run('ssh', sshArgs(...passwordOpts, 'nope'), { env })).code).toBe(127);
	});

	it('refuses a wrong password', async () => {
		const r = await run('ssh', sshArgs(...passwordOpts, 'echo no'), { env: password('wrong') });
		expect(r.code).toBe(255);
		expect(r.err).toMatch(/Permission denied/);
		expect(r.out.toString()).toBe('');
	});

	for (const name of ['ed25519', 'ecdsa', 'rsa']) {
		it(`logs in with a ${name} key`, async () => {
			const r = await run('ssh', sshArgs(...keyOpts(name), 'whoami'));
			expect(r.err).toBe('');
			expect(r.out.toString()).toBe('tester\n');
		});
	}

	it('refuses a key the server was not told about', async () => {
		const file = join(dir, 'id_stranger');
		await run('ssh-keygen', ['-t', 'ed25519', '-N', '', '-q', '-f', file]);
		const r = await run(
			'ssh',
			sshArgs(
				'-i',
				file,
				'-o',
				'IdentitiesOnly=yes',
				'-o',
				'PasswordAuthentication=no',
				'-o',
				'BatchMode=yes',
				'whoami'
			)
		);
		expect(r.code).toBe(255);
		expect(r.err).toMatch(/Permission denied/);
	});

	it('streams stdin through cat and a 3 MiB reply under flow control', async () => {
		const cat = await run('ssh', sshArgs(...keyOpts('ed25519'), 'cat'), { input: 'abc\ndef\n' });
		expect(cat.out.toString()).toBe('abc\ndef\n');
		const big = await run('ssh', sshArgs(...keyOpts('ed25519'), 'big 3145728'), {
			timeout: 60_000
		});
		expect(big.out.length).toBe(3145728);
	});

	it('survives the client rekeying in the middle of a transfer', async () => {
		const r = await run(
			'ssh',
			sshArgs(...keyOpts('ed25519'), '-o', 'RekeyLimit=64K', 'big 2097152'),
			{
				timeout: 60_000
			}
		);
		expect(r.err).toBe('');
		expect(r.out.length).toBe(2097152);
	});

	// -vvv goes first: the first LogLevel wins, and the shared options set ERROR
	const debug = (...rest: string[]) => ['-vvv', ...sshArgs(...keyOpts('ed25519'), ...rest)];
	const count = (text: string, needle: string) => text.split(needle).length - 1;

	for (const cipher of ['chacha20-poly1305@openssh.com', 'aes256-ctr']) {
		it(`negotiates strict key exchange with OpenSSH under ${cipher}`, async () => {
			const r = await run('ssh', debug('-c', cipher, '-m', 'hmac-sha2-256', 'echo strict'));
			expect(r.out.toString()).toBe('strict\n');
			expect(r.err).toContain('kex-strict-s-v00@openssh.com');
			expect(r.err).toContain('kex_choose_conf: will use strict KEX ordering');
			expect(r.err).toContain(`cipher: ${cipher}`);
		});
	}

	it('starts a key re-exchange from the server side and the client answers it', async () => {
		// the first -p wins, so this one goes ahead of the shared options
		const r = await run('ssh', ['-p', '2211', ...debug('big 2097152')], { timeout: 60_000 });
		expect(r.out.length).toBe(2097152);
		expect(r.err).toContain('will use strict KEX ordering');
		// the client's own limit is the 1 GiB default, so a second exchange was the server's
		expect(count(r.err, 'SSH2_MSG_NEWKEYS received'), r.err).toBeGreaterThan(1);
	});

	it('serves a shell on a pty', async () => {
		const r = await run('ssh', sshArgs(...keyOpts('ed25519'), '-tt'), { input: 'ping\n' });
		expect(r.out.toString()).toContain('edgeport shell');
		expect(r.out.toString()).toContain('ping');
	});

	it('lists, downloads, uploads, renames and removes over sftp', async () => {
		const up = join(dir, 'up.txt');
		await writeFile(up, 'uploaded by stock sftp\n');
		const got = join(dir, 'got.txt');
		const batch = join(dir, 'batch.txt');
		await writeFile(
			batch,
			[
				'ls /pub',
				`get /pub/readme.txt ${got}`,
				`put ${up} /up.txt`,
				'mkdir /d',
				'rename /up.txt /d/moved.txt',
				'ls -l /d',
				'rm /d/moved.txt',
				'rmdir /d',
				'bye'
			].join('\n')
		);
		const r = await run('sftp', [
			'-P',
			PORT,
			...common,
			...keyOpts('ed25519'),
			'-b',
			batch,
			`tester@${HOST}`
		]);
		expect(r.code).toBe(0);
		expect(r.out.toString()).toContain('readme.txt');
		expect(r.out.toString()).toMatch(/-rw-r--r--.*moved\.txt/);
		expect(await readFile(got, 'utf8')).toBe('hello from edgeport sftp\n');
	});

	it('copies a file both ways with scp in sftp mode and keeps it byte for byte', async () => {
		const src = join(dir, 'blob.bin');
		const bytes = Buffer.alloc(1_048_576 + 17);
		for (let i = 0; i < bytes.length; i++) bytes[i] = (i * 31 + 7) & 0xff;
		await writeFile(src, bytes);
		const scp = (from: string, to: string) =>
			run('scp', ['-s', '-B', '-P', PORT, ...common, ...keyOpts('ed25519'), from, to], {
				timeout: 60_000
			});
		const up = await scp(src, `tester@${HOST}:/blob.bin`);
		expect(up.code).toBe(0);
		const back = join(dir, 'blob.back');
		const down = await scp(`tester@${HOST}:/blob.bin`, back);
		expect(down.code).toBe(0);
		const sha = (b: Buffer) => createHash('sha256').update(b).digest('hex');
		expect(sha(await readFile(back))).toBe(sha(bytes));
	});
});
