import { describe, expect, it } from 'vitest';
import { HOST, run } from './run';

// the test worker listens on 18797 (ssh -L to the dropbear test sshd's own port) and 18798 (ssh -D)
describe('ssh -L and -D listeners against stock clients', () => {
	it('carries a stock ssh key scan through -L (a full key exchange with the server)', async () => {
		const { out } = await run('ssh-keyscan', ['-p', '18797', '-T', '10', HOST]);
		expect(out).toMatch(/(ssh-ed25519|ecdsa-sha2-nistp256|ssh-rsa) AAAA/);
	});

	it('carries a raw nc connection through -L and shows the server banner', async () => {
		const { out } = await run('nc', ['-w', '2', HOST, '18797']);
		expect(out).toMatch(/^SSH-2\.0-dropbear/);
	});

	it('answers a curl SOCKS5 request with a remote hostname and relays the banner', async () => {
		const { out } = await run('curl', [
			'-sS',
			'--max-time',
			'3',
			'--socks5-hostname',
			`${HOST}:18798`,
			'telnet://localhost:2223'
		]);
		expect(out).toMatch(/SSH-2\.0-dropbear/);
	});

	it('answers a curl SOCKS5 request with a literal address', async () => {
		const { out } = await run('curl', [
			'-sS',
			'--max-time',
			'3',
			'--socks5',
			`${HOST}:18798`,
			'telnet://127.0.0.1:2223'
		]);
		expect(out).toMatch(/SSH-2\.0-dropbear/);
	});

	it('reports host unreachable to a SOCKS5 client when the server refuses the target', async () => {
		const { code, out } = await run('curl', [
			'-sS',
			'--max-time',
			'3',
			'--socks5-hostname',
			`${HOST}:18798`,
			'telnet://127.0.0.1:1'
		]);
		expect(code).not.toBe(0);
		expect(out).toMatch(/unreachable|Failed|refused|SOCKS5/i);
	});

	it('closes a SOCKS4 client without relaying anything', async () => {
		const { code, out } = await run('curl', [
			'-sS',
			'--max-time',
			'3',
			'--socks4',
			`${HOST}:18798`,
			'telnet://127.0.0.1:2223'
		]);
		expect(code).not.toBe(0);
		expect(out).not.toMatch(/SSH-2\.0/);
	});
});

// a Durable Object opens a -R forward on the OpenSSH server's loopback port 2305 and echoes what
// arrives there; Dropbear acknowledges tcpip-forward without binding, so it is not used here
describe('ssh -R forward against a stock server', () => {
	it('carries a connection made inside the openssh container back to the worker and echoes it', async () => {
		const started = await run('curl', [
			'-sS',
			'--max-time',
			'20',
			`http://${HOST}:18787/remote-forward`
		]);
		expect(JSON.parse(started.out)).toEqual({ port: 2305 });
		const ps = await run('docker', [
			'ps',
			'-q',
			'--filter',
			'label=com.docker.compose.service=openssh'
		]);
		const container = ps.out.trim();
		expect(container).not.toBe('');
		const echo = await run('docker', [
			'exec',
			container,
			'sh',
			'-c',
			'printf ping | nc -w 2 127.0.0.1 2305'
		]);
		expect(echo.out).toBe('ping');
	});
});
