import { mkdtemp, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { HOST, run, tool } from './run';

const WORKER = `http://${HOST}:18787`;
const tag = () => `edgeport${Date.now().toString(36)}${Math.random().toString(36).slice(2, 6)}`;

async function workerJson(path: string) {
	const { out } = await run('curl', ['-sS', '--max-time', '10', `${WORKER}${path}`]);
	return JSON.parse(out);
}

async function logged(marker: string) {
	for (let i = 0; i < 20; i++) {
		const hit = (await workerJson('/syslog')).find((m: { message: string }) =>
			m.message.includes(marker)
		);
		if (hit) return hit;
		await new Promise((r) => setTimeout(r, 250));
	}
	throw new Error(`no syslog message with ${marker}`);
}

// the test worker serves each port below from the edgeport server half named in its describe
describe('syslog receiver against logger', () => {
	it('takes an RFC 3164 datagram over UDP', async () => {
		const id = tag();
		const r = await tool('logger', [
			'-n',
			HOST,
			'-P',
			'19514',
			'-d',
			'--rfc3164',
			'-t',
			'stock',
			`udp3164 ${id}`
		]);
		expect(r.code).toBe(0);
		const m = await logged(id);
		expect(m).toMatchObject({ format: '3164', appName: 'stock', message: `udp3164 ${id}` });
	});

	it('takes an RFC 5424 datagram over UDP with its structured data', async () => {
		const id = tag();
		const r = await tool('logger', [
			'-n',
			HOST,
			'-P',
			'19514',
			'-d',
			'--rfc5424',
			'-t',
			'stock',
			'--sd-id',
			'meta@1',
			'--sd-param',
			'k="v"',
			`udp5424 ${id}`
		]);
		expect(r.code).toBe(0);
		const m = await logged(id);
		expect(m.format).toBe('5424');
		// logger adds its own timeQuality element beside the one asked for
		expect(m.structuredData).toContainEqual({ id: 'meta@1', params: { k: 'v' } });
	});

	it('takes LF-framed and octet-counted RFC 5424 over TCP', async () => {
		const lf = tag();
		const counted = tag();
		const a = await tool('logger', [
			'-n',
			HOST,
			'-P',
			'18514',
			'-T',
			'--rfc5424',
			'-t',
			'stock',
			`tcp-lf ${lf}`
		]);
		const b = await tool('logger', [
			'-n',
			HOST,
			'-P',
			'18514',
			'-T',
			'--rfc5424',
			'--octet-count',
			'-t',
			'stock',
			`tcp-counted ${counted}`
		]);
		expect([a.code, b.code]).toEqual([0, 0]);
		expect((await logged(lf)).format).toBe('5424');
		expect((await logged(counted)).appName).toBe('stock');
	});
});

// sntp and ntpdig take no port, so the busybox ntpd client (host:port peers) queries the server
const ALPINE =
	'alpine:3.25.1@sha256:d9cf96350ec9866cddd85dd2e5aabdde338cd3171de5cac73f2d3f02f3eb21e6';

describe('NTP server against busybox ntpd', () => {
	it('answers a client request with a stratum 2 time within a second of the client clock', async () => {
		const r = await run('docker', [
			'run',
			'--rm',
			'--network',
			'host',
			ALPINE,
			'timeout',
			'20',
			'ntpd',
			'-q',
			'-n',
			'-d',
			'-d',
			'-p',
			`${HOST}:19123`
		]);
		const reply =
			/reply from [\d.]+: offset:([+-]?[\d.]+) delay:([\d.]+) status:\S+ strat:(\d+)/.exec(r.out);
		expect(reply, r.out).not.toBeNull();
		expect(Math.abs(Number(reply![1]))).toBeLessThan(1);
		expect(reply![3]).toBe('2');
	});
});

describe('STUN server against a stock client', () => {
	it('reports the client address and port the worker saw, over UDP', async () => {
		const r = await tool('turnutils_stunclient', ['-p', '19478', HOST]);
		expect(r.code).toBe(0);
		const mapped = /reflexive addr: (\d+\.\d+\.\d+\.\d+:\d+)/.exec(r.out)?.[1];
		expect(mapped).toMatch(/^127\.0\.0\.1:\d+$/);
		const flows = await workerJson('/flows');
		expect(flows['udp:19478'].remoteAddress).toBe(mapped);
	});
});

describe('SOCKS5 server against curl', () => {
	it('relays a CONNECT to an address and to a name, without authentication', async () => {
		const byAddress = await run('curl', [
			'-sS',
			'--max-time',
			'10',
			'--socks5',
			`${HOST}:18080`,
			`${WORKER}/`
		]);
		expect(byAddress.out).toBe('inbound test worker');
		const byName = await run('curl', [
			'-sS',
			'--max-time',
			'10',
			'--socks5-hostname',
			`${HOST}:18080`,
			'http://localhost:18787/'
		]);
		expect(byName.out).toBe('inbound test worker');
	});

	it('takes a good username and password and refuses a bad one', async () => {
		const ok = await run('curl', [
			'-sS',
			'--max-time',
			'10',
			'--socks5',
			`${HOST}:18081`,
			'--proxy-user',
			'ops:pw',
			`${WORKER}/`
		]);
		expect(ok.out).toBe('inbound test worker');
		const bad = await run('curl', [
			'-sS',
			'--max-time',
			'10',
			'--socks5',
			`${HOST}:18081`,
			'--proxy-user',
			'ops:nope',
			`${WORKER}/`
		]);
		expect(bad.code).not.toBe(0);
		expect(bad.out).not.toContain('inbound test worker');
		const none = await run('curl', [
			'-sS',
			'--max-time',
			'10',
			'--socks5',
			`${HOST}:18081`,
			`${WORKER}/`
		]);
		expect(none.code).not.toBe(0);
	});

	it('answers host unreachable for a closed port', async () => {
		const r = await run('curl', [
			'-sS',
			'--max-time',
			'10',
			'--socks5',
			`${HOST}:18080`,
			'http://127.0.0.1:1/'
		]);
		expect(r.code).not.toBe(0);
	});
});

describe('DNS server against dig', () => {
	it.each([
		['UDP', '19053', []],
		['TCP', '19053', ['+tcp']]
	])('answers A, AAAA and TXT queries over %s', async (_name, port, extra) => {
		const dig = (name: string, type: string, more: string[] = []) =>
			tool('dig', [`@${HOST}`, '-p', port, ...extra, ...more, name, type]);
		expect((await dig('www.example.test', 'A', ['+short'])).out.trim()).toBe('192.0.2.10');
		expect((await dig('www.example.test', 'AAAA', ['+short'])).out.trim()).toBe('2001:db8::10');
		expect((await dig('example.test', 'TXT', ['+short'])).out.trim()).toBe('"edgeport dns"');
		const missing = await dig('nothing.example.test', 'A');
		expect(missing.out).toMatch(/status: NXDOMAIN/);
		expect(missing.out).toMatch(/flags: qr aa rd/);
		expect((await dig('www.other.test', 'A')).out).toMatch(/status: REFUSED/);
	});

	it('truncates a long UDP answer and dig retries it over TCP to read all of it', async () => {
		const noRetry = await tool('dig', [
			`@${HOST}`,
			'-p',
			'19053',
			'+ignore',
			'+bufsize=4096',
			'big.example.test',
			'TXT'
		]);
		expect(noRetry.out).toMatch(/flags: qr aa tc rd/);
		expect(noRetry.out).toMatch(/ANSWER: 0/);
		const full = await tool('dig', [
			`@${HOST}`,
			'-p',
			'19053',
			'+bufsize=4096',
			'big.example.test',
			'TXT',
			'+short'
		]);
		expect(full.out.trim().split('\n').length).toBe(24);
	});
});

describe('FTP server against curl in active mode', () => {
	const url = (path: string) => `ftp://ops:pw@${HOST}:2123${path}`;

	it('lists, downloads, uploads and deletes over data connections the worker dials', async () => {
		const list = await run('curl', ['-sS', '--max-time', '20', '-P', '-', url('/pub/')]);
		expect(list.code).toBe(0);
		expect(list.out).toMatch(/readme\.txt/);
		const get = await run('curl', ['-sS', '--max-time', '20', '-P', '-', url('/pub/readme.txt')]);
		expect(get.out).toBe('hello from edgeport\n');

		const dir = await mkdtemp(join(tmpdir(), 'edgeport-ftp-'));
		const file = join(dir, 'up.txt');
		const name = `up-${tag()}.txt`;
		await writeFile(file, 'uploaded by curl\n');
		const put = await run('curl', [
			'-sS',
			'--max-time',
			'20',
			'-P',
			'-',
			'-T',
			file,
			url(`/${name}`)
		]);
		expect(put.code).toBe(0);
		const back = await run('curl', ['-sS', '--max-time', '20', '-P', '-', url(`/${name}`)]);
		expect(back.out).toBe('uploaded by curl\n');
		const del = await run('curl', [
			'-sS',
			'--max-time',
			'20',
			'-P',
			'-',
			'-Q',
			`DELE ${name}`,
			url('/')
		]);
		expect(del.code).toBe(0);
		const gone = await run('curl', ['-sS', '--max-time', '20', '-P', '-', url(`/${name}`)]);
		expect(gone.code).not.toBe(0);
	});

	it('refuses a wrong password and a passive transfer', async () => {
		const bad = await run('curl', [
			'-sS',
			'--max-time',
			'20',
			'-P',
			'-',
			`ftp://ops:nope@${HOST}:2123/pub/`
		]);
		expect(bad.code).not.toBe(0);
		const passive = await run('curl', ['-sS', '--max-time', '20', url('/pub/readme.txt')]);
		expect(passive.code).not.toBe(0);
	});
});
