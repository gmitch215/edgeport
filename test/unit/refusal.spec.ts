import { describe, expect, it } from 'vitest';
import {
	CLOUDFLARE_IPS_V4,
	CLOUDFLARE_IPS_V4_SHA256,
	CLOUDFLARE_IPS_V6,
	CLOUDFLARE_IPS_V6_SHA256,
	CLOUDFLARE_RANGES_FETCHED
} from '../../src/core/cloudflare-ranges';
import { workersRefusal, type WorkersRefusalReason } from '../../src/core/refusal';

async function sha256(text: string): Promise<string> {
	const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text));
	return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, '0')).join('');
}

function reasonOf(host: string, port = 6379): WorkersRefusalReason | null {
	return workersRefusal(host, port)?.reason ?? null;
}

describe('workersRefusal hosts', () => {
	it.each([
		'localhost',
		'LOCALHOST',
		'localhost.',
		'api.localhost',
		'a.b.localhost.',
		'127.0.0.1',
		'127.255.255.255',
		'0.0.0.0',
		'0.1.2.3',
		'::1',
		'[::1]',
		'0:0:0:0:0:0:0:1',
		'::',
		'::ffff:127.0.0.1',
		'::ffff:7f00:1',
		'::FFFF:7F00:1',
		'0000:0000:0000:0000:0000:ffff:7f00:0001',
		'::ffff:0.0.0.0'
	])('%s is loopback', (host) => {
		expect(reasonOf(host)).toBe('loopback');
	});

	it.each([
		'10.0.0.1',
		'10.255.255.255',
		'172.16.0.1',
		'172.31.255.255',
		'192.168.0.1',
		'192.168.255.255',
		'fc00::1',
		'fd12:3456:789a::1',
		'fdff:ffff:ffff:ffff:ffff:ffff:ffff:ffff',
		'[fd00::1]',
		'::ffff:10.1.2.3',
		'::ffff:c0a8:1'
	])('%s is private', (host) => {
		expect(reasonOf(host)).toBe('private');
	});

	it.each([
		'169.254.0.1',
		'169.254.255.255',
		'fe80::1',
		'febf:ffff::1',
		'fe80::1%eth0',
		'[fe80::abcd%en0]',
		'::ffff:169.254.1.1'
	])('%s is link-local', (host) => {
		expect(reasonOf(host)).toBe('link-local');
	});

	it.each([
		'172.15.255.255',
		'172.32.0.0',
		'192.167.255.255',
		'192.169.0.0',
		'11.0.0.1',
		'9.255.255.255',
		'169.253.255.255',
		'169.255.0.0',
		'126.255.255.255',
		'128.0.0.1',
		'fbff:ffff::1',
		'fe00::1',
		'fec0::1',
		'ff02::1',
		'8.8.8.8',
		'2001:4860:4860::8888',
		'::ffff:8.8.8.8',
		'64:ff9b::7f00:1',
		'64:ff9b::127.0.0.1'
	])('%s is not known refused', (host) => {
		expect(workersRefusal(host, 6379)).toBeNull();
	});

	it.each([
		'example.com',
		'redis.internal',
		'localhost.example.com',
		'notlocalhost',
		'1.2.3.4.example.com',
		'a-b.c_d',
		''
	])('the name %j returns null because the platform checks it after resolution', (host) => {
		expect(workersRefusal(host, 6379)).toBeNull();
	});
});

describe('workersRefusal invalid input', () => {
	it.each([0, 65536, -1, 1.5, Number.NaN, Number.POSITIVE_INFINITY])(
		'port %s is invalid, even for a refused host',
		(port) => {
			expect(workersRefusal('example.org', port)?.reason).toBe('invalid');
			expect(workersRefusal('10.0.0.1', port)?.reason).toBe('invalid');
		}
	);

	it.each([1, 80, 65535])('port %s on a public host passes', (port) => {
		expect(workersRefusal('example.org', port)).toBeNull();
	});

	it.each([
		'2130706433',
		'0x7f000001',
		'0x7f.1',
		'127.1',
		'127.0.1',
		'127.0.0.1.',
		'010.0.0.1',
		'1.2.3.256',
		'256.1.1.1',
		'1.2.3.4.5',
		'12345678901234567890'
	])('the numeric host %s is invalid', (host) => {
		expect(workersRefusal(host, 80)?.reason).toBe('invalid');
	});

	it.each([
		'::g',
		'1:2:3',
		':::',
		'1::2::3',
		'12345::',
		'::1.2.3',
		'::ffff:1.2.3.256',
		'[::1',
		':1',
		'1:2:3:4:5:6:7:8:9',
		'1:2:3:4:5:6:7::8',
		'host:80'
	])('the malformed IPv6 literal %s is invalid', (host) => {
		expect(workersRefusal(host, 80)?.reason).toBe('invalid');
	});

	it('accepts the longest valid compressed and uncompressed forms', () => {
		expect(reasonOf('1:2:3:4:5:6:7:8')).toBeNull();
		expect(reasonOf('1:2:3:4:5:6:7::')).toBeNull();
		expect(reasonOf('::2:3:4:5:6:7:8')).toBeNull();
	});
});

describe('workersRefusal port 25', () => {
	it('refuses port 25 on a name or a public address', () => {
		expect(reasonOf('smtp.example.org', 25)).toBe('port-25');
		expect(reasonOf('8.8.8.8', 25)).toBe('port-25');
		expect(reasonOf('2001:4860:4860::8888', 25)).toBe('port-25');
	});

	it('reports the address first and the port second', () => {
		expect(reasonOf('10.0.0.1', 25)).toBe('private');
		expect(reasonOf('localhost', 25)).toBe('loopback');
		expect(reasonOf('104.16.0.1', 25)).toBe('cloudflare');
	});

	it('does not refuse neighbouring ports', () => {
		expect(workersRefusal('smtp.example.org', 24)).toBeNull();
		expect(workersRefusal('smtp.example.org', 26)).toBeNull();
	});
});

describe('workersRefusal Cloudflare ranges', () => {
	it.each([
		// first and last IPv4 range, then the edges of two ranges in the middle
		['173.245.48.0', true],
		['173.245.63.255', true],
		['173.245.47.255', false],
		['173.245.64.0', false],
		['131.0.72.0', true],
		['131.0.75.255', true],
		['131.0.71.255', false],
		['131.0.76.0', false],
		['104.16.0.0', true],
		['104.23.255.255', true],
		['104.24.0.0', true],
		['104.27.255.255', true],
		['104.15.255.255', false],
		['104.28.0.0', false],
		// first, middle and last IPv6 range
		['2400:cb00::', true],
		['2400:cb00:ffff:ffff:ffff:ffff:ffff:ffff', true],
		['2400:cafe:ffff:ffff:ffff:ffff:ffff:ffff', false],
		['2400:cb01::', false],
		['2a06:98c0::', true],
		['2a06:98c7:ffff:ffff:ffff:ffff:ffff:ffff', true],
		['2a06:98bf:ffff:ffff:ffff:ffff:ffff:ffff', false],
		['2a06:98c8::', false],
		['2c0f:f248::1', true],
		['2c0f:f248:ffff:ffff:ffff:ffff:ffff:ffff', true],
		['2c0f:f247:ffff:ffff:ffff:ffff:ffff:ffff', false],
		['2c0f:f249::', false],
		['[2606:4700::1]', true],
		['::ffff:104.16.0.1', true],
		['::ffff:6810:1', true]
	] as const)('%s inside the list is %s', (host, inside) => {
		expect(reasonOf(host)).toBe(inside ? 'cloudflare' : null);
	});

	it('names the range and the list date in the detail', () => {
		const refusal = workersRefusal('104.16.132.229', 443);
		expect(refusal?.detail).toContain('104.16.0.0/13');
		expect(refusal?.detail).toContain(CLOUDFLARE_RANGES_FETCHED);
		expect(workersRefusal('2606:4700::6810:85e5', 443)?.detail).toContain('2606:4700::/32');
	});

	it('refuses the addresses of the two hosts the platform refused in practice', () => {
		// resolved on the fetch date; example.com and cloudflare.com were refused by a deployed Worker
		for (const host of [
			'172.66.147.243',
			'104.20.23.154',
			'2606:4700:10::ac42:93f3',
			'2606:4700:10::6814:179a',
			'104.16.132.229',
			'104.16.133.229',
			'2606:4700::6810:85e5',
			'2606:4700::6810:84e5'
		]) {
			expect(reasonOf(host, 443), host).toBe('cloudflare');
		}
	});

	it('refuses the first address of every listed range', () => {
		for (const cidr of [...CLOUDFLARE_IPS_V4, ...CLOUDFLARE_IPS_V6]) {
			const base = cidr.split('/')[0]!;
			expect(reasonOf(base, 443), cidr).toBe('cloudflare');
		}
	});

	it('keeps the stored lists equal to the recorded response hashes', async () => {
		expect(await sha256(CLOUDFLARE_IPS_V4.join('\n'))).toBe(CLOUDFLARE_IPS_V4_SHA256);
		expect(await sha256(CLOUDFLARE_IPS_V6.join('\n'))).toBe(CLOUDFLARE_IPS_V6_SHA256);
		expect(CLOUDFLARE_RANGES_FETCHED).toMatch(/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/);
	});
});
