import { describe, expect, it } from 'vitest';
import { AuthError, ConnectionError, ProtocolError } from '../../src/core/errors';
import {
	createSpectrumApp,
	listSpectrumApps,
	removeSpectrumApp,
	workerTag,
	type SpectrumAuth
} from '../../src/spectrum/index';

interface Call {
	url: string;
	method: string;
	headers: Record<string, string>;
	body: unknown;
}

function mock(responses: { status?: number; body: unknown }[]) {
	const calls: Call[] = [];
	const fetchFn = (async (url: string, init: RequestInit) => {
		calls.push({
			url,
			method: init.method!,
			headers: init.headers as Record<string, string>,
			body: init.body === undefined ? undefined : JSON.parse(init.body as string)
		});
		const next = responses.shift()!;
		return new Response(typeof next.body === 'string' ? next.body : JSON.stringify(next.body), {
			status: next.status ?? 200
		});
	}) as unknown as typeof fetch;
	const auth: SpectrumAuth = {
		accountId: 'acct',
		zoneId: 'zone',
		token: 'tok',
		fetch: fetchFn,
		baseUrl: 'https://api.test/v4'
	};
	return { calls, auth };
}

const ok = (result: unknown) => ({ body: { success: true, errors: [], result } });

describe('spectrum helper', () => {
	it('creates a tcp application on one port with the worker as origin', async () => {
		const { calls, auth } = mock([ok({ id: 'app1', protocol: 'tcp/7000' })]);
		const app = await createSpectrumApp(auth, {
			hostname: 'relay.example.test',
			protocol: 'tcp',
			port: 7000,
			workerTag: 'tag123'
		});
		expect(app.id).toBe('app1');
		expect(calls).toHaveLength(1);
		expect(calls[0]).toEqual({
			url: 'https://api.test/v4/zones/zone/spectrum/apps',
			method: 'POST',
			headers: { authorization: 'Bearer tok', 'content-type': 'application/json' },
			body: {
				dns: { type: 'CNAME', name: 'relay.example.test' },
				protocol: 'tcp/7000',
				traffic_type: 'worker',
				origin_worker_id: 'tag123'
			}
		});
	});

	it('creates a udp application', async () => {
		const { calls, auth } = mock([ok({ id: 'app2' })]);
		await createSpectrumApp(auth, {
			hostname: 'u.example.test',
			protocol: 'udp',
			port: 9000,
			workerTag: 't'
		});
		expect((calls[0]!.body as { protocol: string }).protocol).toBe('udp/9000');
	});

	it('lists and removes applications', async () => {
		const { calls, auth } = mock([ok([{ id: 'a' }, { id: 'b' }]), ok({ id: 'a' })]);
		expect((await listSpectrumApps(auth)).map((a) => a.id)).toEqual(['a', 'b']);
		await removeSpectrumApp(auth, 'a');
		expect(calls.map((c) => `${c.method} ${c.url}`)).toEqual([
			'GET https://api.test/v4/zones/zone/spectrum/apps',
			'DELETE https://api.test/v4/zones/zone/spectrum/apps/a'
		]);
		expect(calls[0]!.headers).toEqual({ authorization: 'Bearer tok' });
	});

	it('finds a worker tag by script name and says when none matches', async () => {
		const scripts = [{ id: 'other', tag: 'tagA' }, { id: 'game', tag: 'tagB' }, { id: 'untagged' }];
		const { calls, auth } = mock([ok(scripts), ok(scripts), ok(scripts)]);
		expect(await workerTag(auth, 'game')).toBe('tagB');
		expect(calls[0]!.url).toBe('https://api.test/v4/accounts/acct/workers/scripts');
		await expect(workerTag(auth, 'missing')).rejects.toBeInstanceOf(ProtocolError);
		await expect(workerTag(auth, 'untagged')).rejects.toBeInstanceOf(ProtocolError);
	});

	it('maps a refused token to AuthError', async () => {
		for (const status of [401, 403]) {
			const { auth } = mock([{ status, body: { success: false, errors: [{ code: 10000 }] } }]);
			await expect(listSpectrumApps(auth)).rejects.toBeInstanceOf(AuthError);
		}
	});

	it('maps an API refusal to ProtocolError with the error codes in the message', async () => {
		const { auth } = mock([
			{
				status: 400,
				body: { success: false, errors: [{ code: 2007, message: 'plan limit reached' }] }
			}
		]);
		const err = await createSpectrumApp(auth, {
			hostname: 'h.test',
			protocol: 'tcp',
			port: 1,
			workerTag: 't'
		}).catch((e) => e);
		expect(err).toBeInstanceOf(ProtocolError);
		expect(err.message).toContain('2007 plan limit reached');
	});

	it('treats success false on a 200 and a non-json body as failures', async () => {
		const a = mock([{ body: { success: false, errors: [] } }]);
		await expect(listSpectrumApps(a.auth)).rejects.toThrow('no error body');
		const b = mock([{ status: 502, body: '<html>bad gateway</html>' }]);
		await expect(listSpectrumApps(b.auth)).rejects.toBeInstanceOf(ProtocolError);
	});

	it('maps a network failure to ConnectionError', async () => {
		const auth: SpectrumAuth = {
			accountId: 'a',
			zoneId: 'z',
			token: 't',
			fetch: (async () => {
				throw new TypeError('offline');
			}) as unknown as typeof fetch
		};
		await expect(listSpectrumApps(auth)).rejects.toBeInstanceOf(ConnectionError);
	});

	it('uses the public API root and the global fetch when none is given', async () => {
		const original = globalThis.fetch;
		const urls: string[] = [];
		globalThis.fetch = (async (url: string) => {
			urls.push(url);
			return new Response(JSON.stringify({ success: true, errors: [], result: [] }));
		}) as unknown as typeof fetch;
		try {
			await listSpectrumApps({ accountId: 'a', zoneId: 'z', token: 't' });
		} finally {
			globalThis.fetch = original;
		}
		expect(urls).toEqual(['https://api.cloudflare.com/client/v4/zones/z/spectrum/apps']);
	});
});
