import { describe, expect, it } from 'vitest';
import { HOST, run } from './run';

// pure-ftpd dials the PORT address (the compose gateway, ports 2121 and 2122) for each transfer
describe('FTP active mode against a stock server', () => {
	it('uploads and downloads a file over data connections the server opens', async () => {
		const { code, out } = await run('curl', [
			'-sS',
			'--max-time',
			'30',
			`http://${HOST}:18787/ftp-active`
		]);
		expect(code).toBe(0);
		expect(JSON.parse(out)).toEqual({ round_trip: true });
	});

	it('raises the typed error when the data socket and the session are in different requests', async () => {
		const { code, out } = await run('curl', [
			'-sS',
			'--max-time',
			'30',
			`http://${HOST}:18787/ftp-active-stateless`
		]);
		expect(code).toBe(0);
		const body = JSON.parse(out);
		expect(body.context_error).toBe(true);
		expect(body.message).not.toMatch(/different request/);
	});
});
