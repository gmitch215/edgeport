import { spawn } from 'node:child_process';
import net from 'node:net';
import { startUpstreams } from './upstream';

// bytes from `host:port` go to the loopback port of the same number; closes with the returned stop
async function relayFrom(host: string, port: number): Promise<() => Promise<void>> {
	const server = net.createServer((client) => {
		const upstream = net.connect(port, '127.0.0.1');
		client.pipe(upstream).on('error', () => {});
		upstream.pipe(client).on('error', () => {});
		client.on('error', () => upstream.destroy());
		upstream.on('error', () => client.destroy());
	});
	await new Promise<void>((resolve, reject) => {
		server.once('error', reject);
		server.listen(port, host, () => resolve());
	});
	return () => new Promise((resolve) => server.close(() => resolve()));
}

// wrangler dev serves the inbound test worker's connect triggers on loopback while the
// integration specs, which run inside workerd, dial them with connectRaw
export default async function setup(): Promise<() => Promise<void>> {
	const stopUpstreams = await startUpstreams();
	// an FTP server in a container dials the PORT address, which is the compose gateway; the
	// connect triggers listen on loopback only, so relay that one port from the gateway to them
	const gateway = process.env.EDGEPORT_FTP_GATEWAY;
	const stops = gateway ? [await relayFrom(gateway, 2121), await relayFrom(gateway, 2122)] : [];
	const stopRelay = async () => void (await Promise.all(stops.map((stop) => stop())));
	const child = spawn(
		'node_modules/.bin/wrangler',
		[
			'dev',
			'-c',
			'test/inbound/wrangler.jsonc',
			'--port',
			'18787',
			'--inspector-port',
			'18786',
			'--ip',
			'127.0.0.1'
		],
		{ stdio: ['ignore', 'pipe', 'pipe'], env: { ...process.env, WRANGLER_SEND_METRICS: 'false' } }
	);
	let log = '';
	await new Promise<void>((resolve, reject) => {
		const timer = setTimeout(() => reject(new Error(`wrangler dev not ready:\n${log}`)), 90_000);
		const onData = (d: Buffer) => {
			log += d;
			if (log.includes('Ready on')) {
				clearTimeout(timer);
				resolve();
			}
		};
		child.stdout.on('data', onData);
		child.stderr.on('data', onData);
		child.once('exit', (code) => reject(new Error(`wrangler dev exited ${code}:\n${log}`)));
	});
	return async () => {
		child.removeAllListeners('exit');
		child.kill('SIGTERM');
		await stopRelay();
		await stopUpstreams();
	};
}
