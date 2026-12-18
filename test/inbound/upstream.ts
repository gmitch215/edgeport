import net from 'node:net';

export const ECHO_PORT = 18791;
export const SINK_PORT = 18792;
export const CONTROL_PORT = 18793;

let received = 0;

// echoes until the client ends, then answers "bye" on the still-open write side
function echo(sock: net.Socket) {
	sock.on('data', (d) => sock.write(d));
	sock.on('end', () => sock.end('bye\n'));
	sock.on('error', () => {});
}

// reads 64 KiB every 15 ms (about 4 MiB/s) so the sender has to wait, and counts what it read
function slowSink(sock: net.Socket) {
	sock.pause();
	const timer = setInterval(() => {
		const chunk = sock.read(65536) ?? sock.read();
		if (chunk) received += chunk.length;
	}, 15);
	sock.on('end', () => {
		clearInterval(timer);
		let rest;
		while ((rest = sock.read()) !== null) received += rest.length;
		sock.end(`got:${received}\n`);
	});
	sock.on('close', () => clearInterval(timer));
	sock.on('error', () => {});
}

// "reset" zeroes the counter, anything else reports it
function control(sock: net.Socket) {
	sock.on('data', (d) => {
		if (String(d).startsWith('reset')) received = 0;
		sock.end(`received:${received}\n`);
	});
	sock.on('error', () => {});
}

function listen(server: net.Server, port: number): Promise<void> {
	return new Promise((resolve, reject) => {
		server.once('error', reject);
		server.listen(port, '127.0.0.1', resolve);
	});
}

/** Starts the three loopback servers the inbound tests proxy to; returns a function that stops them. */
export async function startUpstreams(): Promise<() => Promise<void>> {
	const servers = [
		net.createServer({ allowHalfOpen: true }, echo),
		net.createServer({ allowHalfOpen: true }, slowSink),
		net.createServer(control)
	];
	await Promise.all([
		listen(servers[0]!, ECHO_PORT),
		listen(servers[1]!, SINK_PORT),
		listen(servers[2]!, CONTROL_PORT)
	]);
	return async () => {
		await Promise.all(servers.map((s) => new Promise((r) => s.close(r))));
	};
}
