import { DurableObject } from 'cloudflare:workers';
import { generateHostKey, type GeneratedHostKey } from '../../src/crypto/hostkey';
import { dnsServer, record, RecordType, staticZone } from '../../src/dns/index';
import {
	FtpActiveContextError,
	FtpActivePort,
	connect as ftpConnect,
	ftpServer,
	memoryFileSystem
} from '../../src/ftp/index';
import {
	_udpReturnBridge,
	createConnectRouter,
	handOff,
	pipe,
	proxyTo,
	socks5Server,
	udpBridge,
	UdpFlows,
	type FlowInfo,
	type InboundHandler
} from '../../src/inbound/index';
import { ntpServer } from '../../src/ntp/index';
import { memorySftpFileSystem, sftpSubsystem } from '../../src/sftp/index';
import {
	dynamicForward,
	localForward,
	connect as sshConnect,
	sshServer,
	type SshPublicKey,
	type SshServerOptions
} from '../../src/ssh/index';
import { stunServer } from '../../src/stun/index';
import { syslogReceiver, type SyslogMessage } from '../../src/syslog/index';

interface Env {
	ECHO: DurableObjectNamespace<EchoObject>;
	SUMMARY: DurableObjectNamespace<SummaryObject>;
	UDP_STREAM: DurableObjectNamespace<UdpStreamObject>;
	UDP_RETURN: DurableObjectNamespace<UdpReturnObject>;
	FTP: DurableObjectNamespace<FtpObject>;
	FORWARD: DurableObjectNamespace<ForwardObject>;
	SSHD: DurableObjectNamespace<SshdObject>;
	UPSTREAM_ECHO: string;
	UPSTREAM_SINK: string;
	SSH_SERVER: string;
	FTP_ACTIVE_ADDRESS: string;
}

// echoes every byte back until the client ends
export class EchoObject extends DurableObject<Env> {
	async accept(socket: Socket): Promise<void> {
		await socket.readable.pipeTo(socket.writable);
	}
	// the object's own connect(): the stub's connect(address) opens a socket whose far end is here
	override async connect(socket: Socket): Promise<void> {
		await socket.readable.pipeTo(socket.writable);
	}
}

// reads to the client's end of stream, then answers with the byte count and closes
export class SummaryObject extends DurableObject<Env> {
	async accept(socket: Socket): Promise<void> {
		let total = 0;
		for await (const chunk of socket.readable as ReadableStream<Uint8Array>) total += chunk.length;
		const writer = socket.writable.getWriter();
		await writer.write(new TextEncoder().encode(`count:${total}\n`));
		await writer.close();
	}
}

export class UdpStreamObject extends DurableObject<Env> {
	flows = new UdpFlows();
	openFlow(flow: FlowInfo) {
		return this.flows.open(flow.remoteAddress);
	}
	closeFlow(flow: FlowInfo) {
		this.flows.close(flow.remoteAddress);
	}
	datagram(payload: Uint8Array, flow: FlowInfo) {
		const text = new TextDecoder().decode(payload);
		if (text.startsWith('push:')) {
			// a reply the client did not just ask for, to a client the flow table may not hold
			const [, address, body] = text.split(':');
			this.flows.reply(address === 'self' ? flow.remoteAddress : address!, enc(body ?? ''));
			return;
		}
		if (text === 'big') {
			this.flows.reply(flow.remoteAddress, new Uint8Array(1201));
			return;
		}
		this.flows.reply(flow.remoteAddress, payload);
	}
}

export class UdpReturnObject extends DurableObject<Env> {
	datagram(payload: Uint8Array) {
		return payload;
	}
}

const enc = (s: string) => new TextEncoder().encode(s);

function sshOptions(env: Env) {
	const [hostname, port] = env.SSH_SERVER.split(':');
	return {
		hostname: hostname!,
		port: Number(port),
		username: 'tester',
		password: 'testpass'
	};
}

async function ftpRoundTrip(listener: FtpActivePort, address: string, port: number) {
	await using ftp = await ftpConnect({
		hostname: '127.0.0.1',
		port: 21,
		username: 'tester',
		password: 'testpass',
		active: { address, port, listener }
	});
	const path = `active-${port}-${Date.now().toString(36)}.txt`;
	const body = enc('edgeport active round-trip\n');
	await ftp.put(path, body);
	const back = await ftp.get(path);
	await ftp.delete(path);
	return { round_trip: new TextDecoder().decode(back) === 'edgeport active round-trip\n' };
}

// the supported shape: the object runs the FTP session and receives the data connection
export class FtpObject extends DurableObject<Env> {
	port = new FtpActivePort();
	accept(socket: Socket, flow: FlowInfo) {
		return this.port.accept(socket, flow);
	}
	roundTrip(address: string) {
		return ftpRoundTrip(this.port, address, 2121);
	}
}

// the unsupported shape: the connect request parks the socket, a fetch request drives the session
const stateless = new FtpActivePort();

// the server halves share one isolate with fetch, so module state carries what they saw to the specs
const syslogLog: SyslogMessage[] = [];
const lastFlows: Record<string, FlowInfo> = {};
const seen =
	(handler: InboundHandler<Env>): InboundHandler<Env> =>
	(socket, flow, env, ctx) => {
		lastFlows[`${flow.protocol}:${flow.port}`] = flow;
		return handler(socket, flow, env, ctx);
	};

const syslog = seen(syslogReceiver({ onMessage: (m) => void syslogLog.push(m) }));
const stun = seen(stunServer());
const dns = seen(
	dnsServer({
		answer: staticZone(
			[
				record('www.example.test', RecordType.A, 300, '192.0.2.10'),
				record('www.example.test', RecordType.AAAA, 300, '2001:db8::10'),
				record('example.test', RecordType.TXT, 300, ['edgeport dns']),
				...Array.from({ length: 24 }, (_, i) =>
					record('big.example.test', RecordType.TXT, 300, [`chunk ${i} ${'x'.repeat(80)}`])
				)
			],
			{ origin: 'example.test' }
		)
	})
);
const ftpStore = memoryFileSystem({ '/pub/readme.txt': 'hello from edgeport\n' });

const router = createConnectRouter<Env>({
	tcp: {
		2121: handOff((flow, env) => env.FTP.getByName('ftp')),
		2210: handOff((flow, env) => env.SSHD.getByName('sshd')),
		2211: handOff((flow, env) => env.SSHD.getByName('sshd')),
		2123: seen(
			ftpServer({
				authenticate: (user, pass) => user === 'ops' && pass === 'pw',
				filesystem: ftpStore
			})
		),
		18080: seen(socks5Server({ allow: (host, port) => port === 18787 || port === 1 })),
		18081: seen(socks5Server({ authenticate: (user, pass) => user === 'ops' && pass === 'pw' })),
		19053: dns,
		18478: stun,
		18514: syslog,
		2122: (socket, flow) => stateless.accept(socket, flow),
		18788: handOff((flow, env) => env.ECHO.getByName('echo')),
		18789: proxyTo((flow, env) => split(env.UPSTREAM_ECHO)),
		18790: proxyTo((flow, env) => split(env.UPSTREAM_SINK)),
		18794: handOff((flow, env) => env.SUMMARY.getByName('summary')),
		18796: (socket, flow, env) =>
			pipe(socket, env.ECHO.getByName('echo').connect(flow.localAddress)),
		// ssh -L to the dropbear test sshd's own port, as seen from inside its container
		18797: async (socket, flow, env, ctx) => {
			await using ssh = await sshConnect(sshOptions(env));
			await localForward({ host: '127.0.0.1', port: 2223 }, { session: ssh })(
				socket,
				flow,
				env,
				ctx
			);
		},
		18798: async (socket, flow, env, ctx) => {
			await using ssh = await sshConnect(sshOptions(env));
			await dynamicForward({
				session: ssh,
				allow: (host, port) => port === 2223 || port === 1
			})(socket, flow, env, ctx);
		}
	},
	udp: {
		19000: udpBridge((flow, env) => env.UDP_STREAM.getByName('stream')),
		19001: _udpReturnBridge((flow, env) => env.UDP_RETURN.getByName('return')),
		19053: dns,
		19123: seen(ntpServer()),
		19478: stun,
		19514: syslog
	}
});

function split(hostPort: string) {
	const i = hostPort.lastIndexOf(':');
	return { hostname: hostPort.slice(0, i), port: Number(hostPort.slice(i + 1)) };
}

// the -R listener: the OpenSSH test server (port 2222) binds 2305 on its loopback and echoes there.
// the session outlives the request that opened it, so an object holds it
export class ForwardObject extends DurableObject<Env> {
	#started: Promise<{ port: number }> | undefined;
	start() {
		return (this.#started ??= this.#open());
	}
	async #open() {
		const ssh = await sshConnect({
			hostname: '127.0.0.1',
			port: 2222,
			username: 'tester',
			password: 'testpass'
		});
		const fwd = await ssh.forwardIn('127.0.0.1', 2305, async (ch) => {
			for await (const chunk of ch.stdout) await ch.write(chunk);
		});
		return { port: fwd.port };
	}
}

// the SSH server half: the object holds the session, a host key made on first use, and the keys the
// stock test authorized through /ssh-authorize
export class SshdObject extends DurableObject<Env> {
	#hostKey: Promise<GeneratedHostKey> | undefined;
	#authorized = new Set<string>();
	#options: SshServerOptions<Env> = {
		hostKeys: async () => [{ pem: (await this.hostKey()).pem }],
		authenticatePassword: (user, password) => user === 'tester' && password === 'testpass',
		authenticatePublicKey: (user, key: SshPublicKey) =>
			user === 'tester' && this.#authorized.has(key.fingerprint),
		subsystems: {
			sftp: sftpSubsystem(memorySftpFileSystem({ '/pub/readme.txt': 'hello from edgeport sftp\n' }))
		},
		exec: async (session) => {
			const [verb, arg] = (session.command ?? '').split(' ');
			if (verb === 'echo') await session.write(`${session.command!.slice(5)}\n`);
			else if (verb === 'whoami') await session.write(`${session.user}\n`);
			else if (verb === 'stderr') await session.writeError('to stderr\n');
			else if (verb === 'cat') for await (const chunk of session.stdin) await session.write(chunk);
			else if (verb === 'big') {
				const chunk = new Uint8Array(65536).fill(0x61);
				for (let sent = 0; sent < Number(arg); sent += chunk.length) await session.write(chunk);
			} else if (verb === 'exit') return Number(arg);
			else return 127;
		},
		shell: async (session) => {
			await session.write('edgeport shell\n');
			for await (const chunk of session.stdin) await session.write(chunk);
		}
	};
	#serve = sshServer<Env>(this.#options);
	// the second port starts a key re-exchange from the server side every 64 KiB
	#serveRekeying = sshServer<Env>({ ...this.#options, rekeyThresholdBytes: 65536 });
	hostKey() {
		return (this.#hostKey ??= generateHostKey());
	}
	authorize(fingerprint: string) {
		this.#authorized.add(fingerprint);
	}
	accept(socket: Socket, flow: FlowInfo) {
		const serve = flow.port === 2211 ? this.#serveRekeying : this.#serve;
		return serve(socket, flow, this.env, this.ctx);
	}
}

async function statelessRoundTrip(env: Env) {
	try {
		return await ftpRoundTrip(stateless, env.FTP_ACTIVE_ADDRESS, 2122);
	} catch (err) {
		return { context_error: err instanceof FtpActiveContextError, message: String(err) };
	}
}

export default {
	connect: router,
	async fetch(request: Request, env: Env) {
		const { pathname } = new URL(request.url);
		if (pathname === '/ssh-hostkey') {
			const { publicKey, fingerprint } = await env.SSHD.getByName('sshd').hostKey();
			return Response.json({ publicKey, fingerprint });
		}
		if (pathname === '/ssh-authorize') {
			await env.SSHD.getByName('sshd').authorize(new URL(request.url).searchParams.get('fp')!);
			return new Response('ok');
		}
		if (pathname === '/ssh-client') {
			const query = new URL(request.url).searchParams;
			await using ssh = await sshConnect({
				hostname: '127.0.0.1',
				port: Number(query.get('port')),
				username: 'tester',
				password: 'testpass',
				algorithms: { cipher: [query.get('cipher')!] }
			});
			const before = await ssh.exec('echo before');
			await ssh.rekey();
			const after = await ssh.exec('echo after');
			return Response.json({ before: before.stdoutText, after: after.stdoutText });
		}
		if (pathname === '/remote-forward') {
			return Response.json(await env.FORWARD.getByName('remote').start());
		}
		if (pathname === '/ftp-active') {
			return Response.json(await env.FTP.getByName('ftp').roundTrip(env.FTP_ACTIVE_ADDRESS));
		}
		if (pathname === '/ftp-active-stateless') {
			return Response.json(await statelessRoundTrip(env));
		}
		if (pathname === '/syslog') return Response.json(syslogLog);
		if (pathname === '/flows') return Response.json(lastFlows);
		return new Response('inbound test worker');
	}
} satisfies ExportedHandler<Env>;
