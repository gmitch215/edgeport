/**
 * @fileoverview An FTP server for an inbound TCP control port, with active-mode data.
 *
 * Spectrum forwards one declared TCP port to a Worker's `connect()` handler, and a Worker origin
 * takes no port range, so there is no inbound data port. {@link ftpServer} runs the control
 * connection on that port and moves each file over a data connection it dials out to the
 * client's `PORT` or `EPRT` address with a Workers outbound socket (RFC 959 section 3.2). The
 * control connection and the data dials share one invocation, so they share one I/O context.
 *
 * @author Gregory Mitchell
 * @since 1.2.0
 */
import { TimeoutError } from '../core/errors.js';
import { _openRuntimeSocket, type SocketsLoader } from '../core/socket.js';
import type { PeerLimiter } from '../inbound/limit.js';
import type { Duplex } from '../inbound/tcp.js';
import { parseBinaryAddress, type FlowInfo, type InboundHandler } from '../inbound/types.js';
import { withTimeout } from '../util/timeout.js';

const encoder = new TextEncoder();
const decoder = new TextDecoder();
const MAX_COMMAND_BYTES = 4096;
const MAX_LOGIN_FAILURES = 5;
const MONTHS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];

/**
 * One file or directory in an {@link FtpFileSystem}.
 *
 * @since 1.2.0
 */
export interface FtpServerEntry {
	/** The entry's own name, without its directory. */
	name: string;
	/** `'file'` or `'dir'`. */
	type: 'file' | 'dir';
	/** Size in bytes; ignored for a directory. */
	size: number;
	/** Last modification time. */
	modified: Date;
}

/**
 * The storage an {@link ftpServer} serves.
 *
 * Every path is absolute and normalized (`/a/b`, no `.` or `..`), so an implementation never sees
 * a path that climbs out of the root. A method that cannot do what was asked throws; the server
 * answers `550` and does not pass the message to the client.
 *
 * @since 1.2.0
 */
export interface FtpFileSystem {
	/** Returns the entry at `path`, or `null` when there is none. */
	stat(path: string): Promise<FtpServerEntry | null>;
	/** Lists the directory at `path`. */
	list(path: string): Promise<FtpServerEntry[]>;
	/** Opens the file at `path` for reading. */
	read(path: string): Promise<ReadableStream<Uint8Array>>;
	/** Writes the stream to the file at `path`, replacing it or, when `append` is set, extending it. */
	write(path: string, body: ReadableStream<Uint8Array>, append: boolean): Promise<void>;
	/** Deletes the file at `path`. */
	delete(path: string): Promise<void>;
	/** Creates the directory at `path`. */
	mkdir(path: string): Promise<void>;
	/** Removes the empty directory at `path`. */
	rmdir(path: string): Promise<void>;
	/** Renames a file or directory. */
	rename(from: string, to: string): Promise<void>;
}

const bytesOf = async (body: ReadableStream<Uint8Array>) => {
	const chunks: Uint8Array[] = [];
	for await (const chunk of body as unknown as AsyncIterable<Uint8Array>) chunks.push(chunk);
	const out = new Uint8Array(chunks.reduce((n, c) => n + c.length, 0));
	let at = 0;
	for (const c of chunks) {
		out.set(c, at);
		at += c.length;
	}
	return out;
};

/**
 * An in-memory {@link FtpFileSystem}, for tests and demos.
 *
 * It lives in the isolate's memory, so it is gone when the isolate is. Back a real server with
 * R2, a Durable Object's storage or another store.
 *
 * @param seed - Files to create, keyed by absolute path; missing parent directories are made.
 * @returns A file system with only a root directory and the seeded files.
 * @since 1.2.0
 * @example
 * ```typescript
 * import { memoryFileSystem } from 'edgeport/ftp';
 *
 * const fs = memoryFileSystem({ '/readme.txt': 'hello' });
 * ```
 */
export function memoryFileSystem(seed: Record<string, string | Uint8Array> = {}): FtpFileSystem {
	const nodes = new Map<string, { dir: boolean; data: Uint8Array; modified: Date }>();
	const now = () => new Date();
	nodes.set('/', { dir: true, data: new Uint8Array(0), modified: now() });
	const parentOf = (path: string) => path.slice(0, path.lastIndexOf('/')) || '/';
	const nameOf = (path: string) => path.slice(path.lastIndexOf('/') + 1);
	const mkdirs = (path: string) => {
		if (nodes.has(path)) return;
		mkdirs(parentOf(path));
		nodes.set(path, { dir: true, data: new Uint8Array(0), modified: now() });
	};
	const entry = (
		path: string,
		n: { dir: boolean; data: Uint8Array; modified: Date }
	): FtpServerEntry => ({
		name: nameOf(path),
		type: n.dir ? 'dir' : 'file',
		size: n.data.length,
		modified: n.modified
	});
	const need = (path: string, dir: boolean) => {
		const n = nodes.get(path);
		if (!n || n.dir !== dir) throw new Error(`no such ${dir ? 'directory' : 'file'}: ${path}`);
		return n;
	};
	for (const [path, body] of Object.entries(seed)) {
		mkdirs(parentOf(path));
		const data = typeof body === 'string' ? encoder.encode(body) : body;
		nodes.set(path, { dir: false, data, modified: now() });
	}
	return {
		async stat(path) {
			const n = nodes.get(path);
			return n ? entry(path, n) : null;
		},
		async list(path) {
			need(path, true);
			const prefix = path === '/' ? '/' : `${path}/`;
			return [...nodes]
				.filter(
					([p]) => p !== path && p.startsWith(prefix) && !p.slice(prefix.length).includes('/')
				)
				.map(([p, n]) => entry(p, n));
		},
		async read(path) {
			const { data } = need(path, false);
			return new ReadableStream({
				start(ctl) {
					ctl.enqueue(data);
					ctl.close();
				}
			});
		},
		async write(path, body, append) {
			need(parentOf(path), true);
			if (nodes.get(path)?.dir) throw new Error(`${path} is a directory`);
			const incoming = await bytesOf(body);
			const old = append ? (nodes.get(path)?.data ?? new Uint8Array(0)) : new Uint8Array(0);
			const data = new Uint8Array(old.length + incoming.length);
			data.set(old);
			data.set(incoming, old.length);
			nodes.set(path, { dir: false, data, modified: now() });
		},
		async delete(path) {
			need(path, false);
			nodes.delete(path);
		},
		async mkdir(path) {
			need(parentOf(path), true);
			if (nodes.has(path)) throw new Error(`${path} exists`);
			nodes.set(path, { dir: true, data: new Uint8Array(0), modified: now() });
		},
		async rmdir(path) {
			need(path, true);
			if (path === '/' || [...nodes.keys()].some((p) => p.startsWith(`${path}/`))) {
				throw new Error(`${path} is not empty`);
			}
			nodes.delete(path);
		},
		async rename(from, to) {
			const n = nodes.get(from);
			if (!n || from === '/') throw new Error(`no such entry: ${from}`);
			need(parentOf(to), true);
			if (n.dir && to.startsWith(`${from}/`)) throw new Error('cannot move into itself');
			for (const [p, v] of [...nodes]) {
				if (p === from || p.startsWith(`${from}/`)) {
					nodes.delete(p);
					nodes.set(to + p.slice(from.length), v);
				}
			}
		}
	};
}

/**
 * Options for {@link ftpServer}.
 *
 * @since 1.2.0
 */
export interface FtpServerOptions<Env = unknown> {
	/** Checks a login. Return `true` to accept it. */
	authenticate: (
		username: string,
		password: string,
		flow: FlowInfo,
		env: Env
	) => boolean | Promise<boolean>;
	/** The storage to serve, or a function that picks it for the user that logged in. */
	filesystem:
		| FtpFileSystem
		| ((username: string, flow: FlowInfo, env: Env) => FtpFileSystem | Promise<FtpFileSystem>);
	/** The text after the `220` greeting (default `'edgeport FTP server ready'`). */
	banner?: string;
	/**
	 * Lets `PORT` and `EPRT` name an address other than the control connection's client, or a
	 * port under 1024. Off by default: a third-party data address turns the server into a
	 * relay for the FTP bounce attack.
	 */
	allowThirdPartyData?: boolean;
	/** Close the control connection after this long without a command (default 300000). */
	idleTimeoutMs?: number;
	/** Deadline for dialing the client's data port (default 15000). */
	dataConnectTimeoutMs?: number;
	/** Closes a control connection from a client that is over its budget. */
	limiter?: PeerLimiter;
}

// resolves `arg` against `cwd` into an absolute path with `.` and `..` applied and no escape past `/`
function resolvePath(cwd: string, arg: string): string {
	const parts: string[] = [];
	for (const seg of (arg.startsWith('/') ? arg : `${cwd}/${arg}`).split('/')) {
		if (seg === '..') parts.pop();
		else if (seg !== '' && seg !== '.') parts.push(seg);
	}
	return `/${parts.join('/')}`;
}

function lsLine(e: FtpServerEntry): string {
	const d = e.modified;
	const recent = Math.abs(Date.now() - d.getTime()) < 182 * 86_400_000;
	const hh = String(d.getUTCHours()).padStart(2, '0');
	const mm = String(d.getUTCMinutes()).padStart(2, '0');
	const when = recent ? `${hh}:${mm}` : ` ${d.getUTCFullYear()}`;
	const perm = e.type === 'dir' ? 'drwxr-xr-x' : '-rw-r--r--';
	const size = String(e.type === 'dir' ? 0 : e.size).padStart(13);
	return `${perm} 1 ftp ftp ${size} ${MONTHS[d.getUTCMonth()]} ${String(d.getUTCDate()).padStart(2)} ${when} ${e.name}\r\n`;
}

const mdtm = (d: Date) => d.toISOString().replace(/[-:T]/g, '').slice(0, 14);

function sameHost(
	a: { family: number; bytes: Uint8Array },
	b: { family: number; bytes: Uint8Array }
) {
	return a.family === b.family && a.bytes.every((x, i) => x === b.bytes[i]);
}

// the host and port a PORT or EPRT argument names
function dataTarget(
	verb: string,
	arg: string
): { host: string; port: number; bytes: Uint8Array; family: 4 | 6 } | null {
	let host: string;
	let port: number;
	if (verb === 'PORT') {
		const n = arg.split(',').map((v) => (/^\d{1,3}$/.test(v) ? Number(v) : NaN));
		if (n.length !== 6 || n.some((v) => !(v >= 0 && v <= 255))) return null;
		host = n.slice(0, 4).join('.');
		port = n[4]! * 256 + n[5]!;
	} else {
		const d = arg[0];
		const f = d ? arg.split(d) : [];
		if (!d || f.length !== 5 || f[0] !== '' || f[4] !== '' || !['1', '2'].includes(f[1]!)) {
			return null;
		}
		host = f[2]!;
		port = /^\d{1,5}$/.test(f[3]!) ? Number(f[3]) : NaN;
	}
	const parsed = parseBinaryAddress(host.includes(':') ? `[${host}]:${port}` : `${host}:${port}`);
	if (!parsed || !(port >= 1 && port <= 65535) || parsed.port !== port) return null;
	return { host, port, bytes: parsed.bytes, family: parsed.family };
}

/**
 * {@link ftpServer} with a replaceable `cloudflare:sockets` loader.
 *
 * @internal
 */
export function _ftpServerWith<Env = unknown, Ctx = unknown>(
	opts: FtpServerOptions<Env>,
	load?: SocketsLoader
): InboundHandler<Env, Ctx> {
	const idleMs = opts.idleTimeoutMs ?? 300_000;
	return async (socket, flow, env) => {
		const reader = socket.readable.getReader();
		const writer = socket.writable.getWriter();
		const say = (code: number, text: string) => writer.write(encoder.encode(`${code} ${text}\r\n`));
		const peer = parseBinaryAddress(flow.remoteAddress);
		let buf = new Uint8Array(0);
		let user: string | undefined;
		let fs: FtpFileSystem | undefined;
		let cwd = '/';
		let failures = 0;
		let data: ReturnType<typeof dataTarget> = null;
		let renameFrom: string | undefined;

		// one command line, or null at the client's end of stream
		const readLine = async (): Promise<string | null> => {
			for (;;) {
				const lf = buf.indexOf(0x0a);
				if (lf >= 0) {
					const line = decoder.decode(buf.subarray(0, lf)).replace(/\r$/, '');
					buf = buf.slice(lf + 1);
					return line;
				}
				if (buf.length > MAX_COMMAND_BYTES) throw new RangeError('command line too long');
				const { value, done } = await withTimeout(reader.read(), idleMs, 'FTP control read');
				if (done) return null;
				const next = new Uint8Array(buf.length + value.length);
				next.set(buf);
				next.set(value, buf.length);
				buf = next;
			}
		};

		// dials the client's data address and runs `transfer` on it; replies 150, then 226 or an error
		const withData = async (transfer: (conn: Duplex) => Promise<void>) => {
			if (!data) return say(425, 'Use PORT or EPRT first');
			const target = data;
			await say(150, 'Opening BINARY mode data connection');
			let conn: (Duplex & { close(): Promise<void> }) | undefined;
			try {
				conn = await _openRuntimeSocket(
					{
						hostname: target.host,
						port: target.port,
						secureTransport: 'off',
						allowHalfOpen: true,
						connectTimeoutMs: opts.dataConnectTimeoutMs
					},
					load
				);
			} catch {
				return say(425, "Can't open data connection");
			}
			try {
				await transfer(conn);
			} catch {
				await conn.close().catch(() => {});
				return say(426, 'Connection closed; transfer aborted');
			}
			await conn.close().catch(() => {});
			return say(226, 'Transfer complete');
		};

		const handle = async (verb: string, arg: string): Promise<boolean> => {
			switch (verb) {
				case 'QUIT':
					await say(221, 'Goodbye');
					return false;
				case 'NOOP':
					await say(200, 'OK');
					return true;
				case 'SYST':
					await say(215, 'UNIX Type: L8');
					return true;
				case 'FEAT':
					await writer.write(
						encoder.encode('211-Features:\r\n UTF8\r\n SIZE\r\n MDTM\r\n211 End\r\n')
					);
					return true;
				case 'OPTS':
					await (/^UTF8 ON$/i.test(arg)
						? say(200, 'UTF8 is on')
						: say(501, 'Option not understood'));
					return true;
				case 'AUTH':
				case 'PBSZ':
				case 'PROT':
					await say(534, 'TLS is not available');
					return true;
				case 'USER':
					user = arg;
					fs = undefined;
					await say(331, 'Password required');
					return true;
				case 'PASS': {
					if (user === undefined) {
						await say(503, 'Send USER first');
						return true;
					}
					if (await opts.authenticate(user, arg, flow, env)) {
						fs =
							typeof opts.filesystem === 'function'
								? await opts.filesystem(user, flow, env)
								: opts.filesystem;
						await say(230, 'Logged in');
						return true;
					}
					await say(530, 'Login incorrect');
					if (++failures >= MAX_LOGIN_FAILURES) {
						await say(421, 'Too many failed logins');
						return false;
					}
					return true;
				}
			}
			if (!fs) {
				await say(530, 'Please log in with USER and PASS');
				return true;
			}
			const store = fs;
			const path = () => resolvePath(cwd, arg);
			try {
				switch (verb) {
					case 'PWD':
						await say(257, `"${cwd.replaceAll('"', '""')}" is the current directory`);
						break;
					case 'CWD':
					case 'CDUP': {
						const target = verb === 'CDUP' ? resolvePath(cwd, '..') : path();
						if ((await store.stat(target))?.type === 'dir') {
							cwd = target;
							await say(250, 'Directory changed');
						} else await say(550, 'No such directory');
						break;
					}
					case 'TYPE':
						await (/^(A|I|L 8)( N)?$/i.test(arg)
							? say(200, 'Type set')
							: say(504, 'Unsupported type'));
						break;
					case 'MODE':
						await (/^S$/i.test(arg) ? say(200, 'Mode set') : say(504, 'Only stream mode'));
						break;
					case 'STRU':
						await (/^F$/i.test(arg) ? say(200, 'Structure set') : say(504, 'Only file structure'));
						break;
					case 'PASV':
					case 'EPSV':
						await say(502, 'Passive mode is not available; use PORT or EPRT');
						break;
					case 'PORT':
					case 'EPRT': {
						const target = dataTarget(verb, arg);
						if (!target) {
							await say(501, 'Bad address');
							break;
						}
						const ok =
							opts.allowThirdPartyData ||
							(peer !== null && sameHost(peer, target) && target.port >= 1024);
						if (!ok) {
							await say(501, 'The data address must be the client, on a port of 1024 or above');
							break;
						}
						data = target;
						await say(200, `${verb} command successful`);
						break;
					}
					case 'LIST':
					case 'NLST': {
						// flags such as -la are ignored
						const named = arg.replace(/^-\S*\s*/, '');
						const target = named ? resolvePath(cwd, named) : cwd;
						const stat = await store.stat(target);
						if (!stat) {
							await say(550, 'No such file or directory');
							break;
						}
						const entries = stat.type === 'dir' ? await store.list(target) : [stat];
						const text = entries
							.map((e) => (verb === 'LIST' ? lsLine(e) : `${e.name}\r\n`))
							.join('');
						await withData(async (conn) => {
							const w = conn.writable.getWriter();
							await w.write(encoder.encode(text));
							await w.close();
						});
						break;
					}
					case 'RETR': {
						const stat = await store.stat(path());
						if (stat?.type !== 'file') {
							await say(550, 'No such file');
							break;
						}
						const body = await store.read(path());
						await withData((conn) => body.pipeTo(conn.writable));
						break;
					}
					case 'STOR':
					case 'APPE':
						await withData(async (conn) => store.write(path(), conn.readable, verb === 'APPE'));
						break;
					case 'DELE':
						await store.delete(path());
						await say(250, 'Deleted');
						break;
					case 'MKD':
						await store.mkdir(path());
						await say(257, `"${path().replaceAll('"', '""')}" created`);
						break;
					case 'RMD':
						await store.rmdir(path());
						await say(250, 'Removed');
						break;
					case 'RNFR':
						if (await store.stat(path())) {
							renameFrom = path();
							await say(350, 'Ready for RNTO');
						} else await say(550, 'No such file');
						break;
					case 'RNTO':
						if (!renameFrom) await say(503, 'Send RNFR first');
						else {
							await store.rename(renameFrom, path());
							await say(250, 'Renamed');
						}
						renameFrom = undefined;
						break;
					case 'SIZE': {
						const stat = await store.stat(path());
						await (stat?.type === 'file' ? say(213, String(stat.size)) : say(550, 'No such file'));
						break;
					}
					case 'MDTM': {
						const stat = await store.stat(path());
						await (stat ? say(213, mdtm(stat.modified)) : say(550, 'No such file'));
						break;
					}
					default:
						await say(502, 'Command not implemented');
				}
			} catch {
				await say(550, 'Requested action not taken');
			}
			return true;
		};

		try {
			if (opts.limiter && !opts.limiter.allow(flow.remoteAddress)) {
				await say(421, 'Too many connections');
				return;
			}
			await say(220, opts.banner ?? 'edgeport FTP server ready');
			for (;;) {
				const line = await readLine();
				if (line === null) break;
				const space = line.indexOf(' ');
				const verb = (space < 0 ? line : line.slice(0, space)).toUpperCase();
				if (!(await handle(verb, space < 0 ? '' : line.slice(space + 1)))) break;
			}
		} catch (error) {
			if (error instanceof TimeoutError) await say(421, 'Idle timeout').catch(() => {});
			else if (error instanceof RangeError) await say(500, 'Command line too long').catch(() => {});
			else throw error;
		} finally {
			writer.releaseLock();
			reader.releaseLock();
			await socket.close().catch(() => {});
		}
	};
}

/**
 * Builds a handler that serves FTP on an inbound TCP control port.
 *
 * Data moves in active mode only: the client sends `PORT` or `EPRT`, and the server dials that
 * address out. `PASV` and `EPSV` get `502`, because a Worker origin takes one port per
 * Spectrum application and has no range for passive data. A client behind a NAT that cannot
 * accept inbound connections cannot use this server. The data address must be the control
 * connection's client unless `allowThirdPartyData` is set, which closes the FTP bounce
 * attack. Commands served: `USER`, `PASS`, `QUIT`, `NOOP`, `SYST`, `FEAT`, `OPTS`, `PWD`, `CWD`,
 * `CDUP`, `TYPE`, `MODE`, `STRU`, `PORT`, `EPRT`, `LIST`, `NLST`, `RETR`, `STOR`, `APPE`, `DELE`,
 * `MKD`, `RMD`, `RNFR`, `RNTO`, `SIZE` and `MDTM`. Transfers are always binary. FTPS is not
 * offered: `AUTH TLS` is refused with `534`, since a Worker cannot terminate TLS.
 *
 * @typeParam Env - The Worker's bindings.
 * @typeParam Ctx - The execution context type.
 * @param opts - The login check, the storage and the limits.
 * @returns A handler for a `createConnectRouter` TCP table.
 * @throws {ConnectionError} (from the handler) If the control connection fails mid-reply.
 * @since 1.2.0
 * @example
 * ```typescript
 * import { createConnectRouter } from 'edgeport/inbound';
 * import { ftpServer, memoryFileSystem } from 'edgeport/ftp';
 *
 * export default {
 * 	connect: createConnectRouter<Env>({
 * 		tcp: {
 * 			2121: ftpServer({
 * 				authenticate: (user, pass, flow, env) => user === 'ops' && pass === env.FTP_PASSWORD,
 * 				filesystem: memoryFileSystem()
 * 			})
 * 		}
 * 	})
 * };
 * ```
 */
export function ftpServer<Env = unknown, Ctx = unknown>(
	opts: FtpServerOptions<Env>
): InboundHandler<Env, Ctx> {
	return _ftpServerWith(opts);
}
