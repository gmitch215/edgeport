/**
 * @fileoverview The SFTP version 3 server (draft-ietf-secsh-filexfer-02), for the `sftp`
 * subsystem of an `sshServer` (`edgeport/ssh`).
 *
 * {@link sftpSubsystem} reads length-prefixed packets from the session's stdin, serves them
 * from an {@link SftpFileSystem}, and writes the replies to its stdout. Requests run one at a
 * time in arrival order, so a write is visible to the read that follows it.
 *
 * @author Gregory Mitchell
 * @since 1.2.0
 */
import { ConnectionError, ProtocolError } from '../core/errors.js';
import { StreamFramedReader } from '../core/framing.js';
import { concatBytes } from '../crypto/primitives.js';
import type { SshServerSession, SshSessionHandler } from '../ssh/server.js';
import { SshReader, SshWriter } from '../wire.js';
import { Attr, PFlags, Pkt, Status } from './protocol.js';

const MAX_PACKET = 256 * 1024;
const MAX_READ = 256 * 1024;
const MAX_HANDLES = 64;
const DIR_PAGE = 100;
const S_IFDIR = 0o040000;
const S_IFREG = 0o100000;
const MESSAGES: Record<number, string> = {
	[Status.OK]: 'Success',
	[Status.EOF]: 'End of file',
	[Status.NO_SUCH_FILE]: 'No such file',
	[Status.PERMISSION_DENIED]: 'Permission denied',
	[Status.FAILURE]: 'Failure',
	[Status.BAD_MESSAGE]: 'Bad message',
	[Status.OP_UNSUPPORTED]: 'Operation unsupported'
};
const encoder = new TextEncoder();
const MONTHS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];

/**
 * Thrown by an {@link SftpFileSystem} to pick the status the client sees. Any other error becomes
 * `FAILURE`. The client gets a fixed text for the status, never the error's message.
 *
 * @since 1.2.0
 * @example
 * ```typescript
 * import { Status } from 'edgeport/sftp';
 *
 * throw new SftpStatusError(Status.NO_SUCH_FILE, 'no such path');
 * ```
 */
export class SftpStatusError extends Error {
	/**
	 * @param status - An SFTP status code, for example `Status.NO_SUCH_FILE`.
	 * @param message - A note for the server's own logs.
	 */
	constructor(
		readonly status: number,
		message?: string
	) {
		super(message ?? MESSAGES[status] ?? 'sftp status');
		this.name = 'SftpStatusError';
	}
}

/**
 * One file or directory in an {@link SftpFileSystem}.
 *
 * @since 1.2.0
 */
export interface SftpFileEntry {
	/** The entry's own name, without its directory. */
	name: string;
	/** `'file'` or `'dir'`. */
	type: 'file' | 'dir';
	/** Size in bytes; ignored for a directory. */
	size: number;
	/** Last modification time. */
	modified: Date;
	/** Permission bits such as `0o644` (default `0o644` for a file and `0o755` for a directory). */
	permissions?: number;
}

/**
 * The storage an {@link sftpSubsystem} serves.
 *
 * Every path is absolute and normalized (`/a/b`, no `.` or `..`), so an implementation never
 * sees a path that climbs out of the root. A method that cannot do what was asked throws; throw
 * an {@link SftpStatusError} to choose the status.
 *
 * @since 1.2.0
 */
export interface SftpFileSystem {
	/** Returns the entry at `path`, or `null` when there is none. */
	stat(path: string): Promise<SftpFileEntry | null>;
	/** Lists the directory at `path`. */
	list(path: string): Promise<SftpFileEntry[]>;
	/** Reads up to `length` bytes at `offset`; an empty result means the end of the file. */
	read(path: string, offset: number, length: number): Promise<Uint8Array>;
	/** Writes `data` at `offset`, growing the file with zero bytes if `offset` is past its end. */
	write(path: string, offset: number, data: Uint8Array): Promise<void>;
	/** Sets the file's size, and creates an empty file when `path` does not exist. */
	truncate(path: string, size: number): Promise<void>;
	/** Deletes the file at `path`. */
	delete(path: string): Promise<void>;
	/** Creates the directory at `path`. */
	mkdir(path: string): Promise<void>;
	/** Removes the empty directory at `path`. */
	rmdir(path: string): Promise<void>;
	/** Renames a file or directory; the target does not exist. */
	rename(from: string, to: string): Promise<void>;
	/** Applies permission bits or times. Without it those requests are accepted and ignored. */
	setAttributes?(path: string, attrs: { permissions?: number; modified?: Date }): Promise<void>;
}

/**
 * Options for {@link sftpSubsystem}.
 *
 * @since 1.2.0
 */
export interface SftpSubsystemOptions {
	/** Answer every request that changes anything with `PERMISSION_DENIED`. */
	readOnly?: boolean;
}

interface FileHandle {
	kind: 'file';
	path: string;
	flags: number;
}
interface DirHandle {
	kind: 'dir';
	path: string;
	entries: SftpFileEntry[];
	next: number;
}

interface ClientAttrs {
	size?: number;
	permissions?: number;
	modified?: Date;
}

// resolves . and .. against the root; a path cannot climb out of /
function normalize(path: string): string {
	const out: string[] = [];
	for (const part of path.split('/')) {
		if (part === '' || part === '.') continue;
		if (part === '..') out.pop();
		else out.push(part);
	}
	return `/${out.join('/')}`;
}

function readAttrs(r: SshReader): ClientAttrs {
	const flags = r.uint32();
	const attrs: ClientAttrs = {};
	if (flags & Attr.SIZE) attrs.size = safeNumber(r.uint64());
	if (flags & Attr.UIDGID) {
		r.uint32();
		r.uint32();
	}
	if (flags & Attr.PERMISSIONS) attrs.permissions = r.uint32() & 0o7777;
	if (flags & Attr.ACMODTIME) {
		r.uint32();
		attrs.modified = new Date(r.uint32() * 1000);
	}
	if (flags & Attr.EXTENDED) {
		for (let n = r.uint32(); n > 0; n--) {
			r.string();
			r.string();
		}
	}
	return attrs;
}

function safeNumber(n: bigint): number {
	if (n > BigInt(Number.MAX_SAFE_INTEGER))
		throw new SftpStatusError(Status.FAILURE, 'offset too large');
	return Number(n);
}

const modeOf = (e: SftpFileEntry) => e.permissions ?? (e.type === 'dir' ? 0o755 : 0o644);

function encodeAttrs(w: SshWriter, e: SftpFileEntry): SshWriter {
	const type = e.type === 'dir' ? S_IFDIR : S_IFREG;
	return w
		.uint32(Attr.SIZE | Attr.PERMISSIONS | Attr.ACMODTIME)
		.uint64(BigInt(e.type === 'dir' ? 0 : e.size))
		.uint32(type | modeOf(e))
		.uint32(Math.floor(e.modified.getTime() / 1000))
		.uint32(Math.floor(e.modified.getTime() / 1000));
}

// the ls -l line an OpenSSH client prints for `ls -l`
function longname(e: SftpFileEntry): string {
	const bits = modeOf(e);
	let mode = e.type === 'dir' ? 'd' : '-';
	for (let shift = 6; shift >= 0; shift -= 3) {
		const triple = (bits >> shift) & 7;
		mode += (triple & 4 ? 'r' : '-') + (triple & 2 ? 'w' : '-') + (triple & 1 ? 'x' : '-');
	}
	const d = e.modified;
	const day = String(d.getUTCDate()).padStart(2, ' ');
	const time = `${String(d.getUTCHours()).padStart(2, '0')}:${String(d.getUTCMinutes()).padStart(2, '0')}`;
	const size = String(e.type === 'dir' ? 0 : e.size).padStart(10, ' ');
	return `${mode}    1 edgeport edgeport ${size} ${MONTHS[d.getUTCMonth()]} ${day} ${time} ${e.name}`;
}

/**
 * An in-memory {@link SftpFileSystem}, for tests and demos.
 *
 * It lives in the isolate's memory, so it is gone when the isolate is. Back a real server with
 * a Durable Object's storage, R2 or another store.
 *
 * @param seed - Files to create, keyed by absolute path; missing parent directories are made.
 * @returns A file system with only a root directory and the seeded files.
 * @since 1.2.0
 * @example
 * ```typescript
 * import { memorySftpFileSystem } from 'edgeport/sftp';
 *
 * const fs = memorySftpFileSystem({ '/readme.txt': 'hello' });
 * ```
 */
export function memorySftpFileSystem(
	seed: Record<string, string | Uint8Array> = {}
): SftpFileSystem {
	interface Node {
		dir: boolean;
		data: Uint8Array;
		size: number;
		modified: Date;
		permissions?: number;
	}
	const nodes = new Map<string, Node>();
	const make = (dir: boolean, data = new Uint8Array(0)): Node => ({
		dir,
		data,
		size: data.length,
		modified: new Date()
	});
	nodes.set('/', make(true));
	const parentOf = (path: string) => path.slice(0, path.lastIndexOf('/')) || '/';
	const nameOf = (path: string) => path.slice(path.lastIndexOf('/') + 1);
	const mkdirs = (path: string) => {
		if (nodes.has(path)) return;
		mkdirs(parentOf(path));
		nodes.set(path, make(true));
	};
	const entry = (path: string, n: Node): SftpFileEntry => ({
		name: nameOf(path),
		type: n.dir ? 'dir' : 'file',
		size: n.size,
		modified: n.modified,
		permissions: n.permissions
	});
	const need = (path: string, dir: boolean): Node => {
		const n = nodes.get(path);
		if (!n || n.dir !== dir) throw new SftpStatusError(Status.NO_SUCH_FILE);
		return n;
	};
	const children = (path: string) => {
		const prefix = path === '/' ? '/' : `${path}/`;
		return [...nodes].filter(
			([p]) => p !== path && p.startsWith(prefix) && !p.slice(prefix.length).includes('/')
		);
	};
	const resize = (n: Node, size: number) => {
		if (size > n.data.length) {
			const grown = new Uint8Array(Math.max(size, n.data.length * 2));
			grown.set(n.data.subarray(0, n.size));
			n.data = grown;
		} else if (size < n.size) {
			n.data.fill(0, size, n.size);
		}
		n.size = size;
		n.modified = new Date();
	};
	for (const [path, body] of Object.entries(seed)) {
		mkdirs(parentOf(path));
		nodes.set(path, make(false, typeof body === 'string' ? encoder.encode(body) : body.slice()));
	}
	return {
		async stat(path) {
			const n = nodes.get(path);
			return n ? entry(path, n) : null;
		},
		async list(path) {
			need(path, true);
			return children(path).map(([p, n]) => entry(p, n));
		},
		async read(path, offset, length) {
			const n = need(path, false);
			return n.data.slice(Math.min(offset, n.size), Math.min(offset + length, n.size));
		},
		async write(path, offset, data) {
			const n = need(path, false);
			if (offset + data.length > n.size) resize(n, offset + data.length);
			n.data.set(data, offset);
			n.modified = new Date();
		},
		async truncate(path, size) {
			let n = nodes.get(path);
			if (!n) {
				if (!nodes.get(parentOf(path))?.dir) throw new SftpStatusError(Status.NO_SUCH_FILE);
				n = make(false);
				nodes.set(path, n);
			}
			if (n.dir) throw new SftpStatusError(Status.FAILURE);
			resize(n, size);
		},
		async delete(path) {
			need(path, false);
			nodes.delete(path);
		},
		async mkdir(path) {
			if (nodes.has(path) || !nodes.get(parentOf(path))?.dir)
				throw new SftpStatusError(Status.FAILURE);
			nodes.set(path, make(true));
		},
		async rmdir(path) {
			need(path, true);
			if (path === '/' || children(path).length > 0) throw new SftpStatusError(Status.FAILURE);
			nodes.delete(path);
		},
		async rename(from, to) {
			const n = nodes.get(from);
			const inside = to.startsWith(`${from}/`);
			if (!n || from === '/' || inside || nodes.has(to) || !nodes.get(parentOf(to))?.dir)
				throw new SftpStatusError(n ? Status.FAILURE : Status.NO_SUCH_FILE);
			for (const [p, child] of [...nodes]) {
				if (p === from || p.startsWith(`${from}/`)) {
					nodes.delete(p);
					nodes.set(to + p.slice(from.length), child);
				}
			}
		},
		async setAttributes(path, attrs) {
			const n = nodes.get(path);
			if (!n) throw new SftpStatusError(Status.NO_SUCH_FILE);
			if (attrs.permissions !== undefined) n.permissions = attrs.permissions;
			if (attrs.modified) n.modified = attrs.modified;
		}
	};
}

/**
 * Builds the session handler that serves the `sftp` subsystem.
 *
 * Pass it to `sshServer` as `subsystems: { sftp: sftpSubsystem(fs) }`. Stock `sftp` and
 * `scp` (which uses SFTP since OpenSSH 9.0) work against it. The session ends when the client
 * closes the channel. Symbolic links and extension requests answer `OP_UNSUPPORTED`; a packet
 * over 256 KiB ends the session.
 *
 * @param fs - The storage, or a function that picks one per session (for example by user).
 * @param opts - Read-only mode.
 * @returns A handler for the `subsystems` option of `sshServer`.
 * @since 1.2.0
 * @example
 * ```typescript
 * import { sshServer } from 'edgeport/ssh';
 * import { memorySftpFileSystem, sftpSubsystem } from 'edgeport/sftp';
 *
 * const handler = sshServer({
 * 	hostKeys: [{ pem: HOST_KEY_PEM }],
 * 	authenticatePassword: (user, password) => user === 'ops' && password === 'secret',
 * 	subsystems: { sftp: sftpSubsystem(memorySftpFileSystem(), { readOnly: true }) }
 * });
 * ```
 */
export function sftpSubsystem<Env = unknown, Ctx = unknown>(
	fs: SftpFileSystem | ((session: SshServerSession) => SftpFileSystem | Promise<SftpFileSystem>),
	opts: SftpSubsystemOptions = {}
): SshSessionHandler<Env, Ctx> {
	return async (session) => {
		const store = typeof fs === 'function' ? await fs(session) : fs;
		await _serveSftp(session.stdin, (b) => session.write(b), store, opts);
	};
}

/**
 * The packet loop of {@link sftpSubsystem} over a byte stream and a writer.
 *
 * @internal
 */
export async function _serveSftp(
	input: ReadableStream<Uint8Array>,
	write: (bytes: Uint8Array) => Promise<void>,
	fs: SftpFileSystem,
	opts: SftpSubsystemOptions = {}
): Promise<void> {
	const reader = new StreamFramedReader(input);
	const handles = new Map<number, FileHandle | DirHandle>();
	let nextHandle = 1;
	const send = (body: SshWriter) => {
		const bytes = body.bytes();
		return write(concatBytes(new SshWriter().uint32(bytes.length).bytes(), bytes));
	};
	const status = (id: number, code: number) =>
		send(
			new SshWriter()
				.byte(Pkt.STATUS)
				.uint32(id)
				.uint32(code)
				.string(MESSAGES[code] ?? 'Failure')
				.string('en')
		);
	const handleOf = (raw: Uint8Array) => {
		if (raw.length !== 4) return undefined;
		return handles.get(new DataView(raw.buffer, raw.byteOffset, 4).getUint32(0, false));
	};
	const newHandle = (h: FileHandle | DirHandle) => {
		if (handles.size >= MAX_HANDLES) throw new SftpStatusError(Status.FAILURE, 'too many handles');
		const id = nextHandle++;
		handles.set(id, h);
		return new SshWriter().uint32(id).bytes();
	};
	const denyWrites = () => {
		if (opts.readOnly) throw new SftpStatusError(Status.PERMISSION_DENIED);
	};
	const path = (r: SshReader) => {
		const p = r.stringUtf8();
		if (p.includes('\0')) throw new SftpStatusError(Status.FAILURE, 'nul in path');
		return normalize(p);
	};
	const attrsReply = (id: number, e: SftpFileEntry | null) =>
		e
			? send(encodeAttrs(new SshWriter().byte(Pkt.ATTRS).uint32(id), e))
			: status(id, Status.NO_SUCH_FILE);

	const dispatch = async (type: number, id: number, r: SshReader): Promise<void> => {
		switch (type) {
			case Pkt.REALPATH: {
				const p = path(r);
				await send(
					new SshWriter().byte(Pkt.NAME).uint32(id).uint32(1).string(p).string(p).uint32(0)
				);
				return;
			}
			case Pkt.STAT:
			case Pkt.LSTAT:
				return attrsReply(id, await fs.stat(path(r)));
			case Pkt.FSTAT: {
				const h = handleOf(r.string());
				if (!h) return status(id, Status.FAILURE);
				return attrsReply(id, await fs.stat(h.path));
			}
			case Pkt.OPEN: {
				const p = path(r);
				const flags = r.uint32();
				readAttrs(r);
				const writing =
					(flags & (PFlags.WRITE | PFlags.APPEND | PFlags.CREAT | PFlags.TRUNC)) !== 0;
				if (writing) denyWrites();
				const existing = await fs.stat(p);
				if (existing?.type === 'dir') throw new SftpStatusError(Status.FAILURE, 'is a directory');
				if (!existing) {
					if (!(flags & PFlags.CREAT)) throw new SftpStatusError(Status.NO_SUCH_FILE);
					await fs.truncate(p, 0);
				} else if (flags & PFlags.CREAT && flags & PFlags.EXCL) {
					throw new SftpStatusError(Status.FAILURE, 'exists');
				} else if (flags & PFlags.TRUNC) {
					await fs.truncate(p, 0);
				}
				const handle = newHandle({ kind: 'file', path: p, flags });
				await send(new SshWriter().byte(Pkt.HANDLE).uint32(id).string(handle));
				return;
			}
			case Pkt.CLOSE: {
				const raw = r.string();
				if (!handleOf(raw)) return status(id, Status.FAILURE);
				handles.delete(new DataView(raw.buffer, raw.byteOffset, 4).getUint32(0, false));
				return status(id, Status.OK);
			}
			case Pkt.READ: {
				const h = handleOf(r.string());
				const offset = safeNumber(r.uint64());
				const length = Math.min(r.uint32(), MAX_READ);
				if (h?.kind !== 'file' || !(h.flags & PFlags.READ)) return status(id, Status.FAILURE);
				const data = await fs.read(h.path, offset, length);
				if (data.length === 0) return status(id, Status.EOF);
				await send(new SshWriter().byte(Pkt.DATA).uint32(id).string(data));
				return;
			}
			case Pkt.WRITE: {
				const h = handleOf(r.string());
				const offset = safeNumber(r.uint64());
				const data = r.string();
				if (h?.kind !== 'file' || !(h.flags & (PFlags.WRITE | PFlags.APPEND))) {
					return status(id, Status.FAILURE);
				}
				denyWrites();
				const at = h.flags & PFlags.APPEND ? ((await fs.stat(h.path))?.size ?? 0) : offset;
				await fs.write(h.path, at, data);
				return status(id, Status.OK);
			}
			case Pkt.SETSTAT:
			case Pkt.FSETSTAT: {
				let target: string;
				if (type === Pkt.FSETSTAT) {
					const h = handleOf(r.string());
					if (!h) return status(id, Status.FAILURE);
					target = h.path;
				} else {
					target = path(r);
				}
				const attrs = readAttrs(r);
				denyWrites();
				if (attrs.size !== undefined) await fs.truncate(target, attrs.size);
				if (fs.setAttributes && (attrs.permissions !== undefined || attrs.modified)) {
					await fs.setAttributes(target, {
						permissions: attrs.permissions,
						modified: attrs.modified
					});
				}
				return status(id, Status.OK);
			}
			case Pkt.OPENDIR: {
				const p = path(r);
				const entry = await fs.stat(p);
				if (entry?.type !== 'dir') throw new SftpStatusError(Status.NO_SUCH_FILE);
				const handle = newHandle({ kind: 'dir', path: p, entries: await fs.list(p), next: 0 });
				await send(new SshWriter().byte(Pkt.HANDLE).uint32(id).string(handle));
				return;
			}
			case Pkt.READDIR: {
				const h = handleOf(r.string());
				if (h?.kind !== 'dir') return status(id, Status.FAILURE);
				const page = h.entries.slice(h.next, h.next + DIR_PAGE);
				if (page.length === 0) return status(id, Status.EOF);
				h.next += page.length;
				const w = new SshWriter().byte(Pkt.NAME).uint32(id).uint32(page.length);
				for (const e of page) encodeAttrs(w.string(e.name).string(longname(e)), e);
				await send(w);
				return;
			}
			case Pkt.REMOVE: {
				const p = path(r);
				denyWrites();
				await fs.delete(p);
				return status(id, Status.OK);
			}
			case Pkt.MKDIR: {
				const p = path(r);
				denyWrites();
				await fs.mkdir(p);
				return status(id, Status.OK);
			}
			case Pkt.RMDIR: {
				const p = path(r);
				denyWrites();
				await fs.rmdir(p);
				return status(id, Status.OK);
			}
			case Pkt.RENAME: {
				const from = path(r);
				const to = path(r);
				denyWrites();
				await fs.rename(from, to);
				return status(id, Status.OK);
			}
			default:
				return status(id, Status.OP_UNSUPPORTED);
		}
	};

	let initialized = false;
	try {
		for (;;) {
			const len = new DataView((await reader.readN(4)).buffer).getUint32(0, false);
			if (len < 1 || len > MAX_PACKET) return;
			const r = new SshReader(await reader.readN(len));
			const type = r.byte();
			if (!initialized) {
				if (type !== Pkt.INIT) return;
				initialized = true;
				await send(new SshWriter().byte(Pkt.VERSION).uint32(3));
				continue;
			}
			let id = 0;
			try {
				id = r.uint32();
				await dispatch(type, id, r);
			} catch (error) {
				if (error instanceof ConnectionError) throw error;
				const code =
					error instanceof SftpStatusError
						? error.status
						: error instanceof ProtocolError
							? Status.BAD_MESSAGE
							: Status.FAILURE;
				await status(id, code);
			}
		}
	} catch (error) {
		// the client closed the channel mid-packet; nothing is left to serve
		if (!(error instanceof ConnectionError)) throw error;
	}
}
