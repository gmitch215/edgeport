import { beforeAll, describe, expect, it, vi } from 'vitest';
import { StreamFramedReader, StreamFramedWriter } from '../../src/core/framing';
import { connect as coreConnect, type CoreSocket } from '../../src/core/socket';
import { generateHostKey, type GeneratedHostKey } from '../../src/crypto/index';
import type { FlowInfo } from '../../src/inbound/types';
import { connect as sftpConnect } from '../../src/sftp/index';
import { Attr, PFlags, Pkt, Status } from '../../src/sftp/protocol';
import {
	_serveSftp,
	memorySftpFileSystem,
	SftpStatusError,
	sftpSubsystem,
	type SftpFileSystem,
	type SftpSubsystemOptions
} from '../../src/sftp/server';
import { _sshServerOver } from '../../src/ssh/server';
import { SshReader, SshWriter } from '../../src/wire';
import { flowOf } from '../mock-socket';

vi.mock('../../src/core/socket', async (importOriginal) => ({
	...(await importOriginal<typeof import('../../src/core/socket')>()),
	connect: vi.fn()
}));

const enc = (s: string) => new TextEncoder().encode(s);
const dec = (b: Uint8Array) => new TextDecoder().decode(b);
const NOATTRS = new SshWriter().uint32(0).bytes();

// drives _serveSftp with hand-built packets
function rawSftp(fs: SftpFileSystem, opts?: SftpSubsystemOptions) {
	const input = new TransformStream<Uint8Array, Uint8Array>();
	const out = new TransformStream<Uint8Array, Uint8Array>();
	const to = input.writable.getWriter();
	const outWriter = out.writable.getWriter();
	const from = new StreamFramedReader(out.readable);
	const done = _serveSftp(input.readable, (b) => outWriter.write(b), fs, opts);
	let id = 0;
	const sendRaw = async (body: Uint8Array) => {
		const len = new Uint8Array(4);
		new DataView(len.buffer).setUint32(0, body.length, false);
		await to.write(len);
		await to.write(body);
	};
	const recv = async () => {
		const len = new DataView((await from.readN(4)).buffer).getUint32(0, false);
		const r = new SshReader(await from.readN(len));
		return { type: r.byte(), r };
	};
	return {
		done,
		sendRaw,
		recv,
		end: () => to.close(),
		// sends one request and returns the reply positioned after its id
		async call(type: number, build: (w: SshWriter) => void = () => {}) {
			const w = new SshWriter().byte(type).uint32(++id);
			build(w);
			await sendRaw(w.bytes());
			const reply = await recv();
			expect(reply.r.uint32()).toBe(id);
			return reply;
		},
		async code(type: number, build?: (w: SshWriter) => void) {
			const { type: t, r } = await this.call(type, build);
			expect(t).toBe(Pkt.STATUS);
			return r.uint32();
		},
		async init() {
			await sendRaw(new SshWriter().byte(Pkt.INIT).uint32(3).bytes());
			const v = await recv();
			expect(v.type).toBe(Pkt.VERSION);
			expect(v.r.uint32()).toBe(3);
		},
		async open(path: string, flags: number) {
			const { type, r } = await this.call(Pkt.OPEN, (w) =>
				w.string(path).uint32(flags).raw(NOATTRS)
			);
			if (type !== Pkt.HANDLE) return { handle: undefined, code: r.uint32() };
			return { handle: r.string(), code: Status.OK };
		}
	};
}

describe('sftp server packets', () => {
	it('answers INIT with version 3 and ends on anything else first', async () => {
		const a = rawSftp(memorySftpFileSystem());
		await a.init();
		await a.end();
		await a.done;
		const b = rawSftp(memorySftpFileSystem());
		await b.sendRaw(new SshWriter().byte(Pkt.STAT).uint32(1).string('/').bytes());
		await b.done;
	});

	it('ends on an empty or oversize packet and on a stream that stops mid-packet', async () => {
		const a = rawSftp(memorySftpFileSystem());
		await a.init();
		void a.sendRaw(new Uint8Array(0));
		await a.done;
		const b = rawSftp(memorySftpFileSystem());
		await b.init();
		// the length alone is enough: the server never reads the body of a packet it refuses
		void b.sendRaw(new Uint8Array(256 * 1024 + 1));
		await b.done;
		const c = rawSftp(memorySftpFileSystem());
		await c.init();
		await c.end();
		await c.done;
	});

	it('normalizes paths so nothing climbs out of the root', async () => {
		const s = rawSftp(memorySftpFileSystem({ '/a/b.txt': 'x' }));
		await s.init();
		for (const [input, want] of [
			['.', '/'],
			['', '/'],
			['../../etc', '/etc'],
			['/a/./b/../b.txt', '/a/b.txt'],
			['a//b.txt', '/a/b.txt']
		]) {
			const { type, r } = await s.call(Pkt.REALPATH, (w) => void w.string(input!));
			expect(type).toBe(Pkt.NAME);
			expect(r.uint32()).toBe(1);
			expect(r.stringUtf8()).toBe(want);
		}
		expect(await s.code(Pkt.STAT, (w) => void w.string('/../../a/\0'))).toBe(Status.FAILURE);
		await s.end();
		await s.done;
	});

	it('stats, lstats and fstats a file, and reports a missing one', async () => {
		const s = rawSftp(memorySftpFileSystem({ '/f.txt': 'hello' }));
		await s.init();
		for (const type of [Pkt.STAT, Pkt.LSTAT]) {
			const { type: t, r } = await s.call(type, (w) => void w.string('/f.txt'));
			expect(t).toBe(Pkt.ATTRS);
			expect(r.uint32()).toBe(Attr.SIZE | Attr.PERMISSIONS | Attr.ACMODTIME);
			expect(r.uint64()).toBe(5n);
			expect(r.uint32() & 0o7777).toBe(0o644);
		}
		const { handle } = await s.open('/f.txt', PFlags.READ);
		const f = await s.call(Pkt.FSTAT, (w) => void w.string(handle!));
		expect(f.type).toBe(Pkt.ATTRS);
		expect(await s.code(Pkt.STAT, (w) => void w.string('/nope'))).toBe(Status.NO_SUCH_FILE);
		expect(await s.code(Pkt.FSTAT, (w) => void w.string(enc('bad')))).toBe(Status.FAILURE);
		await s.end();
		await s.done;
	});

	it('writes, reads, appends, truncates and closes through handles', async () => {
		const fs = memorySftpFileSystem();
		const s = rawSftp(fs);
		await s.init();
		const w = await s.open('/n.bin', PFlags.WRITE | PFlags.CREAT);
		const put = (h: Uint8Array, off: number, data: string) =>
			s.code(Pkt.WRITE, (x) => void x.string(h).uint64(BigInt(off)).string(enc(data)));
		expect(await put(w.handle!, 0, 'hello')).toBe(Status.OK);
		expect(await put(w.handle!, 8, 'end')).toBe(Status.OK);
		expect(await s.code(Pkt.CLOSE, (x) => void x.string(w.handle!))).toBe(Status.OK);
		expect(await s.code(Pkt.CLOSE, (x) => void x.string(w.handle!))).toBe(Status.FAILURE);
		const r = await s.open('/n.bin', PFlags.READ);
		const read = async (off: number, len: number) => {
			const { type, r: rr } = await s.call(
				Pkt.READ,
				(x) => void x.string(r.handle!).uint64(BigInt(off)).uint32(len)
			);
			return type === Pkt.DATA ? dec(rr.string()) : rr.uint32();
		};
		expect(await read(0, 100)).toBe('hello\0\0\0end');
		expect(await read(11, 10)).toBe(Status.EOF);
		expect(await read(3, 4)).toBe('lo\0\0');
		const a = await s.open('/n.bin', PFlags.WRITE | PFlags.APPEND);
		expect(await put(a.handle!, 0, '!')).toBe(Status.OK);
		const t = await s.open('/n.bin', PFlags.WRITE | PFlags.TRUNC);
		expect(await put(t.handle!, 0, 'new')).toBe(Status.OK);
		expect(dec(await fs.read('/n.bin', 0, 100))).toBe('new');
		// a read handle cannot write and a write handle cannot read
		expect(await put(r.handle!, 0, 'x')).toBe(Status.FAILURE);
		const { type } = await s.call(Pkt.READ, (x) => void x.string(t.handle!).uint64(0n).uint32(1));
		expect(type).toBe(Pkt.STATUS);
		// setstat truncates, fsetstat too, and permission and times need setAttributes
		const size = (n: number) => new SshWriter().uint32(Attr.SIZE).uint64(BigInt(n)).bytes();
		expect(await s.code(Pkt.SETSTAT, (x) => void x.string('/n.bin').raw(size(1)))).toBe(Status.OK);
		expect(dec(await fs.read('/n.bin', 0, 100))).toBe('n');
		expect(await s.code(Pkt.FSETSTAT, (x) => void x.string(t.handle!).raw(size(0)))).toBe(
			Status.OK
		);
		const perm = new SshWriter()
			.uint32(Attr.PERMISSIONS | Attr.ACMODTIME | Attr.UIDGID | Attr.EXTENDED)
			.uint32(1)
			.uint32(2)
			.uint32(0o600)
			.uint32(1_700_000_000)
			.uint32(1_700_000_001)
			.uint32(1)
			.string('k')
			.string('v')
			.bytes();
		expect(await s.code(Pkt.SETSTAT, (x) => void x.string('/n.bin').raw(perm))).toBe(Status.OK);
		const timeOnly = new SshWriter().uint32(Attr.ACMODTIME).uint32(5).uint32(1_600_000_000).bytes();
		expect(await s.code(Pkt.SETSTAT, (x) => void x.string('/n.bin').raw(timeOnly))).toBe(Status.OK);
		expect((await fs.stat('/n.bin'))?.modified.getTime()).toBe(1_600_000_000_000);
		expect(await s.code(Pkt.SETSTAT, (x) => void x.string('/n.bin').raw(perm))).toBe(Status.OK);
		const stat = await fs.stat('/n.bin');
		expect(stat?.permissions).toBe(0o600);
		expect(stat?.modified.getTime()).toBe(1_700_000_001_000);
		expect(await s.code(Pkt.FSETSTAT, (x) => void x.string(enc('bad')).raw(perm))).toBe(
			Status.FAILURE
		);
		await s.end();
		await s.done;
	});

	it('opens with the flags in v3: missing, exclusive, a directory', async () => {
		const s = rawSftp(memorySftpFileSystem({ '/d/f': 'x' }));
		await s.init();
		expect((await s.open('/missing', PFlags.READ)).code).toBe(Status.NO_SUCH_FILE);
		expect((await s.open('/d/f', PFlags.WRITE | PFlags.CREAT | PFlags.EXCL)).code).toBe(
			Status.FAILURE
		);
		expect((await s.open('/d', PFlags.READ)).code).toBe(Status.FAILURE);
		expect((await s.open('/nodir/f', PFlags.WRITE | PFlags.CREAT)).code).toBe(Status.NO_SUCH_FILE);
		await s.end();
		await s.done;
	});

	it('lists a directory in pages and refuses the wrong kind of handle', async () => {
		const seed: Record<string, string> = {};
		for (let i = 0; i < 150; i++) seed[`/many/f${i}`] = 'x';
		const s = rawSftp(memorySftpFileSystem(seed));
		await s.init();
		const open = await s.call(Pkt.OPENDIR, (w) => void w.string('/many'));
		const handle = open.r.string();
		let names = 0;
		let first = '';
		for (;;) {
			const { type, r } = await s.call(Pkt.READDIR, (w) => void w.string(handle));
			if (type === Pkt.STATUS) {
				expect(r.uint32()).toBe(Status.EOF);
				break;
			}
			const n = r.uint32();
			names += n;
			if (!first) {
				first = `${r.stringUtf8()}|${r.stringUtf8()}`;
			}
		}
		expect(names).toBe(150);
		expect(first).toMatch(
			/^f\d+\|-rw-r--r--\s+1 edgeport edgeport\s+1 \w{3}\s+\d+ \d\d:\d\d f\d+$/
		);
		const file = await s.open('/many/f1', PFlags.READ);
		expect(await s.code(Pkt.READDIR, (w) => void w.string(file.handle!))).toBe(Status.FAILURE);
		expect(await s.code(Pkt.OPENDIR, (w) => void w.string('/many/f1'))).toBe(Status.NO_SUCH_FILE);
		const root = await s.call(Pkt.OPENDIR, (w) => void w.string('/'));
		const rh = root.r.string();
		const listed = await s.call(Pkt.READDIR, (w) => void w.string(rh));
		expect(listed.r.uint32()).toBe(1);
		expect(listed.r.stringUtf8()).toBe('many');
		expect(listed.r.stringUtf8()).toMatch(/^drwxr-xr-x/);
		await s.end();
		await s.done;
	});

	it('removes, makes, renames and refuses the impossible', async () => {
		const s = rawSftp(memorySftpFileSystem({ '/a/one': '1', '/a/two': '2', '/b/x': 'x' }));
		await s.init();
		const path = (p: string) => (w: SshWriter) => void w.string(p);
		const two = (p: string, q: string) => (w: SshWriter) => void w.string(p).string(q);
		expect(await s.code(Pkt.MKDIR, (w) => void w.string('/c').raw(NOATTRS))).toBe(Status.OK);
		expect(await s.code(Pkt.MKDIR, (w) => void w.string('/c').raw(NOATTRS))).toBe(Status.FAILURE);
		expect(await s.code(Pkt.MKDIR, (w) => void w.string('/no/c').raw(NOATTRS))).toBe(
			Status.FAILURE
		);
		expect(await s.code(Pkt.REMOVE, path('/a/one'))).toBe(Status.OK);
		expect(await s.code(Pkt.REMOVE, path('/a/one'))).toBe(Status.NO_SUCH_FILE);
		expect(await s.code(Pkt.RMDIR, path('/a'))).toBe(Status.FAILURE);
		expect(await s.code(Pkt.RMDIR, path('/'))).toBe(Status.FAILURE);
		expect(await s.code(Pkt.RMDIR, path('/c'))).toBe(Status.OK);
		expect(await s.code(Pkt.RENAME, two('/a/two', '/b/x'))).toBe(Status.FAILURE);
		expect(await s.code(Pkt.RENAME, two('/ghost', '/g'))).toBe(Status.NO_SUCH_FILE);
		expect(await s.code(Pkt.RENAME, two('/a', '/b/inside'))).toBe(Status.OK);
		const moved = await s.call(Pkt.STAT, path('/b/inside/two'));
		expect(moved.type).toBe(Pkt.ATTRS);
		await s.end();
		await s.done;
	});

	it('answers unsupported operations and a malformed request without ending the session', async () => {
		const s = rawSftp(memorySftpFileSystem());
		await s.init();
		for (const type of [Pkt.READLINK, Pkt.SYMLINK, Pkt.EXTENDED, 77]) {
			expect(await s.code(type, (w) => void w.string('x'))).toBe(Status.OP_UNSUPPORTED);
		}
		expect(await s.code(Pkt.STAT)).toBe(Status.BAD_MESSAGE);
		const root = await s.call(Pkt.STAT, (w) => void w.string('/'));
		expect(root.type).toBe(Pkt.ATTRS);
		await s.end();
		await s.done;
	});

	it('refuses every change in read-only mode and still reads', async () => {
		const s = rawSftp(memorySftpFileSystem({ '/f': 'data' }), { readOnly: true });
		await s.init();
		const path = (p: string) => (w: SshWriter) => void w.string(p);
		expect((await s.open('/f', PFlags.WRITE)).code).toBe(Status.PERMISSION_DENIED);
		expect((await s.open('/new', PFlags.WRITE | PFlags.CREAT)).code).toBe(Status.PERMISSION_DENIED);
		expect(await s.code(Pkt.REMOVE, path('/f'))).toBe(Status.PERMISSION_DENIED);
		expect(await s.code(Pkt.MKDIR, (w) => void w.string('/d').raw(NOATTRS))).toBe(
			Status.PERMISSION_DENIED
		);
		expect(await s.code(Pkt.RMDIR, path('/'))).toBe(Status.PERMISSION_DENIED);
		expect(await s.code(Pkt.RENAME, (w) => void w.string('/f').string('/g'))).toBe(
			Status.PERMISSION_DENIED
		);
		expect(await s.code(Pkt.SETSTAT, (w) => void w.string('/f').raw(NOATTRS))).toBe(
			Status.PERMISSION_DENIED
		);
		const { handle } = await s.open('/f', PFlags.READ);
		expect(await s.code(Pkt.WRITE, (w) => void w.string(handle!).uint64(0n).string(enc('x')))).toBe(
			Status.FAILURE
		);
		const read = await s.call(Pkt.READ, (w) => void w.string(handle!).uint64(0n).uint32(10));
		expect(dec(read.r.string())).toBe('data');
		await s.end();
		await s.done;
	});

	it('caps open handles and keeps a failing store from leaking its message', async () => {
		const failing: SftpFileSystem = {
			...memorySftpFileSystem({ '/f': 'x' }),
			read: async () => {
				throw new Error('secret path /var/db');
			},
			list: async () => {
				throw new SftpStatusError(Status.PERMISSION_DENIED, 'internal note');
			}
		};
		const s = rawSftp(failing);
		await s.init();
		const handles: Uint8Array[] = [];
		for (let i = 0; i < 64; i++) handles.push((await s.open('/f', PFlags.READ)).handle!);
		expect((await s.open('/f', PFlags.READ)).code).toBe(Status.FAILURE);
		await s.code(Pkt.CLOSE, (w) => void w.string(handles[0]!));
		const { type, r } = await s.call(
			Pkt.READ,
			(w) => void w.string(handles[1]!).uint64(0n).uint32(1)
		);
		expect(type).toBe(Pkt.STATUS);
		expect(r.uint32()).toBe(Status.FAILURE);
		expect(r.stringUtf8()).toBe('Failure');
		const dir = await s.call(Pkt.OPENDIR, (w) => void w.string('/'));
		expect(dir.type).toBe(Pkt.STATUS);
		const denied = dir.r.uint32();
		expect(denied).toBe(Status.PERMISSION_DENIED);
		expect(dir.r.stringUtf8()).toBe('Permission denied');
		await s.end();
		await s.done;
	});

	it('answers a status with no stock text as Failure, and passes on a broken stream', async () => {
		const odd: SftpFileSystem = {
			...memorySftpFileSystem(),
			stat: async () => {
				throw new SftpStatusError(Status.NO_CONNECTION);
			}
		};
		const s = rawSftp(odd);
		await s.init();
		const { type, r } = await s.call(Pkt.STAT, (w) => void w.string('/'));
		expect(type).toBe(Pkt.STATUS);
		expect(r.uint32()).toBe(Status.NO_CONNECTION);
		expect(r.stringUtf8()).toBe('Failure');
		await s.end();
		await s.done;
		const broken = new ReadableStream<Uint8Array>({ start: (c) => c.error(new TypeError('boom')) });
		await expect(_serveSftp(broken, async () => {}, memorySftpFileSystem())).rejects.toThrow(
			'boom'
		);
	});

	it('rejects an offset past the safe integer range', async () => {
		const s = rawSftp(memorySftpFileSystem({ '/f': 'x' }));
		await s.init();
		const { handle } = await s.open('/f', PFlags.READ);
		const code = await s.code(
			Pkt.READ,
			(w) =>
				void w
					.string(handle!)
					.uint64(2n ** 63n)
					.uint32(1)
		);
		expect(code).toBe(Status.FAILURE);
		await s.end();
		await s.done;
	});

	it('leaves permissions and times alone when the store has no setAttributes', async () => {
		const { setAttributes: _drop, ...rest } = memorySftpFileSystem({ '/f': 'x' });
		void _drop;
		const s = rawSftp(rest);
		await s.init();
		const perm = new SshWriter().uint32(Attr.PERMISSIONS).uint32(0o600).bytes();
		expect(await s.code(Pkt.SETSTAT, (w) => void w.string('/f').raw(perm))).toBe(Status.OK);
		await s.end();
		await s.done;
	});
});

describe('memorySftpFileSystem', () => {
	it('keeps its contract directly', async () => {
		const fs = memorySftpFileSystem({ '/a/f': new Uint8Array([1, 2, 3]) });
		expect((await fs.list('/a')).map((e) => e.name)).toEqual(['f']);
		await expect(fs.list('/a/f')).rejects.toBeInstanceOf(SftpStatusError);
		await expect(fs.read('/nope', 0, 1)).rejects.toThrow();
		await expect(fs.truncate('/a', 0)).rejects.toBeInstanceOf(SftpStatusError);
		await fs.truncate('/a/f', 10);
		expect([...(await fs.read('/a/f', 0, 99))]).toEqual([1, 2, 3, 0, 0, 0, 0, 0, 0, 0]);
		await fs.truncate('/a/f', 2);
		await fs.write('/a/f', 4, new Uint8Array([9]));
		expect([...(await fs.read('/a/f', 0, 99))]).toEqual([1, 2, 0, 0, 9]);
		await fs.write('/a/f', 0, new Uint8Array([7]));
		expect([...(await fs.read('/a/f', 0, 99))]).toEqual([7, 2, 0, 0, 9]);
		await expect(fs.setAttributes!('/nope', {})).rejects.toBeInstanceOf(SftpStatusError);
		await expect(fs.delete('/a')).rejects.toBeInstanceOf(SftpStatusError);
		await expect(fs.rename('/a', '/a/b')).rejects.toBeInstanceOf(SftpStatusError);
		expect(new SftpStatusError(Status.OK).message).toBe('Success');
		expect(new SftpStatusError(999).message).toBe('sftp status');
	});
});

// the whole stack: the edgeport sftp client over the edgeport ssh client and server
describe('sftpSubsystem through sshServer', () => {
	let host: GeneratedHostKey;
	beforeAll(async () => {
		host = await generateHostKey();
	});
	const flow: FlowInfo = flowOf('tcp', '192.0.2.1:2222');

	function serve(fs: Parameters<typeof sftpSubsystem>[0], opts?: SftpSubsystemOptions) {
		const buffered = { highWaterMark: 1 << 20 };
		const up = new TransformStream<Uint8Array, Uint8Array>({}, buffered, buffered);
		const down = new TransformStream<Uint8Array, Uint8Array>({}, buffered, buffered);
		const mk = (r: ReadableStream<Uint8Array>, w: WritableStream<Uint8Array>): CoreSocket => {
			const writer = new StreamFramedWriter(w);
			return {
				reader: new StreamFramedReader(r),
				writer,
				closed: new Promise<void>(() => {}),
				close: () => writer.close(),
				startTls() {
					throw new Error('no tls');
				},
				[Symbol.asyncDispose]() {
					return this.close();
				}
			};
		};
		vi.mocked(coreConnect).mockResolvedValue(mk(down.readable, up.writable));
		return _sshServerOver(
			mk(up.readable, down.writable),
			flow,
			{},
			{},
			{
				hostKeys: [{ pem: host.pem }],
				authenticatePassword: (u, p) => u === 'ops' && p === 'pw',
				keepAliveMs: 0,
				subsystems: { sftp: sftpSubsystem(fs, opts) }
			}
		);
	}

	it('moves files both ways with the stock client API', async () => {
		const fs = memorySftpFileSystem({ '/pub/readme.txt': 'hello' });
		const done = serve(fs);
		await using sftp = await sftpConnect({ hostname: 'h', username: 'ops', password: 'pw' });
		expect(await sftp.readText('/pub/readme.txt')).toBe('hello');
		await sftp.ensureDir('/up/deep');
		await sftp.writeText('/up/deep/a.txt', 'one');
		await sftp.writeFile('/up/deep/a.txt', enc('-two'), { offset: 3 });
		expect(await sftp.readText('/up/deep/a.txt')).toBe('one-two');
		const big = new Uint8Array(200_000).map((_, i) => i % 251);
		await sftp.writeFile('/up/big.bin', big);
		expect(await sftp.readFile('/up/big.bin')).toEqual(big);
		expect((await sftp.stat('/up/big.bin')).size).toBe(200_000);
		expect((await sftp.list('/up')).map((e) => e.filename).sort()).toEqual(['big.bin', 'deep']);
		await sftp.rename('/up/big.bin', '/up/moved.bin');
		expect(await sftp.exists('/up/big.bin')).toBe(false);
		await sftp.chmod('/up/moved.bin', 0o600);
		expect((await sftp.stat('/up/moved.bin')).permissions! & 0o777).toBe(0o600);
		expect(await sftp.realpath('/up/../up/./deep')).toBe('/up/deep');
		await sftp.removeAll('/up');
		expect(await sftp.exists('/up')).toBe(false);
		await sftp.close();
		await done;
	});

	it('picks a store per session and honours read-only', async () => {
		const seen: string[] = [];
		const done = serve(
			(session) => {
				seen.push(session.user, session.kind, session.subsystem ?? '');
				return memorySftpFileSystem({ '/f': 'ro' });
			},
			{ readOnly: true }
		);
		await using sftp = await sftpConnect({ hostname: 'h', username: 'ops', password: 'pw' });
		expect(await sftp.readText('/f')).toBe('ro');
		await expect(sftp.writeText('/g', 'x')).rejects.toThrow(/Permission denied/);
		await sftp.close();
		await done;
		expect(seen).toEqual(['ops', 'subsystem', 'sftp']);
	});
});
