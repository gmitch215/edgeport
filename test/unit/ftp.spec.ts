import { describe, expect, it } from 'vitest';
import { AuthError, ConnectionError, ProtocolError, TimeoutError } from '../../src/core/errors';
import type { RuntimeSocket, SocketsModule } from '../../src/core/socket';
import {
	FtpActiveContextError,
	FtpActivePort,
	_sessionOverSocket,
	parseEpsv,
	parseListLine,
	parseMdtm,
	parsePasv,
	parseReply,
	type FtpSession
} from '../../src/ftp';
import { _asActiveError } from '../../src/ftp/active';
import { _ftpServerWith, ftpServer, memoryFileSystem } from '../../src/ftp/server';
import { PeerLimiter } from '../../src/inbound/limit';
import type { FlowInfo } from '../../src/inbound/types';
import { fakeInbound, mockConnection, type MockServerEnd } from '../mock-socket';

describe('parseReply', () => {
	it('parses a single-line reply', () => {
		expect(parseReply(['220 Service ready'])).toEqual({ code: 220, text: 'Service ready' });
	});

	it('parses a 257 quoted-path reply text verbatim', () => {
		const r = parseReply(['257 "/home/me" is current directory']);
		expect(r.code).toBe(257);
		expect(r.text).toBe('"/home/me" is current directory');
	});

	it('joins a multiline block and keeps the opening code', () => {
		const r = parseReply(['211-Features:', ' SIZE', ' MDTM', '211 End']);
		expect(r.code).toBe(211);
		expect(r.text).toBe('Features:\n SIZE\n MDTM\nEnd');
	});

	it('classifies by first digit via the code', () => {
		expect(parseReply(['150 opening'])).toMatchObject({ code: 150 });
		expect(parseReply(['226 done'])).toMatchObject({ code: 226 });
		expect(parseReply(['331 need password'])).toMatchObject({ code: 331 });
		expect(parseReply(['530 not logged in'])).toMatchObject({ code: 530 });
	});

	it('throws ProtocolError on empty input', () => {
		expect(() => parseReply([])).toThrow(ProtocolError);
	});

	it('throws ProtocolError when the first line has no 3-digit code', () => {
		expect(() => parseReply(['hello world'])).toThrow(ProtocolError);
	});
});

describe('parseEpsv', () => {
	it('parses the port between the | delimiters', () => {
		expect(parseEpsv('229 Entering Extended Passive Mode (|||49152|)')).toBe(49152);
	});

	it('parses a low port', () => {
		expect(parseEpsv('229 EPSV ok (|||21|)')).toBe(21);
	});

	it('tolerates a non-| delimiter char (RFC 2428 allows any printable)', () => {
		expect(parseEpsv('229 Entering Extended Passive Mode (!!!1234!)')).toBe(1234);
	});

	it('throws ProtocolError when no (|||PORT|) group is present', () => {
		expect(() => parseEpsv('229 Entering Extended Passive Mode')).toThrow(ProtocolError);
	});
});

describe('parsePasv', () => {
	it('parses host and computes the port from p1*256+p2', () => {
		expect(parsePasv('227 Entering Passive Mode (192,168,0,1,19,136)')).toEqual({
			host: '192.168.0.1',
			port: 19 * 256 + 136
		});
	});

	it('handles a zero low byte', () => {
		expect(parsePasv('227 (10,0,0,5,200,0)')).toEqual({ host: '10.0.0.5', port: 200 * 256 });
	});

	it('throws ProtocolError when no six-number group is present', () => {
		expect(() => parsePasv('227 Entering Passive Mode')).toThrow(ProtocolError);
	});
});

describe('parseListLine', () => {
	it('parses a regular file', () => {
		const e = parseListLine('-rw-r--r-- 1 me grp 1234 Jun 28 12:00 readme.txt');
		expect(e).toEqual({
			name: 'readme.txt',
			size: 1234,
			isDirectory: false,
			raw: '-rw-r--r-- 1 me grp 1234 Jun 28 12:00 readme.txt'
		});
	});

	it('parses a directory and flags isDirectory from the leading d', () => {
		const e = parseListLine('drwxr-xr-x 2 me grp 4096 Jun 28 12:00 pub');
		expect(e.name).toBe('pub');
		expect(e.isDirectory).toBe(true);
		expect(e.size).toBe(4096);
	});

	it('keeps names containing spaces', () => {
		const e = parseListLine('-rw-r--r-- 1 me grp 10 Jun 28 12:00 my file name.txt');
		expect(e.name).toBe('my file name.txt');
		expect(e.size).toBe(10);
	});

	it('parses a year-form date column', () => {
		const e = parseListLine('-rw-r--r-- 1 me grp 88 Jan  3  2020 old.log');
		expect(e.name).toBe('old.log');
		expect(e.size).toBe(88);
	});

	it('strips the -> target from a symlink name', () => {
		const e = parseListLine('lrwxrwxrwx 1 me grp 7 Jun 28 12:00 cur -> target');
		expect(e.name).toBe('cur');
		expect(e.isDirectory).toBe(false);
	});

	it('falls back to a best-effort name on an unparseable line', () => {
		const e = parseListLine('total 8');
		expect(e.name).toBe('8');
		expect(e.size).toBeUndefined();
		expect(e.isDirectory).toBe(false);
		expect(e.raw).toBe('total 8');
	});
});

const CONN = { hostname: 'ftp.test', username: 'me', password: 'secret' };

describe('ftp login', () => {
	it('reads the greeting, runs USER/PASS, switches to binary', async () => {
		const { socket, server } = mockConnection();
		const client = _sessionOverSocket(socket, CONN);

		const script = (async () => {
			await server.writeLine('220 Service ready');
			expect(await server.readLine()).toBe('USER me');
			await server.writeLine('331 need password');
			expect(await server.readLine()).toBe('PASS secret');
			await server.writeLine('230 logged in');
			expect(await server.readLine()).toBe('TYPE I');
			await server.writeLine('200 type set to I');
		})();
		const session = (await Promise.all([client, script]))[0];

		const closeScript = (async () => {
			expect(await server.readLine()).toBe('QUIT');
			await server.writeLine('221 bye');
		})();
		await Promise.all([session.close(), closeScript]);
	});

	it('defaults username to anonymous and password to empty', async () => {
		const { socket, server } = mockConnection();
		const client = _sessionOverSocket(socket, { hostname: 'ftp.test' });

		const script = (async () => {
			await server.writeLine('220 ready');
			expect(await server.readLine()).toBe('USER anonymous');
			await server.writeLine('331 send email as password');
			expect(await server.readLine()).toBe('PASS ');
			await server.writeLine('230 ok');
			expect(await server.readLine()).toBe('TYPE I');
			await server.writeLine('200 ok');
		})();
		await Promise.all([client, script]);
	});

	it('skips PASS when USER already returns 230', async () => {
		const { socket, server } = mockConnection();
		const client = _sessionOverSocket(socket, CONN);

		const script = (async () => {
			await server.writeLine('220 ready');
			expect(await server.readLine()).toBe('USER me');
			await server.writeLine('230 already logged in');
			expect(await server.readLine()).toBe('TYPE I');
			await server.writeLine('200 ok');
		})();
		await Promise.all([client, script]);
	});

	it('reads a multiline greeting before USER', async () => {
		const { socket, server } = mockConnection();
		const client = _sessionOverSocket(socket, CONN);

		const script = (async () => {
			await server.writeLine('220-Welcome to the test server');
			await server.writeLine('220-Please read the rules');
			await server.writeLine('220 Service ready');
			expect(await server.readLine()).toBe('USER me');
			await server.writeLine('331 ok');
			expect(await server.readLine()).toBe('PASS secret');
			await server.writeLine('230 ok');
			expect(await server.readLine()).toBe('TYPE I');
			await server.writeLine('200 ok');
		})();
		await Promise.all([client, script]);
	});

	it('maps 530 on PASS to AuthError', async () => {
		const { socket, server } = mockConnection();
		const client = _sessionOverSocket(socket, { ...CONN, password: 'wrong' });

		const script = (async () => {
			await server.writeLine('220 ready');
			expect(await server.readLine()).toBe('USER me');
			await server.writeLine('331 ok');
			expect(await server.readLine()).toBe('PASS wrong');
			await server.writeLine('530 Login incorrect');
		})();

		await expect(Promise.all([client, script])).rejects.toBeInstanceOf(AuthError);
	});

	it('maps an unexpected USER reply code to ProtocolError', async () => {
		const { socket, server } = mockConnection();
		const client = _sessionOverSocket(socket, CONN);

		const script = (async () => {
			await server.writeLine('220 ready');
			expect(await server.readLine()).toBe('USER me');
			await server.writeLine('500 Syntax error');
		})();

		await expect(Promise.all([client, script])).rejects.toBeInstanceOf(ProtocolError);
	});
});

// drives login then hands the ready session and live server end to the body
async function withSession(
	body: (
		session: Awaited<ReturnType<typeof _sessionOverSocket>>,
		server: MockServerEnd
	) => Promise<void>
): Promise<void> {
	const { socket, server } = mockConnection();
	const client = _sessionOverSocket(socket, CONN);
	const login = (async () => {
		await server.writeLine('220 ready');
		await server.readLine(); // USER
		await server.writeLine('331 ok');
		await server.readLine(); // PASS
		await server.writeLine('230 ok');
		await server.readLine(); // TYPE I
		await server.writeLine('200 ok');
	})();
	const session = (await Promise.all([client, login]))[0];
	await body(session, server);
}

describe('ftp simple commands', () => {
	it('pwd extracts the quoted path from a 257 reply', async () => {
		await withSession(async (session, server) => {
			const script = (async () => {
				expect(await server.readLine()).toBe('PWD');
				await server.writeLine('257 "/home/me" is the current directory');
			})();
			const [dir] = await Promise.all([session.pwd(), script]);
			expect(dir).toBe('/home/me');
		});
	});

	it('pwd un-doubles embedded quotes', async () => {
		await withSession(async (session, server) => {
			const script = (async () => {
				await server.readLine();
				await server.writeLine('257 "/a""b" created');
			})();
			const [dir] = await Promise.all([session.pwd(), script]);
			expect(dir).toBe('/a"b');
		});
	});

	it('cwd accepts a 250 reply', async () => {
		await withSession(async (session, server) => {
			const script = (async () => {
				expect(await server.readLine()).toBe('CWD /pub');
				await server.writeLine('250 directory changed');
			})();
			await Promise.all([session.cwd('/pub'), script]);
		});
	});

	it('cwd rejects with ProtocolError on 550', async () => {
		await withSession(async (session, server) => {
			const script = (async () => {
				expect(await server.readLine()).toBe('CWD /nope');
				await server.writeLine('550 No such directory');
			})();
			await expect(Promise.all([session.cwd('/nope'), script])).rejects.toBeInstanceOf(
				ProtocolError
			);
		});
	});

	it('size parses the numeric 213 reply', async () => {
		await withSession(async (session, server) => {
			const script = (async () => {
				expect(await server.readLine()).toBe('SIZE /pub/readme.txt');
				await server.writeLine('213 1234');
			})();
			const [n] = await Promise.all([session.size('/pub/readme.txt'), script]);
			expect(n).toBe(1234);
		});
	});

	it('delete accepts a 250 reply', async () => {
		await withSession(async (session, server) => {
			const script = (async () => {
				expect(await server.readLine()).toBe('DELE /tmp/old.txt');
				await server.writeLine('250 file deleted');
			})();
			await Promise.all([session.delete('/tmp/old.txt'), script]);
		});
	});

	it('mkdir accepts a 257 reply', async () => {
		await withSession(async (session, server) => {
			const script = (async () => {
				expect(await server.readLine()).toBe('MKD /incoming/2026');
				await server.writeLine('257 "/incoming/2026" created');
			})();
			await Promise.all([session.mkdir('/incoming/2026'), script]);
		});
	});

	it('rmdir accepts a 250 reply', async () => {
		await withSession(async (session, server) => {
			const script = (async () => {
				expect(await server.readLine()).toBe('RMD /incoming/2025');
				await server.writeLine('250 directory removed');
			})();
			await Promise.all([session.rmdir('/incoming/2025'), script]);
		});
	});

	it('rename sends RNFR then RNTO', async () => {
		await withSession(async (session, server) => {
			const script = (async () => {
				expect(await server.readLine()).toBe('RNFR /tmp/a.txt');
				await server.writeLine('350 ready for destination');
				expect(await server.readLine()).toBe('RNTO /tmp/b.txt');
				await server.writeLine('250 rename complete');
			})();
			await Promise.all([session.rename('/tmp/a.txt', '/tmp/b.txt'), script]);
		});
	});

	it('size throws ProtocolError on a non-numeric reply', async () => {
		await withSession(async (session, server) => {
			const script = (async () => {
				await server.readLine();
				await server.writeLine('213 not-a-number');
			})();
			await expect(Promise.all([session.size('/x'), script])).rejects.toBeInstanceOf(ProtocolError);
		});
	});
});

// scripts the passive-open handshake the way the real EPSV/PASV path expects
async function passiveOpen(server: MockServerEnd): Promise<void> {
	expect(await server.readLine()).toBe('EPSV');
	// reject EPSV so the client falls back to PASV (no real data socket to dial in the mock)
	await server.writeLine('500 not understood');
	expect(await server.readLine()).toBe('PASV');
	// 127.0.0.1 port 0; the data connect will fail but only after the commands we assert are sent
	await server.writeLine('227 Entering Passive Mode (127,0,0,1,0,0)');
}

describe('ftp TYPE / REST sequencing', () => {
	it('get issues TYPE A before RETR in ascii mode', async () => {
		await withSession(async (session, server) => {
			const script = (async () => {
				expect(await server.readLine()).toBe('TYPE A');
				await server.writeLine('200 type set to A');
				await passiveOpen(server);
				expect(await server.readLine()).toBe('RETR /a.txt');
			})();
			// the data dial to port 0 fails; we only care that the control sequence was correct
			await expect(
				Promise.all([session.get('/a.txt', { type: 'ascii' }), script])
			).rejects.toBeTruthy();
		});
	});

	it('does not re-issue TYPE I when already binary (the session default)', async () => {
		await withSession(async (session, server) => {
			const script = (async () => {
				// no TYPE command: binary is the negotiated default, so the first line is EPSV
				await passiveOpen(server);
				expect(await server.readLine()).toBe('RETR /b.bin');
			})();
			await expect(Promise.all([session.get('/b.bin'), script])).rejects.toBeTruthy();
		});
	});

	it('get issues REST <offset> after the data channel opens but before RETR', async () => {
		await withSession(async (session, server) => {
			const script = (async () => {
				await passiveOpen(server);
				expect(await server.readLine()).toBe('REST 1024');
				await server.writeLine('350 restarting at 1024');
				expect(await server.readLine()).toBe('RETR /big.bin');
			})();
			await expect(
				Promise.all([session.get('/big.bin', { offset: 1024 }), script])
			).rejects.toBeTruthy();
		});
	});

	it('put issues REST <offset> before STOR for an offset resume', async () => {
		await withSession(async (session, server) => {
			const script = (async () => {
				await passiveOpen(server);
				expect(await server.readLine()).toBe('REST 512');
				await server.writeLine('350 restarting at 512');
				expect(await server.readLine()).toBe('STOR /big.bin');
			})();
			await expect(
				Promise.all([session.put('/big.bin', new Uint8Array(4), { offset: 512 }), script])
			).rejects.toBeTruthy();
		});
	});

	it('put uses APPE (no REST) when append is set', async () => {
		await withSession(async (session, server) => {
			const script = (async () => {
				await passiveOpen(server);
				// no REST line; APPE is the next command after the passive open
				expect(await server.readLine()).toBe('APPE /big.bin');
			})();
			await expect(
				Promise.all([
					session.put('/big.bin', new Uint8Array(4), { append: true, offset: 999 }),
					script
				])
			).rejects.toBeTruthy();
		});
	});
});

describe('parseMdtm', () => {
	it('parses a 14-digit timestamp as UTC', () => {
		const d = parseMdtm('20260628120000');
		expect(d.toISOString()).toBe('2026-06-28T12:00:00.000Z');
	});

	it('parses a fractional-seconds suffix to milliseconds', () => {
		const d = parseMdtm('20260628120000.250');
		expect(d.toISOString()).toBe('2026-06-28T12:00:00.250Z');
	});

	it('tolerates surrounding whitespace', () => {
		const d = parseMdtm('  19991231235959  ');
		expect(d.toISOString()).toBe('1999-12-31T23:59:59.000Z');
	});

	it('throws ProtocolError on a non-timestamp reply', () => {
		expect(() => parseMdtm('not-a-time')).toThrow(ProtocolError);
	});
});

describe('ftp mtime', () => {
	it('sends MDTM and parses the 213 reply as a UTC Date', async () => {
		await withSession(async (session, server) => {
			const script = (async () => {
				expect(await server.readLine()).toBe('MDTM /pub/readme.txt');
				await server.writeLine('213 20260628120000');
			})();
			const [when] = await Promise.all([session.mtime('/pub/readme.txt'), script]);
			expect(when.toISOString()).toBe('2026-06-28T12:00:00.000Z');
		});
	});

	it('maps a 550 MDTM failure to ProtocolError', async () => {
		await withSession(async (session, server) => {
			const script = (async () => {
				expect(await server.readLine()).toBe('MDTM /nope');
				await server.writeLine('550 No such file');
			})();
			await expect(Promise.all([session.mtime('/nope'), script])).rejects.toBeInstanceOf(
				ProtocolError
			);
		});
	});
});

describe('ftp exists', () => {
	it('maps a 213 SIZE reply to true', async () => {
		await withSession(async (session, server) => {
			const script = (async () => {
				expect(await server.readLine()).toBe('SIZE /pub/readme.txt');
				await server.writeLine('213 1234');
			})();
			const [ok] = await Promise.all([session.exists('/pub/readme.txt'), script]);
			expect(ok).toBe(true);
		});
	});

	it('maps a 550 SIZE reply to false', async () => {
		await withSession(async (session, server) => {
			const script = (async () => {
				expect(await server.readLine()).toBe('SIZE /missing.txt');
				await server.writeLine('550 Not found');
			})();
			const [ok] = await Promise.all([session.exists('/missing.txt'), script]);
			expect(ok).toBe(false);
		});
	});
});

describe('ftp ensureDir', () => {
	it('issues MKD per cumulative absolute segment and swallows 550', async () => {
		await withSession(async (session, server) => {
			const script = (async () => {
				expect(await server.readLine()).toBe('MKD /incoming');
				await server.writeLine('550 already exists'); // swallowed
				expect(await server.readLine()).toBe('MKD /incoming/2026');
				await server.writeLine('257 "/incoming/2026" created');
				expect(await server.readLine()).toBe('MKD /incoming/2026/reports');
				await server.writeLine('257 "/incoming/2026/reports" created');
			})();
			await Promise.all([session.ensureDir('/incoming/2026/reports'), script]);
		});
	});

	it('builds relative paths under the working directory', async () => {
		await withSession(async (session, server) => {
			const script = (async () => {
				expect(await server.readLine()).toBe('MKD ./a');
				await server.writeLine('257 "/cwd/a" created');
				expect(await server.readLine()).toBe('MKD ./a/b');
				await server.writeLine('257 "/cwd/a/b" created');
			})();
			await Promise.all([session.ensureDir('a/b'), script]);
		});
	});

	it('rejects with ProtocolError when a segment fails for a non-550 reason', async () => {
		await withSession(async (session, server) => {
			const script = (async () => {
				expect(await server.readLine()).toBe('MKD /x');
				await server.writeLine('500 Syntax error');
			})();
			await expect(Promise.all([session.ensureDir('/x'), script])).rejects.toBeInstanceOf(
				ProtocolError
			);
		});
	});
});

describe('ftp text/json round-trips', () => {
	// these stub get/put on the live session instance so the encode/decode logic is exercised
	// without a data connection (unit runs without a live passive data server)
	it('putText encodes UTF-8 and forwards options to put', async () => {
		await withSession(async (session) => {
			let captured: { path: string; data: Uint8Array; opts?: unknown } | undefined;
			session.put = async (path, data, opts) => {
				captured = {
					path,
					data: typeof data === 'string' ? new TextEncoder().encode(data) : data,
					opts
				};
			};
			await session.putText('/note.txt', 'hello world\n', { type: 'ascii' });
			expect(captured!.path).toBe('/note.txt');
			expect(new TextDecoder().decode(captured!.data)).toBe('hello world\n');
			expect(captured!.opts).toEqual({ type: 'ascii' });
		});
	});

	it('getText decodes the bytes get returns as UTF-8', async () => {
		await withSession(async (session) => {
			session.get = async () => new TextEncoder().encode('on the wire');
			expect(await session.getText('/note.txt')).toBe('on the wire');
		});
	});

	it('getText/putText round-trip through a fake store', async () => {
		await withSession(async (session) => {
			let stored: Uint8Array = new Uint8Array();
			session.put = async (_path, data) => {
				stored = typeof data === 'string' ? new TextEncoder().encode(data) : data;
			};
			session.get = async () => stored;
			await session.putText('/note.txt', 'utf-8 text: cafe');
			expect(await session.getText('/note.txt')).toBe('utf-8 text: cafe');
		});
	});

	it('putJson serializes (honoring space) and getJson parses it back', async () => {
		await withSession(async (session) => {
			let stored: Uint8Array = new Uint8Array();
			session.put = async (_path, data) => {
				stored = typeof data === 'string' ? new TextEncoder().encode(data) : data;
			};
			session.get = async () => stored;
			const value = { name: 'edge', nested: { n: 1 } };
			await session.putJson('/config.json', value, { space: 2 });
			// space:2 must produce indented JSON
			expect(new TextDecoder().decode(stored)).toBe(JSON.stringify(value, null, 2));
			expect(await session.getJson<typeof value>('/config.json')).toEqual(value);
		});
	});

	it('getJson surfaces a SyntaxError on invalid JSON', async () => {
		await withSession(async (session) => {
			session.get = async () => new TextEncoder().encode('{ not json');
			await expect(session.getJson('/bad.json')).rejects.toBeInstanceOf(SyntaxError);
		});
	});
});

describe('ftp removeAll', () => {
	it('rejects the server root', async () => {
		await withSession(async (session) => {
			await expect(session.removeAll('/')).rejects.toBeInstanceOf(ProtocolError);
		});
	});

	it('rejects an empty path', async () => {
		await withSession(async (session) => {
			await expect(session.removeAll('   ')).rejects.toBeInstanceOf(ProtocolError);
		});
	});

	it('walks a small tree depth-first: files via DELE, dirs via RMD', async () => {
		// stub list so removeAll walks a fixed tree without needing a data connection:
		//   /top
		//     a.txt        (file)
		//     sub/         (dir)
		//       b.txt      (file)
		await withSession(async (session) => {
			const trees: Record<string, { name: string; isDirectory: boolean }[]> = {
				'/top': [
					{ name: 'a.txt', isDirectory: false },
					{ name: 'sub', isDirectory: true }
				],
				'/top/sub': [{ name: 'b.txt', isDirectory: false }]
			};
			session.list = async (path?: string) =>
				(trees[path!] ?? []).map((e) => ({ ...e, raw: e.name }));

			const deletes: string[] = [];
			const rmdirs: string[] = [];
			session.delete = async (p: string) => {
				deletes.push(p);
			};
			session.rmdir = async (p: string) => {
				rmdirs.push(p);
			};

			await session.removeAll('/top');

			// a.txt then recurse into sub: b.txt deleted, sub removed, finally top removed
			expect(deletes).toEqual(['/top/a.txt', '/top/sub/b.txt']);
			expect(rmdirs).toEqual(['/top/sub', '/top']);
		});
	});

	it('skips . and .. listing entries', async () => {
		await withSession(async (session) => {
			session.list = async () =>
				[
					{ name: '.', isDirectory: true },
					{ name: '..', isDirectory: true },
					{ name: 'keep.txt', isDirectory: false }
				].map((e) => ({ ...e, raw: e.name }));
			const deletes: string[] = [];
			session.delete = async (p: string) => {
				deletes.push(p);
			};
			session.rmdir = async () => {};
			await session.removeAll('/dir');
			expect(deletes).toEqual(['/dir/keep.txt']);
		});
	});
});

describe('ftp active mode', () => {
	async function activeSession(
		active: { address: string; port: number; listener: FtpActivePort },
		body: (
			session: Awaited<ReturnType<typeof _sessionOverSocket>>,
			server: MockServerEnd
		) => Promise<void>
	) {
		const { socket, server } = mockConnection();
		const client = _sessionOverSocket(socket, { ...CONN, active, timeoutMs: 2000 });
		const login = (async () => {
			await server.writeLine('220 ready');
			await server.readLine();
			await server.writeLine('331 ok');
			await server.readLine();
			await server.writeLine('230 ok');
			await server.readLine();
			await server.writeLine('200 ok');
		})();
		const session = (await Promise.all([client, login]))[0];
		await body(session, server);
	}

	it('announces the port with PORT, takes the server connection and lists over it', async () => {
		const listener = new FtpActivePort();
		await activeSession(
			{ address: '203.0.113.7', port: 2101, listener },
			async (session, server) => {
				const data = fakeInbound('tcp', '203.0.113.7:2101');
				const script = (async () => {
					expect(await server.readLine()).toBe('PORT 203,0,113,7,8,53');
					await server.writeLine('200 PORT ok');
					expect(await server.readLine()).toBe('LIST');
					// the server dials back before it answers 150
					const held = listener.accept(data.socket, flowFor('203.0.113.9:4000'));
					data.push(new TextEncoder().encode('-rw-r--r-- 1 u g 5 Jan 01 00:00 a.txt\r\n'));
					data.end();
					await server.writeLine('150 here it comes');
					await server.writeLine('226 done');
					return held;
				})();
				const [entries, held] = await Promise.all([session.list(), script]);
				expect(entries.map((e) => e.name)).toEqual(['a.txt']);
				// the handler returned once the session closed the data connection
				await held;
				expect(data.closes).toBe(1);
			}
		);
	});

	it('uploads over the accepted connection and half-closes it', async () => {
		const listener = new FtpActivePort();
		await activeSession(
			{ address: '203.0.113.7', port: 2101, listener },
			async (session, server) => {
				const data = fakeInbound('tcp', '203.0.113.7:2101');
				const script = (async () => {
					expect(await server.readLine()).toBe('PORT 203,0,113,7,8,53');
					await server.writeLine('200 ok');
					expect(await server.readLine()).toBe('STOR up.txt');
					const held = listener.accept(data.socket, flowFor('203.0.113.9:4000'));
					await server.writeLine('150 ok');
					await new Promise((r) => setTimeout(r, 10));
					await server.writeLine('226 stored');
					return held;
				})();
				const [, held] = await Promise.all([session.put('up.txt', 'hello'), script]);
				await held;
				expect(data.written.map((c) => new TextDecoder().decode(c))).toEqual(['hello']);
			}
		);
	});

	it('announces an IPv6 address with EPRT', async () => {
		const listener = new FtpActivePort();
		await activeSession(
			{ address: '2001:db8::7', port: 2101, listener },
			async (session, server) => {
				const script = (async () => {
					expect(await server.readLine()).toBe('EPRT |2|2001:db8::7|2101|');
					await server.writeLine('500 no');
				})();
				await expect(session.list()).rejects.toBeInstanceOf(ProtocolError);
				await script;
			}
		);
	});

	it('fails with a ProtocolError when the server refuses PORT, and frees the listener', async () => {
		const listener = new FtpActivePort();
		await activeSession(
			{ address: '203.0.113.7', port: 2101, listener },
			async (session, server) => {
				const script = (async () => {
					await server.readLine();
					await server.writeLine('502 not implemented');
				})();
				await expect(session.nameList()).rejects.toBeInstanceOf(ProtocolError);
				await script;
			}
		);
		const stray = fakeInbound('tcp', '203.0.113.7:2101');
		await listener.accept(stray.socket, flowFor('203.0.113.9:4000'));
		expect(stray.closes).toBe(1);
	});

	it('times out when the server never connects', async () => {
		const listener = new FtpActivePort();
		await activeSession(
			{ address: '203.0.113.7', port: 2101, listener },
			async (session, server) => {
				const script = (async () => {
					await server.readLine();
					await server.writeLine('200 ok');
					await server.readLine();
					await server.writeLine('150 ok');
				})();
				await expect(session.list()).rejects.toBeInstanceOf(TimeoutError);
				await script;
			}
		);
	}, 10000);
});

describe('ftp active mode used across requests', () => {
	const runtimeMessage =
		'Cannot perform I/O on behalf of a different request. I/O objects (such as streams, request/response bodies, and others) created in the context of one request handler cannot be accessed from a different request.';

	// a data socket whose streams refuse like workerd's do outside the request that made them
	function crossRequestSocket() {
		const refuse = () => {
			throw new Error(runtimeMessage);
		};
		const data = fakeInbound('tcp', '203.0.113.7:2101');
		const socket = data.socket as {
			readable: ReadableStream<Uint8Array>;
			writable: WritableStream<Uint8Array>;
		};
		socket.readable = new ReadableStream({ pull: refuse });
		socket.writable = new WritableStream({ write: refuse, close: refuse });
		return data;
	}

	async function transfer(run: (session: FtpSession) => Promise<unknown>, command: string) {
		const listener = new FtpActivePort();
		const { socket, server } = mockConnection();
		const login = (async () => {
			await server.writeLine('220 ready');
			await server.readLine();
			await server.writeLine('331 ok');
			await server.readLine();
			await server.writeLine('230 ok');
			await server.readLine();
			await server.writeLine('200 ok');
		})();
		const [session] = await Promise.all([
			_sessionOverSocket(socket, {
				...CONN,
				active: { address: '203.0.113.7', port: 2101, listener },
				timeoutMs: 2000
			}),
			login
		]);
		const data = crossRequestSocket();
		const script = (async () => {
			await server.readLine();
			await server.writeLine('200 ok');
			expect(await server.readLine()).toBe(command);
			void listener.accept(data.socket, flowFor('203.0.113.9:4000'));
			await server.writeLine('150 ok');
		})();
		const [result] = await Promise.allSettled([run(session), script]);
		return result;
	}

	it('raises FtpActiveContextError, not the runtime message, when a download reads the socket', async () => {
		const result = await transfer((s) => s.list(), 'LIST');
		expect(result.status).toBe('rejected');
		const err = (result as PromiseRejectedResult).reason;
		expect(err).toBeInstanceOf(FtpActiveContextError);
		expect(err).toBeInstanceOf(ConnectionError);
		expect(err.message).not.toMatch(/different request/);
		expect(err.message).toMatch(/Durable Object/);
		expect(err.cause.message).toBe(runtimeMessage);
	});

	it('raises FtpActiveContextError when an upload writes the socket', async () => {
		const result = await transfer((s) => s.put('up.txt', 'hello'), 'STOR up.txt');
		expect(result.status).toBe('rejected');
		expect((result as PromiseRejectedResult).reason).toBeInstanceOf(FtpActiveContextError);
	});

	it('leaves other socket errors as they are', () => {
		const other = new Error('connection reset');
		expect(_asActiveError(other)).toBe(other);
		expect(_asActiveError('text')).toBe('text');
	});
});

describe('FtpActivePort', () => {
	it('closes a connection that arrives with no transfer waiting', async () => {
		const port = new FtpActivePort();
		const stray = fakeInbound('tcp', '1.1.1.1:1');
		await port.accept(stray.socket, flowFor('203.0.113.9:4000'));
		expect(stray.closes).toBe(1);
	});

	it('closes a peer that allowFrom rejects and keeps waiting for the right one', async () => {
		const port = new FtpActivePort({ allowFrom: (a) => a.startsWith('203.0.113.9:') });
		const pending = port.expect(1000);
		const intruder = fakeInbound('tcp', '1.1.1.1:1');
		await port.accept(intruder.socket, flowFor('198.51.100.1:4000'));
		expect(intruder.closes).toBe(1);
		const right = fakeInbound('tcp', '1.1.1.1:1');
		const held = port.accept(right.socket, flowFor('203.0.113.9:4000'));
		const got = await pending.accepted;
		expect(got.socket).toBe(right.socket);
		got.release();
		await held;
	});

	it('cancel stops waiting, so a later connection is closed', async () => {
		const port = new FtpActivePort();
		port.expect(1000).cancel();
		const late = fakeInbound('tcp', '1.1.1.1:1');
		await port.accept(late.socket, flowFor('203.0.113.9:4000'));
		expect(late.closes).toBe(1);
	});

	it('rejects with TimeoutError when nothing connects', async () => {
		const port = new FtpActivePort();
		await expect(port.expect(10).accepted).rejects.toBeInstanceOf(TimeoutError);
	});
});

function flowFor(remoteAddress: string): FlowInfo {
	return { protocol: 'tcp', port: 2101, localAddress: '203.0.113.7:2101', remoteAddress };
}

async function drainText(stream: ReadableStream<Uint8Array>): Promise<string> {
	const reader = stream.getReader();
	const parts: string[] = [];
	const decoder = new TextDecoder();
	for (let r = await reader.read(); !r.done; r = await reader.read()) {
		parts.push(decoder.decode(r.value, { stream: true }));
	}
	return parts.join('');
}

describe('memoryFileSystem', () => {
	const text = drainText;
	const body = (s: string) =>
		new ReadableStream<Uint8Array>({
			start(ctl) {
				ctl.enqueue(new TextEncoder().encode(s));
				ctl.close();
			}
		});

	it('seeds files with their parent directories and lists one level', async () => {
		const fs = memoryFileSystem({ '/a/b/c.txt': 'hi', '/top.bin': Uint8Array.of(1, 2, 3) });
		expect((await fs.list('/')).map((e) => e.name).sort()).toEqual(['a', 'top.bin']);
		expect((await fs.list('/a')).map((e) => [e.name, e.type])).toEqual([['b', 'dir']]);
		expect(await fs.stat('/top.bin')).toMatchObject({ type: 'file', size: 3 });
		expect(await fs.stat('/missing')).toBeNull();
		await expect(fs.list('/top.bin')).rejects.toThrow(/no such directory/);
		expect(await text(await fs.read('/a/b/c.txt'))).toBe('hi');
		await expect(fs.read('/a')).rejects.toThrow(/no such file/);
	});

	it('writes, appends, deletes and refuses a write through a missing parent or onto a directory', async () => {
		const fs = memoryFileSystem();
		await fs.write('/f', body('one'), false);
		await fs.write('/f', body('two'), true);
		expect(await text(await fs.read('/f'))).toBe('onetwo');
		await fs.write('/f', body('new'), false);
		expect(await text(await fs.read('/f'))).toBe('new');
		await fs.write('/g', body('appended to nothing'), true);
		expect((await fs.stat('/g'))?.size).toBe(19);
		await expect(fs.write('/nodir/f', body('x'), false)).rejects.toThrow();
		await fs.mkdir('/d');
		await expect(fs.write('/d', body('x'), false)).rejects.toThrow(/directory/);
		await fs.delete('/f');
		expect(await fs.stat('/f')).toBeNull();
		await expect(fs.delete('/f')).rejects.toThrow();
		await expect(fs.delete('/d')).rejects.toThrow();
	});

	it('makes and removes directories and renames a tree', async () => {
		const fs = memoryFileSystem({ '/a/x.txt': 'x', '/a/sub/y.txt': 'y' });
		await expect(fs.mkdir('/a')).rejects.toThrow(/exists/);
		await expect(fs.mkdir('/no/parent')).rejects.toThrow();
		await expect(fs.rmdir('/a')).rejects.toThrow(/not empty/);
		await expect(fs.rmdir('/')).rejects.toThrow(/not empty/);
		await fs.rename('/a', '/b');
		expect(await fs.stat('/a')).toBeNull();
		expect(await text(await fs.read('/b/sub/y.txt'))).toBe('y');
		await expect(fs.rename('/b', '/b/inside')).rejects.toThrow(/itself/);
		await expect(fs.rename('/missing', '/z')).rejects.toThrow();
		await expect(fs.rename('/', '/z')).rejects.toThrow();
		await expect(fs.rename('/b/x.txt', '/nodir/x.txt')).rejects.toThrow();
		await fs.mkdir('/empty');
		await fs.rmdir('/empty');
		expect(await fs.stat('/empty')).toBeNull();
	});
});

describe('ftpServer', () => {
	const enc = (s: string) => new TextEncoder().encode(s);
	const dec = (b: Uint8Array) => new TextDecoder().decode(b);
	const tick = () => new Promise((r) => setTimeout(r, 0));
	async function until(ok: () => boolean) {
		for (let i = 0; i < 500 && !ok(); i++) await tick();
		if (!ok()) throw new Error('condition not met');
	}
	const pair = () => {
		const ab = new TransformStream<Uint8Array, Uint8Array>();
		const ba = new TransformStream<Uint8Array, Uint8Array>();
		return {
			a: { readable: ba.readable, writable: ab.writable },
			b: { readable: ab.readable, writable: ba.writable }
		};
	};
	const readAll = drainText;

	// a control connection against the server, with the data dials captured
	async function start(
		over: Partial<Parameters<typeof _ftpServerWith>[0]> = {},
		cfg: { remote?: string | null; failDial?: boolean } = {}
	) {
		const dials: { address: unknown; peer: ReturnType<typeof pair>['b']; closed: () => number }[] =
			[];
		const load = async (): Promise<SocketsModule> => ({
			connect: (address) => {
				if (cfg.failDial) throw new Error('refused');
				const p = pair();
				let closed = 0;
				dials.push({ address, peer: p.b, closed: () => closed });
				return {
					...p.a,
					opened: Promise.resolve({}),
					closed: new Promise<void>(() => {}),
					close: async () => void closed++
				} as unknown as RuntimeSocket;
			}
		});
		const fs = memoryFileSystem({ '/pub/readme.txt': 'hello ftp', '/top.txt': 'top' });
		const remote = cfg.remote === null ? '' : (cfg.remote ?? '198.51.100.7:40000');
		const f = fakeInbound('tcp', '192.0.2.1:2121', remote);
		const opts = {
			authenticate: (u: string, p: string) => u === 'ops' && p === 'pw',
			filesystem: fs,
			...over
		};
		const run = Promise.resolve(
			_ftpServerWith(opts, load)(
				f.socket,
				{ protocol: 'tcp', port: 2121, localAddress: '192.0.2.1:2121', remoteAddress: remote },
				undefined,
				undefined
			)
		);
		const outcome = run.then(
			() => undefined,
			(e: unknown) => e
		);
		let seen = 0;
		const next = async () => {
			await until(() => f.written.length > seen);
			return dec(f.written[seen++]!);
		};
		const send = async (line: string) => {
			f.push(enc(`${line}\r\n`));
			return next();
		};
		const login = async () => {
			await send('USER ops');
			return send('PASS pw');
		};
		return { f, fs, dials, run, outcome, next, send, login };
	}

	it('greets, logs in and says goodbye', async () => {
		const s = await start();
		expect(await s.next()).toBe('220 edgeport FTP server ready\r\n');
		expect(await s.send('USER ops')).toBe('331 Password required\r\n');
		expect(await s.send('PASS pw')).toBe('230 Logged in\r\n');
		expect(await s.send('QUIT')).toBe('221 Goodbye\r\n');
		await s.run;
		expect(s.f.closes).toBe(1);
	});

	it('uses the configured banner and a login function that picks the file system', async () => {
		const seen: unknown[] = [];
		const s = await start({
			banner: 'hello',
			filesystem: async (user, flow) => {
				seen.push(user, flow.port);
				return memoryFileSystem({ '/mine': 'x' });
			}
		});
		expect(await s.next()).toBe('220 hello\r\n');
		await s.login();
		expect(seen).toEqual(['ops', 2121]);
		expect(await s.send('SIZE mine')).toBe('213 1\r\n');
	});

	it('rejects a wrong password, a PASS with no USER and commands before login', async () => {
		const s = await start();
		await s.next();
		expect(await s.send('PASS pw')).toBe('503 Send USER first\r\n');
		expect(await s.send('PWD')).toMatch(/^530 /);
		await s.send('USER ops');
		expect(await s.send('PASS nope')).toBe('530 Login incorrect\r\n');
		expect(await s.send('LIST')).toMatch(/^530 /);
		await s.send('USER ops');
		expect(await s.send('PASS pw')).toBe('230 Logged in\r\n');
		expect(await s.send('USER other')).toMatch(/^331/);
		expect(await s.send('PWD')).toMatch(/^530 /);
	});

	it('hangs up after five failed logins', async () => {
		const s = await start();
		await s.next();
		for (let i = 0; i < 4; i++) {
			await s.send('USER ops');
			expect(await s.send('PASS bad')).toBe('530 Login incorrect\r\n');
		}
		await s.send('USER ops');
		s.f.push(enc('PASS bad\r\n'));
		expect(await s.next()).toBe('530 Login incorrect\r\n');
		expect(await s.next()).toBe('421 Too many failed logins\r\n');
		await s.run;
	});

	it('answers the simple commands and refuses TLS, passive mode and the unknown', async () => {
		const s = await start();
		await s.next();
		expect(await s.send('NOOP')).toMatch(/^200/);
		expect(await s.send('SYST')).toBe('215 UNIX Type: L8\r\n');
		expect(await s.send('feat')).toBe('211-Features:\r\n UTF8\r\n SIZE\r\n MDTM\r\n211 End\r\n');
		expect(await s.send('OPTS UTF8 ON')).toMatch(/^200/);
		expect(await s.send('OPTS MLST type')).toMatch(/^501/);
		for (const c of ['AUTH TLS', 'PBSZ 0', 'PROT P']) expect(await s.send(c)).toMatch(/^534/);
		await s.login();
		for (const c of ['PASV', 'EPSV']) expect(await s.send(c)).toMatch(/^502 Passive/);
		expect(await s.send('SITE CHMOD 777 x')).toBe('502 Command not implemented\r\n');
		for (const [c, ok] of [
			['TYPE I', true],
			['TYPE A', true],
			['TYPE A N', true],
			['TYPE L 8', true],
			['TYPE E', false],
			['MODE S', true],
			['MODE B', false],
			['STRU F', true],
			['STRU R', false]
		] as const) {
			expect(await s.send(c)).toMatch(ok ? /^200/ : /^504/);
		}
	});

	it('walks directories and quotes a path that holds a quote', async () => {
		const s = await start();
		await s.next();
		await s.login();
		expect(await s.send('PWD')).toBe('257 "/" is the current directory\r\n');
		expect(await s.send('CWD pub')).toMatch(/^250/);
		expect(await s.send('PWD')).toMatch(/^257 "\/pub"/);
		expect(await s.send('CWD readme.txt')).toMatch(/^550/);
		expect(await s.send('CWD /nowhere')).toMatch(/^550/);
		expect(await s.send('CDUP')).toMatch(/^250/);
		expect(await s.send('CWD ../../..')).toMatch(/^250/);
		expect(await s.send('MKD a"b')).toBe('257 "/a""b" created\r\n');
		expect(await s.send('CWD /a"b')).toMatch(/^250/);
		expect(await s.send('PWD')).toBe('257 "/a""b" is the current directory\r\n');
	});

	it('takes PORT and EPRT only for the client itself on a port of 1024 or more', async () => {
		const s = await start();
		await s.next();
		await s.login();
		expect(await s.send('PORT 198,51,100,7,156,64')).toMatch(/^200 PORT/);
		expect(await s.send('EPRT |1|198.51.100.7|40000|')).toMatch(/^200 EPRT/);
		expect(await s.send('PORT 198,51,100,8,156,64')).toMatch(/^501 The data address/);
		expect(await s.send('PORT 198,51,100,7,0,80')).toMatch(/^501 The data address/);
		expect(await s.send('EPRT |2|2001:db8::1|40000|')).toMatch(/^501 The data address/);
		for (const bad of [
			'PORT 1,2,3',
			'PORT 1,2,3,4,5,300',
			'PORT 300,2,3,4,5,6',
			'PORT 1,2,3,4,0,0',
			'EPRT |3|1.2.3.4|5000|',
			'EPRT |1|1.2.3.4|99999|',
			'EPRT |1|not-an-ip|5000|',
			'EPRT garbage',
			'EPRT'
		]) {
			expect(await s.send(bad)).toMatch(/^501 Bad address/);
		}
	});

	it('takes a third-party data address only when allowed, and an IPv4-mapped peer as its IPv4 form', async () => {
		const open = await start({ allowThirdPartyData: true });
		await open.next();
		await open.login();
		expect(await open.send('PORT 192,0,2,99,0,80')).toMatch(/^200/);
		const mapped = await start({}, { remote: '[::ffff:198.51.100.7]:40000' });
		await mapped.next();
		await mapped.login();
		expect(await mapped.send('PORT 198,51,100,7,156,64')).toMatch(/^200/);
		const v6 = await start({}, { remote: '[2001:db8::1]:40000' });
		await v6.next();
		await v6.login();
		expect(await v6.send('EPRT |2|2001:db8::1|40000|')).toMatch(/^200/);
		const unknown = await start({}, { remote: null });
		await unknown.next();
		await unknown.login();
		expect(await unknown.send('PORT 198,51,100,7,156,64')).toMatch(/^501/);
	});

	it('sends a LIST in ls -l form over a dialed data connection, then 226', async () => {
		const s = await start();
		await s.next();
		await s.login();
		await s.send('PORT 198,51,100,7,156,64');
		s.f.push(enc('LIST -la\r\n'));
		expect(await s.next()).toMatch(/^150/);
		await until(() => s.dials.length === 1);
		expect(s.dials[0]!.address).toEqual({ hostname: '198.51.100.7', port: 40000 });
		const listing = await readAll(s.dials[0]!.peer.readable);
		expect(listing).toMatch(/^drwxr-xr-x 1 ftp ftp +0 [A-Z][a-z]{2} [ \d]\d [\d: ]{5} pub\r\n/);
		expect(listing).toMatch(/-rw-r--r-- 1 ftp ftp +3 [A-Z][a-z]{2} [ \d]\d [\d:]{5} top.txt\r\n/);
		expect(await s.next()).toMatch(/^226/);
		expect(s.dials[0]!.closed()).toBe(1);
	});

	it('lists a path, a file and names only, and refuses a missing path or a missing PORT', async () => {
		const s = await start();
		await s.next();
		await s.login();
		expect(await s.send('LIST')).toMatch(/^425 Use PORT/);
		await s.send('EPRT |1|198.51.100.7|40001|');
		s.f.push(enc('NLST pub\r\n'));
		expect(await s.next()).toMatch(/^150/);
		await until(() => s.dials.length === 1);
		expect(await readAll(s.dials[0]!.peer.readable)).toBe('readme.txt\r\n');
		expect(await s.next()).toMatch(/^226/);
		s.f.push(enc('LIST pub/readme.txt\r\n'));
		expect(await s.next()).toMatch(/^150/);
		await until(() => s.dials.length === 2);
		expect(await readAll(s.dials[1]!.peer.readable)).toContain('readme.txt');
		await s.next();
		expect(await s.send('LIST /nowhere')).toMatch(/^550/);
	});

	it('downloads a file with RETR and refuses a missing file', async () => {
		const s = await start();
		await s.next();
		await s.login();
		expect(await s.send('RETR /pub/readme.txt')).toMatch(/^425/);
		await s.send('PORT 198,51,100,7,156,64');
		expect(await s.send('RETR /pub')).toMatch(/^550/);
		s.f.push(enc('RETR /pub/readme.txt\r\n'));
		expect(await s.next()).toMatch(/^150/);
		await until(() => s.dials.length === 1);
		expect(await readAll(s.dials[0]!.peer.readable)).toBe('hello ftp');
		expect(await s.next()).toMatch(/^226/);
	});

	it('uploads with STOR, extends with APPE and reads the sizes and times back', async () => {
		const s = await start();
		await s.next();
		await s.login();
		await s.send('PORT 198,51,100,7,156,64');
		for (const [i, verb] of ['STOR', 'APPE'].entries()) {
			s.f.push(enc(`${verb} /up.txt\r\n`));
			expect(await s.next()).toMatch(/^150/);
			await until(() => s.dials.length === i + 1);
			const w = s.dials[i]!.peer.writable.getWriter();
			await w.write(enc(i === 0 ? 'abc' : 'def'));
			await w.close();
			expect(await s.next()).toMatch(/^226/);
		}
		expect(await s.send('SIZE up.txt')).toBe('213 6\r\n');
		expect(await s.send('MDTM up.txt')).toMatch(/^213 \d{14}\r\n$/);
		expect(await s.send('SIZE pub')).toMatch(/^550/);
		expect(await s.send('MDTM missing')).toMatch(/^550/);
	});

	it('answers 425 when the data dial fails and 426 when a transfer breaks', async () => {
		const down = await start({}, { failDial: true });
		await down.next();
		await down.login();
		await down.send('PORT 198,51,100,7,156,64');
		down.f.push(enc('LIST\r\n'));
		expect(await down.next()).toMatch(/^150/);
		expect(await down.next()).toMatch(/^425 Can't open/);

		const s = await start();
		await s.next();
		await s.login();
		await s.send('PORT 198,51,100,7,156,64');
		s.f.push(enc('STOR /no/such/dir/f\r\n'));
		expect(await s.next()).toMatch(/^150/);
		await until(() => s.dials.length === 1);
		expect(await s.next()).toMatch(/^426/);
		expect(s.dials[0]!.closed()).toBe(1);
	});

	it('manages files and directories, and answers 550 when the store refuses', async () => {
		const s = await start();
		await s.next();
		await s.login();
		expect(await s.send('MKD d')).toMatch(/^257 "\/d" created/);
		expect(await s.send('MKD d')).toMatch(/^550/);
		expect(await s.send('RNFR top.txt')).toMatch(/^350/);
		expect(await s.send('RNTO d/moved.txt')).toMatch(/^250/);
		expect(await s.send('RNTO d/again.txt')).toMatch(/^503/);
		expect(await s.send('RNFR nothing')).toMatch(/^550/);
		expect(await s.send('DELE d/moved.txt')).toMatch(/^250/);
		expect(await s.send('DELE d/moved.txt')).toMatch(/^550/);
		expect(await s.send('RMD d')).toMatch(/^250/);
		expect(await s.send('RMD d')).toMatch(/^550/);
	});

	it('hangs up on an idle client, a too-long line and a client over its connection budget', async () => {
		const idle = await start({ idleTimeoutMs: 20 });
		await idle.next();
		// workerd's clock moves only across a real wait, not across zero-delay ticks
		await new Promise((r) => setTimeout(r, 60));
		expect(await idle.next()).toBe('421 Idle timeout\r\n');
		await idle.run;

		const long = await start();
		await long.next();
		long.f.push(new Uint8Array(5000).fill(0x41));
		expect(await long.next()).toMatch(/^500/);
		await long.run;

		const limiter = new PeerLimiter({ limit: 1, windowMs: 60_000 });
		await start({ limiter });
		const second = await start({ limiter });
		expect(await second.next()).toMatch(/^421 Too many/);
		await second.run;
	});

	it('rejects the invocation when the file system factory itself fails', async () => {
		const s = await start({
			filesystem: () => {
				throw new Error('store unavailable');
			}
		});
		await s.next();
		await s.send('USER ops');
		s.f.push(enc('PASS pw\r\n'));
		expect(String(await s.outcome)).toMatch(/store unavailable/);
	});

	it('ends when the client closes the control connection, and builds from the public factory', async () => {
		const s = await start();
		await s.next();
		s.f.end();
		await s.run;
		expect(typeof ftpServer({ authenticate: () => true, filesystem: memoryFileSystem() })).toBe(
			'function'
		);
	});
});
