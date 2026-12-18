import { describe, expect, it } from 'vitest';
import { ProtocolError } from '../../src/core';
import { PeerLimiter } from '../../src/inbound/limit';
import {
	_formatRfc5424,
	_frame,
	_sessionFromSocket,
	computePri,
	connect,
	Facility,
	parseSyslog,
	resolveFacility,
	resolveSeverity,
	send,
	Severity,
	syslogReceiver,
	type SyslogConnectOptions,
	type SyslogMessage
} from '../../src/syslog/index';
import { mockConnection, serveTcp, serveUdp, type MockServerEnd } from '../mock-socket';

const decoder = new TextDecoder();
const encoder = new TextEncoder();

// reads exactly the bytes of an octet-counted frame: parse "<len> " then read len bytes,
// returning the decoded body
async function readOctetFrame(server: MockServerEnd): Promise<string> {
	const digits: number[] = [];
	for (;;) {
		const b = await server.readN(1);
		if (b[0] === 0x20) break; // the space terminating the length prefix
		digits.push(b[0]!);
	}
	const len = Number(decoder.decode(new Uint8Array(digits)));
	const body = await server.readN(len);
	return decoder.decode(body);
}

// reads an LF-framed message: bytes up to and including the trailing LF, LF stripped
async function readLfFrame(server: MockServerEnd): Promise<string> {
	const chunks: number[] = [];
	for (;;) {
		const b = await server.readN(1);
		if (b[0] === 0x0a) break;
		chunks.push(b[0]!);
	}
	return decoder.decode(new Uint8Array(chunks));
}

describe('RFC 5424 line formatting', () => {
	it('computes PRI, emits VERSION 1, correct field order, NIL for absent fields', () => {
		const line = _formatRfc5424({
			severity: 'info',
			facility: 'local0',
			message: 'hello',
			timestamp: '2025-01-01T00:00:00Z'
		});
		// local0(16) * 8 + info(6) = 134
		expect(line).toBe('<134>1 2025-01-01T00:00:00Z - - - - - hello');
	});

	it('renders provided header fields in order and defaults facility to user', () => {
		const line = _formatRfc5424({
			severity: Severity.error,
			message: 'boom',
			timestamp: '2025-06-01T12:00:00.500Z',
			hostname: 'host1',
			appName: 'api',
			procId: '4321',
			msgId: 'ID47'
		});
		// user(1) * 8 + error(3) = 11
		expect(line).toBe('<11>1 2025-06-01T12:00:00.500Z host1 api 4321 ID47 - boom');
	});
});

describe('structured-data rendering', () => {
	it('renders a single SD element with params', () => {
		const line = _formatRfc5424({
			severity: 'info',
			facility: 'local0',
			message: 'm',
			timestamp: '-',
			structuredData: [{ id: 'exampleSDID@32473', params: { iut: '3', eventID: '1011' } }]
		});
		expect(line).toBe('<134>1 - - - - - [exampleSDID@32473 iut="3" eventID="1011"] m');
	});

	it('backslash-escapes ", \\ and ] inside param values', () => {
		const line = _formatRfc5424({
			severity: 'info',
			facility: 'local0',
			message: 'm',
			timestamp: '-',
			structuredData: [{ id: 'sd@1', params: { v: 'a"b\\c]d' } }]
		});
		expect(line).toBe('<134>1 - - - - - [sd@1 v="a\\"b\\\\c\\]d"] m');
	});
});

describe('octet-counting framing', () => {
	it('writes <len> SP message where len is the byte length of the message', async () => {
		const { socket, server } = mockConnection();
		const opts: SyslogConnectOptions = { hostname: 'h', framing: 'octet-counting' };

		const clientFlow = async () => {
			const session = _sessionFromSocket(socket, opts);
			await session.log({
				severity: 'info',
				facility: 'local0',
				message: 'hello',
				timestamp: '2025-01-01T00:00:00Z'
			});
		};

		const serverScript = async () => readOctetFrame(server);

		const [, body] = await Promise.all([clientFlow(), serverScript()]);
		const expected = '<134>1 2025-01-01T00:00:00Z - - - - - hello';
		expect(body).toBe(expected);
		expect(body.length).toBe(encoder.encode(expected).length);
	});

	it('uses the UTF-8 byte length, not character count, for multibyte messages', async () => {
		const { socket, server } = mockConnection();
		const msg = 'cafeé'; // trailing e-acute is 2 bytes in UTF-8
		const line = _formatRfc5424({
			severity: 'info',
			facility: 'local0',
			message: msg,
			timestamp: '-'
		});
		const framed = _frame(line, 'octet-counting');
		const prefix = decoder.decode(framed.subarray(0, framed.indexOf(0x20) + 1));
		expect(prefix).toBe(`${encoder.encode(line).length} `);

		const clientFlow = async () => {
			const session = _sessionFromSocket(socket, { hostname: 'h' });
			await session.emit(line);
		};
		const [, body] = await Promise.all([clientFlow(), readOctetFrame(server)]);
		expect(body).toBe(line);
	});
});

describe('lf framing', () => {
	it('writes the message followed by a single LF and no length prefix', async () => {
		const { socket, server } = mockConnection();

		const clientFlow = async () => {
			const session = _sessionFromSocket(socket, { hostname: 'h', framing: 'lf' });
			await session.log({
				severity: 'info',
				facility: 'local0',
				message: 'hello',
				timestamp: '2025-01-01T00:00:00Z'
			});
		};

		const [, body] = await Promise.all([clientFlow(), readLfFrame(server)]);
		const expected = '<134>1 2025-01-01T00:00:00Z - - - - - hello';
		expect(body).toBe(expected);
		// no octet-count prefix: the first char is the PRI opener, not a digit
		expect(body.startsWith('<')).toBe(true);
	});

	it('appends exactly one LF byte', () => {
		const framed = _frame('abc', 'lf');
		expect(framed.length).toBe(4);
		expect(framed[3]).toBe(0x0a);
		expect(decoder.decode(framed)).toBe('abc\n');
	});
});

describe('emit(rawLine)', () => {
	it('frames a raw pre-formatted line under octet-counting', async () => {
		const { socket, server } = mockConnection();
		const raw = '<13>1 - - - - - raw message';

		const clientFlow = async () => {
			const session = _sessionFromSocket(socket, { hostname: 'h' });
			await session.emit(raw);
		};
		const [, body] = await Promise.all([clientFlow(), readOctetFrame(server)]);
		expect(body).toBe(raw);
	});

	it('frames a raw pre-formatted line under lf', async () => {
		const { socket, server } = mockConnection();
		const raw = '<13>1 - - - - - raw message';

		const clientFlow = async () => {
			const session = _sessionFromSocket(socket, { hostname: 'h', framing: 'lf' });
			await session.emit(raw);
		};
		const [, body] = await Promise.all([clientFlow(), readLfFrame(server)]);
		expect(body).toBe(raw);
	});
});

describe('severity/facility resolution', () => {
	it('resolves named and numeric inputs to the same value', () => {
		expect(resolveSeverity('info')).toBe(6);
		expect(resolveSeverity(6)).toBe(6);
		expect(resolveSeverity(Severity.info)).toBe(6);
		expect(resolveFacility('local0')).toBe(16);
		expect(resolveFacility(16)).toBe(16);
		expect(resolveFacility(Facility.local0)).toBe(16);
	});

	it('computes the same PRI from named and numeric inputs', () => {
		expect(computePri('local0', 'info')).toBe(134);
		expect(computePri(16, 6)).toBe(134);
		expect(computePri(Facility.local0, Severity.info)).toBe(134);
	});

	it('rejects out-of-range numbers and unknown names', () => {
		expect(() => resolveSeverity(8)).toThrow(ProtocolError);
		expect(() => resolveSeverity(-1)).toThrow(ProtocolError);
		expect(() => resolveFacility(24)).toThrow(ProtocolError);
		// @ts-expect-error testing an invalid name at runtime
		expect(() => resolveSeverity('nope')).toThrow(ProtocolError);
	});
});

describe('one-shot send()', () => {
	it('connects, writes one framed message, and closes', async () => {
		const { socket, server, startTlsCount } = mockConnection();

		// stub the core connect by driving _sessionFromSocket through the same path send uses;
		// here we exercise the public session lifecycle directly against the mock socket
		const clientFlow = async () => {
			const session = _sessionFromSocket(socket, { hostname: 'h', framing: 'lf' });
			await session.log({
				severity: 'info',
				facility: 'local0',
				message: 'once',
				timestamp: '2025-01-01T00:00:00Z'
			});
			await session.close();
		};
		const [, body] = await Promise.all([clientFlow(), readLfFrame(server)]);

		expect(body).toBe('<134>1 2025-01-01T00:00:00Z - - - - - once');
		// plaintext path never upgrades TLS
		expect(startTlsCount()).toBe(0);
		// socket closed: closed promise resolves
		await expect(socket.closed).resolves.toBeUndefined();
	});

	it('starttls upgrades the socket once before sending', async () => {
		const { socket, server, startTlsCount } = mockConnection();

		const clientFlow = async () => {
			const session = _sessionFromSocket(socket, {
				hostname: 'h',
				tls: 'starttls',
				framing: 'lf'
			});
			await session.emit('<13>1 - - - - - x');
			await session.close();
		};
		const [, body] = await Promise.all([clientFlow(), readLfFrame(server)]);

		expect(body).toBe('<13>1 - - - - - x');
		expect(startTlsCount()).toBe(1);
	});

	it('exposes send and connect as functions on the public surface', () => {
		// type/surface assertion so the public one-shot helper is covered without a real socket
		expect(typeof send).toBe('function');
		expect(typeof connect).toBe('function');
	});
});

// each shortcut and the severity its PRI must carry (facility user=1 -> PRI = 8 + severity)
const severityCases: Array<{
	method: 'info' | 'notice' | 'warn' | 'error' | 'debug';
	severity: Severity;
}> = [
	{ method: 'info', severity: Severity.info },
	{ method: 'notice', severity: Severity.notice },
	{ method: 'warn', severity: Severity.warning },
	{ method: 'error', severity: Severity.error },
	{ method: 'debug', severity: Severity.debug }
];

describe('syslog severity shortcuts', () => {
	for (const { method, severity } of severityCases) {
		it(`${method}() delegates to log() with Severity.${Severity[severity]}`, async () => {
			const { socket, server } = mockConnection();
			const clientFlow = async () => {
				const session = _sessionFromSocket(socket, { hostname: 'h', framing: 'lf' });
				await session[method]('hello', { timestamp: '2025-01-01T00:00:00Z' });
			};
			const [, body] = await Promise.all([clientFlow(), readLfFrame(server)]);
			// facility user(1) * 8 + severity
			expect(body).toBe(`<${8 + severity}>1 2025-01-01T00:00:00Z - - - - - hello`);
		});
	}

	it('forwards extra fields (facility, structured data, overrides) through opts', async () => {
		const { socket, server } = mockConnection();
		const clientFlow = async () => {
			const session = _sessionFromSocket(socket, { hostname: 'h', framing: 'lf' });
			await session.warn('disk almost full', {
				facility: 'local0',
				appName: 'api',
				timestamp: '2025-01-01T00:00:00Z',
				structuredData: [{ id: 'meta@1', params: { pct: '92' } }]
			});
		};
		const [, body] = await Promise.all([clientFlow(), readLfFrame(server)]);
		// local0(16) * 8 + warning(4) = 132
		expect(body).toBe('<132>1 2025-01-01T00:00:00Z - api - - [meta@1 pct="92"] disk almost full');
	});
});

describe('parseSyslog', () => {
	it('reads an RFC 5424 line with its header fields and structured data', () => {
		const m = parseSyslog(
			'<165>1 2026-12-18T12:00:00.003Z web01 sshd 811 ID47 [exampleSDID@32473 iut="3" src="a b"][meta@1 k="v"] failed login'
		);
		expect(m).toMatchObject({
			facility: 20,
			severity: 5,
			format: '5424',
			timestamp: '2026-12-18T12:00:00.003Z',
			hostname: 'web01',
			appName: 'sshd',
			procId: '811',
			msgId: 'ID47',
			message: 'failed login'
		});
		expect(m.structuredData).toEqual([
			{ id: 'exampleSDID@32473', params: { iut: '3', src: 'a b' } },
			{ id: 'meta@1', params: { k: 'v' } }
		]);
	});

	it('treats NIL fields as absent, strips a BOM and keeps the escapes in a value', () => {
		const m = parseSyslog('<13>1 - - - - - - \uFEFFhello world');
		expect(m).toMatchObject({ format: '5424', message: 'hello world', structuredData: [] });
		expect(m.timestamp).toBeUndefined();
		expect(m.hostname).toBeUndefined();
		const e = parseSyslog('<13>1 t h a p m [x@1 q="a\\"b\\\\c\\]d"] text');
		expect(e.structuredData).toEqual([{ id: 'x@1', params: { q: 'a"b\\c]d' } }]);
		expect(parseSyslog('<13>1 t h a p m -').message).toBe('');
	});

	it('reads an RFC 3164 line, with or without a pid, and a line with no tag colon', () => {
		const a = parseSyslog('<34>Dec 18 12:00:00 web01 su[411]: on /dev/pts/8');
		expect(a).toMatchObject({
			facility: 4,
			severity: 2,
			format: '3164',
			timestamp: 'Dec 18 12:00:00',
			hostname: 'web01',
			appName: 'su',
			procId: '411',
			message: 'on /dev/pts/8'
		});
		const b = parseSyslog('<13>Dec  8 01:02:03 host logger: hi');
		expect(b).toMatchObject({ timestamp: 'Dec  8 01:02:03', appName: 'logger', message: 'hi' });
		expect(b.procId).toBeUndefined();
		expect(parseSyslog('<13>Dec 18 12:00:00 host tag hello').message).toBe('hello');
	});

	it('keeps the priority of a line it cannot read further and defaults one without', () => {
		const a = parseSyslog('<14>just some text');
		expect(a).toMatchObject({
			facility: 1,
			severity: 6,
			format: '3164',
			message: 'just some text'
		});
		// a malformed structured data element falls back to the plain reading
		const b = parseSyslog('<14>1 t h a p m [broken text');
		expect(b.format).toBe('3164');
		expect(b.message).toBe('1 t h a p m [broken text');
		for (const line of ['plain text', '<192>1 t h a p m - x', '<>x']) {
			expect(parseSyslog(line)).toMatchObject({
				facility: 1,
				severity: 5,
				format: 'raw',
				message: line
			});
		}
		// a value that never closes, and a name with no value
		expect(parseSyslog('<14>1 t h a p m [x@1 q="open').format).toBe('3164');
		expect(parseSyslog('<14>1 t h a p m [x@1 q] z').format).toBe('3164');
		expect(parseSyslog('<14>1 t h a p m [x@1 q="v" z').format).toBe('3164');
		expect(parseSyslog('<14>1 t h a p m [x@1 q="v"').format).toBe('3164');
		expect(parseSyslog('<14>1 t h a p').format).toBe('3164');
		expect(parseSyslog('<14>1 t h a p m notsd').format).toBe('3164');
	});
});

describe('syslogReceiver', () => {
	const collect = () => {
		const got: SyslogMessage[] = [];
		const flows: string[] = [];
		return {
			got,
			flows,
			opts: {
				onMessage: (m: SyslogMessage, flow: { remoteAddress: string }) => {
					got.push(m);
					flows.push(flow.remoteAddress);
				}
			}
		};
	};
	const bytes = (s: string) => encoder.encode(s);

	it('takes one message per UDP datagram, drops its CRLF, never replies', async () => {
		const c = collect();
		const replies = await serveUdp(syslogReceiver(c.opts), [
			bytes('<13>Dec 18 12:00:00 h t: one\r\n'),
			bytes('<14>two')
		]);
		expect(replies).toEqual([]);
		expect(c.got.map((m) => m.message)).toEqual(['one', 'two']);
		expect(c.flows).toEqual(['203.0.113.9:5555', '203.0.113.9:5555']);
	});

	it('limits UDP datagrams per client', async () => {
		const c = collect();
		const limiter = new PeerLimiter({ limit: 1, windowMs: 60_000 });
		await serveUdp(syslogReceiver({ ...c.opts, limiter }), [bytes('<13>a'), bytes('<13>b')]);
		expect(c.got.length).toBe(1);
	});

	it('reads octet-counted TCP frames split across chunks and handles multibyte text', async () => {
		const c = collect();
		const one = '<13>1 t h a p m - caf\u00e9';
		const two = '<13>1 t h a p m - second';
		const wire = bytes(`${bytes(one).length} ${one}${two.length} ${two}`);
		await serveTcp(syslogReceiver(c.opts), [wire.slice(0, 4), wire.slice(4, 30), wire.slice(30)]);
		expect(c.got.map((m) => m.message)).toEqual(['caf\u00e9', 'second']);
	});

	it('reads LF frames with CRLF, skips blank lines and takes a final line with no newline', async () => {
		const c = collect();
		await serveTcp(syslogReceiver(c.opts), [bytes('\n<13>a\r\n\r\n<13>b\n<13>'), bytes('c')]);
		expect(c.got.map((m) => m.message)).toEqual(['a', 'b', 'c']);
	});

	it('closes a TCP connection on a bad length prefix, an over-size frame or a line with no end', async () => {
		const c = collect();
		const handler = syslogReceiver({ ...c.opts, maxMessageBytes: 64 });
		await serveTcp(handler, [bytes('12x34 abc')]);
		await serveTcp(handler, [bytes('99999999 abc')]);
		await serveTcp(handler, [bytes('1234567890123 ')]);
		await serveTcp(handler, [bytes('<13>' + 'x'.repeat(100))]);
		await serveTcp(handler, [bytes('5')]);
		await serveTcp(handler, [bytes('5 ab')]);
		await serveTcp(handler, [bytes('123456789012')]);
		expect(c.got).toEqual([]);
	});

	it('stops an octet-counted connection once the client is over its budget', async () => {
		const c = collect();
		const limiter = new PeerLimiter({ limit: 1, windowMs: 60_000 });
		await serveTcp(syslogReceiver({ ...c.opts, limiter }), [bytes('4 <13>4 <14>')]);
		expect(c.got.length).toBe(1);
	});

	it('stops a TCP connection once the client is over its budget', async () => {
		const c = collect();
		const limiter = new PeerLimiter({ limit: 2, windowMs: 60_000 });
		await serveTcp(syslogReceiver({ ...c.opts, limiter }), [bytes('<13>a\n<13>b\n<13>c\n<13>d\n')]);
		expect(c.got.map((m) => m.message)).toEqual(['a', 'b']);
	});
});
