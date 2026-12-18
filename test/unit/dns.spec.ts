import { describe, expect, it } from 'vitest';
import { ProtocolError } from '../../src/core/errors';
import {
	_connectOverSocket,
	decodeFlags,
	decodeMessage,
	decodeName,
	decodeOpt,
	dnsServer,
	encodeFlags,
	encodeMessage,
	encodeName,
	encodeOptRecord,
	encodeRdata,
	formatIpv6,
	parseIpv4,
	parseIpv6,
	record,
	RecordClass,
	RecordType,
	recordTypeName,
	recordTypeNumber,
	ResponseCode,
	reverseName,
	staticZone,
	type CaaRecord,
	type DnskeyRecord,
	type DnsMessage,
	type DsRecord,
	type MxRecord,
	type NaptrRecord,
	type ResourceRecord,
	type RrsigRecord,
	type SoaRecord,
	type SrvRecord,
	type SshfpRecord,
	type SvcbRecord,
	type TlsaRecord
} from '../../src/dns';
import { PeerLimiter } from '../../src/inbound/limit';
import { fromHex } from '../../src/util';
import { mockConnection, serveTcp, serveUdp, type MockServerEnd } from '../mock-socket';

// reads one length-prefixed message the client wrote to the server end
async function readFramed(server: MockServerEnd): Promise<Uint8Array> {
	const lenBytes = await server.readN(2);
	const len = (lenBytes[0]! << 8) | lenBytes[1]!;
	return server.readN(len);
}

// writes one length-prefixed message from the server end to the client
async function writeFramed(server: MockServerEnd, msg: Uint8Array): Promise<void> {
	const out = new Uint8Array(msg.length + 2);
	out[0] = (msg.length >> 8) & 0xff;
	out[1] = msg.length & 0xff;
	out.set(msg, 2);
	await server.write(out);
}

// a NOERROR response echoing the query's id and question, carrying the given sections
function makeResponse(
	query: DnsMessage,
	answer: ResourceRecord[],
	opts: { authority?: ResourceRecord[]; additional?: ResourceRecord[]; rcode?: number } = {}
): DnsMessage {
	return {
		id: query.id,
		flags: {
			qr: true,
			opcode: 0,
			aa: false,
			tc: false,
			rd: true,
			ra: true,
			z: false,
			ad: false,
			cd: false,
			rcode: opts.rcode ?? ResponseCode.NOERROR
		},
		question: query.question,
		answer,
		authority: opts.authority ?? [],
		additional: opts.additional ?? []
	};
}

// reads one query and replies with the response `make` builds from it
async function serveOnce(
	server: MockServerEnd,
	make: (query: DnsMessage) => DnsMessage
): Promise<DnsMessage> {
	const query = decodeMessage(await readFramed(server));
	await writeFramed(server, encodeMessage(make(query)));
	return query;
}

describe('dns name codec', () => {
	it('encodes a name as length-prefixed labels ending in the root label', () => {
		expect([...encodeName('example.com')]).toEqual([
			7, 101, 120, 97, 109, 112, 108, 101, 3, 99, 111, 109, 0
		]);
	});

	it('encodes the root as a single zero byte and tolerates a trailing dot', () => {
		expect([...encodeName('')]).toEqual([0]);
		expect([...encodeName('.')]).toEqual([0]);
		expect(encodeName('example.com.')).toEqual(encodeName('example.com'));
	});

	it('rejects a label over 63 octets', () => {
		expect(() => encodeName('a'.repeat(64) + '.com')).toThrow(ProtocolError);
	});

	it('decodes a name and follows a compression pointer', () => {
		// "example.com" at offset 0, then a pointer (0xC0 0x00) back to it at offset 13
		const buf = new Uint8Array([...encodeName('example.com'), 0xc0, 0x00]);
		expect(decodeName(buf, 0).name).toBe('example.com');
		const followed = decodeName(buf, 13);
		expect(followed.name).toBe('example.com');
		expect(followed.next).toBe(15); // just past the 2-byte pointer
	});

	it('throws on a compression pointer loop', () => {
		// a pointer at offset 0 that points to itself
		expect(() => decodeName(new Uint8Array([0xc0, 0x00]), 0)).toThrow(ProtocolError);
	});
});

describe('dns message compression (real captured layout)', () => {
	it('decodes an example.com A response whose answer name is a pointer to the question', () => {
		// id 0x1234, flags 0x8180 (QR|RD|RA), qd 1 an 1, question example.com A IN,
		// answer name 0xC00C -> offset 12 (the question name), A 93.184.216.34, ttl 300
		const hex =
			'123481800001000100000000' + // header: id 0x1234, flags 0x8180, qd 1, an 1
			'076578616d706c6503636f6d0000010001' + // question: example.com A IN
			'c00c000100010000012c00045db8d822'; // answer: ptr->0x0c, A IN, ttl 300, 93.184.216.34
		const msg = decodeMessage(fromHex(hex));
		expect(msg.answer).toHaveLength(1);
		expect(msg.answer[0]!.name).toBe('example.com');
		expect(msg.answer[0]!.type).toBe(RecordType.A);
		expect(msg.answer[0]!.data).toBe('93.184.216.34');
		expect(msg.answer[0]!.ttl).toBe(300);
	});
});

describe('dns rdata codec roundtrips', () => {
	const roundtrip = (rr: ResourceRecord): ResourceRecord => {
		const msg: DnsMessage = {
			id: 1,
			flags: {
				qr: true,
				opcode: 0,
				aa: false,
				tc: false,
				rd: false,
				ra: false,
				z: false,
				ad: false,
				cd: false,
				rcode: 0
			},
			question: [],
			answer: [rr],
			authority: [],
			additional: []
		};
		return decodeMessage(encodeMessage(msg)).answer[0]!;
	};

	it('A / AAAA', () => {
		expect(roundtrip(record('h.test', RecordType.A, 60, '93.184.216.34')).data).toBe(
			'93.184.216.34'
		);
		expect(roundtrip(record('h.test', RecordType.AAAA, 60, '2001:db8::1')).data).toBe(
			'2001:db8::1'
		);
	});

	it('NS / CNAME / PTR', () => {
		expect(roundtrip(record('z.test', RecordType.NS, 60, 'ns1.z.test')).data).toBe('ns1.z.test');
		expect(roundtrip(record('www.z.test', RecordType.CNAME, 60, 'z.test')).data).toBe('z.test');
		expect(roundtrip(record('4.3.2.1.in-addr.arpa', RecordType.PTR, 60, 'host.z.test')).data).toBe(
			'host.z.test'
		);
	});

	it('MX', () => {
		const mx = roundtrip(
			record('z.test', RecordType.MX, 60, { preference: 10, exchange: 'mail.z.test' })
		).data as MxRecord;
		expect(mx).toEqual({ preference: 10, exchange: 'mail.z.test' });
	});

	it('TXT (multiple character-strings)', () => {
		expect(roundtrip(record('z.test', RecordType.TXT, 60, ['v=spf1 -all', 'k=v'])).data).toEqual([
			'v=spf1 -all',
			'k=v'
		]);
	});

	it('SOA', () => {
		const soa: SoaRecord = {
			mname: 'ns1.z.test',
			rname: 'hostmaster.z.test',
			serial: 2026071700,
			refresh: 7200,
			retry: 3600,
			expire: 1209600,
			minimum: 300
		};
		expect(roundtrip(record('z.test', RecordType.SOA, 60, soa)).data).toEqual(soa);
	});

	it('SRV', () => {
		const srv: SrvRecord = { priority: 10, weight: 20, port: 5060, target: 'sip.z.test' };
		expect(roundtrip(record('_sip._tcp.z.test', RecordType.SRV, 60, srv)).data).toEqual(srv);
	});

	it('CAA', () => {
		const caa: CaaRecord = { flags: 0, tag: 'issue', value: 'letsencrypt.org' };
		expect(roundtrip(record('z.test', RecordType.CAA, 60, caa)).data).toEqual(caa);
	});

	it('keeps the raw rdata available alongside the parsed value', () => {
		const rr = roundtrip(record('h.test', RecordType.A, 60, '1.2.3.4'));
		expect([...rr.rdata]).toEqual([1, 2, 3, 4]);
	});
});

describe('dns ipv6 formatting', () => {
	it('compresses the longest zero run to ::', () => {
		expect(formatIpv6(new Uint8Array(16))).toBe('::');
		expect(formatIpv6(parseIpv6('::1'))).toBe('::1');
		expect(formatIpv6(parseIpv6('2001:db8:0:0:0:0:0:1'))).toBe('2001:db8::1');
		expect(formatIpv6(parseIpv6('fe80::'))).toBe('fe80::');
		// two zero runs: the longest (leading, length 3) is compressed, not the shorter one
		expect(formatIpv6(parseIpv6('1:0:0:0:1:0:0:1'))).toBe('1::1:0:0:1');
		// no run of length >= 2 stays fully expanded
		expect(formatIpv6(parseIpv6('2001:db8:1:2:3:4:5:6'))).toBe('2001:db8:1:2:3:4:5:6');
	});

	it('round-trips through parseIpv6', () => {
		expect(formatIpv6(parseIpv6('2606:4700:4700::1111'))).toBe('2606:4700:4700::1111');
	});

	it('rejects a bad ipv4', () => {
		expect(() => parseIpv4('1.2.3')).toThrow(ProtocolError);
		expect(() => parseIpv4('1.2.3.999')).toThrow(ProtocolError);
	});
});

describe('dns reverse name construction', () => {
	it('builds an in-addr.arpa name for IPv4', () => {
		expect(reverseName('8.8.8.8')).toBe('8.8.8.8.in-addr.arpa');
		expect(reverseName('1.2.3.4')).toBe('4.3.2.1.in-addr.arpa');
	});

	it('builds a nibble-reversed ip6.arpa name for IPv6', () => {
		const expected = ['1', ...new Array<string>(31).fill('0')].join('.') + '.ip6.arpa';
		expect(reverseName('::1')).toBe(expected);
	});
});

describe('dns edns0 OPT record', () => {
	it('sets the DO bit and default UDP payload size, and decodes back', () => {
		const opt = encodeOptRecord({ dnssecOk: true });
		expect(opt.type).toBe(RecordType.OPT);
		const decoded = decodeOpt(opt);
		expect(decoded.dnssecOk).toBe(true);
		expect(decoded.udpPayloadSize).toBe(4096);
	});

	it('round-trips OPT options and the payload size through a full message', () => {
		const opt = encodeOptRecord({
			udpPayloadSize: 1232,
			options: [{ code: 10, value: fromHex('abcd') }]
		});
		const msg: DnsMessage = {
			id: 1,
			flags: {
				qr: false,
				opcode: 0,
				aa: false,
				tc: false,
				rd: true,
				ra: false,
				z: false,
				ad: false,
				cd: false,
				rcode: 0
			},
			question: [],
			answer: [],
			authority: [],
			additional: [opt]
		};
		const back = decodeMessage(encodeMessage(msg)).additional[0]!;
		const decoded = decodeOpt(back);
		expect(decoded.udpPayloadSize).toBe(1232);
		expect(decoded.options[0]!.code).toBe(10);
		expect([...decoded.options[0]!.value]).toEqual([0xab, 0xcd]);
	});
});

describe('dns session query', () => {
	it('resolves A records and echoes the question', async () => {
		const { socket, server } = mockConnection();
		const session = _connectOverSocket(socket, {});
		const [ips, query] = await Promise.all([
			session.query('example.com', 'A'),
			serveOnce(server, (q) =>
				makeResponse(q, [
					record('example.com', RecordType.A, 300, '93.184.216.34'),
					record('example.com', RecordType.A, 300, '93.184.216.35')
				])
			)
		]);
		expect(query.question[0]!.name).toBe('example.com');
		expect(query.question[0]!.type).toBe(RecordType.A);
		expect(query.question[0]!.class).toBe(RecordClass.IN);
		expect(query.flags.rd).toBe(true);
		expect(ips).toEqual(['93.184.216.34', '93.184.216.35']);
		await session.close();
	});

	it('resolves AAAA to compressed strings', async () => {
		const { socket, server } = mockConnection();
		const session = _connectOverSocket(socket, {});
		const [ips] = await Promise.all([
			session.query('example.com', 'AAAA'),
			serveOnce(server, (q) =>
				makeResponse(q, [record('example.com', RecordType.AAAA, 300, '2606:4700::1')])
			)
		]);
		expect(ips).toEqual(['2606:4700::1']);
		await session.close();
	});

	it('resolves MX / TXT / SOA / SRV / CAA / NS / CNAME / PTR', async () => {
		const { socket, server } = mockConnection();
		const session = _connectOverSocket(socket, {});

		const runQuery = session.query.bind(session) as (n: string, t: string) => Promise<unknown>;
		const check = async (
			type: string,
			answer: ResourceRecord[],
			expected: unknown
		): Promise<void> => {
			const [got] = await Promise.all([
				runQuery('z.test', type),
				serveOnce(server, (q) => makeResponse(q, answer))
			]);
			expect(got).toEqual(expected);
		};

		await check(
			'MX',
			[record('z.test', RecordType.MX, 60, { preference: 5, exchange: 'mail.z.test' })],
			[{ preference: 5, exchange: 'mail.z.test' }]
		);
		await check(
			'TXT',
			[record('z.test', RecordType.TXT, 60, ['hello', 'world'])],
			[['hello', 'world']]
		);
		await check(
			'SOA',
			[
				record('z.test', RecordType.SOA, 60, {
					mname: 'ns1.z.test',
					rname: 'hostmaster.z.test',
					serial: 1,
					refresh: 2,
					retry: 3,
					expire: 4,
					minimum: 5
				})
			],
			{
				mname: 'ns1.z.test',
				rname: 'hostmaster.z.test',
				serial: 1,
				refresh: 2,
				retry: 3,
				expire: 4,
				minimum: 5
			}
		);
		await check(
			'SRV',
			[
				record('_sip._tcp.z.test', RecordType.SRV, 60, {
					priority: 10,
					weight: 20,
					port: 5060,
					target: 'sip.z.test'
				})
			],
			[{ priority: 10, weight: 20, port: 5060, target: 'sip.z.test' }]
		);
		await check(
			'CAA',
			[record('z.test', RecordType.CAA, 60, { flags: 0, tag: 'issue', value: 'letsencrypt.org' })],
			[{ flags: 0, tag: 'issue', value: 'letsencrypt.org' }]
		);
		await check('NS', [record('z.test', RecordType.NS, 60, 'ns1.z.test')], ['ns1.z.test']);
		await check('CNAME', [record('www.z.test', RecordType.CNAME, 60, 'z.test')], ['z.test']);
		await check(
			'PTR',
			[record('4.3.2.1.in-addr.arpa', RecordType.PTR, 60, 'host.z.test')],
			['host.z.test']
		);

		await session.close();
	});

	it('filters answers to the queried type (drops a leading CNAME)', async () => {
		const { socket, server } = mockConnection();
		const session = _connectOverSocket(socket, {});
		const [ips] = await Promise.all([
			session.query('www.z.test', 'A'),
			serveOnce(server, (q) =>
				makeResponse(q, [
					record('www.z.test', RecordType.CNAME, 60, 'z.test'),
					record('z.test', RecordType.A, 60, '10.0.0.1')
				])
			)
		]);
		expect(ips).toEqual(['10.0.0.1']);
		await session.close();
	});

	it('correlates out-of-order responses by id (RFC 7766 pipelining)', async () => {
		const { socket, server } = mockConnection();
		const session = _connectOverSocket(socket, {});
		const p1 = session.query('a.test', 'A');
		const p2 = session.query('b.test', 'A');
		const q1 = decodeMessage(await readFramed(server));
		const q2 = decodeMessage(await readFramed(server));
		expect(q1.id).not.toBe(q2.id);
		// answer the second query first, then the first
		await writeFramed(
			server,
			encodeMessage(makeResponse(q2, [record('b.test', RecordType.A, 60, '2.2.2.2')]))
		);
		await writeFramed(
			server,
			encodeMessage(makeResponse(q1, [record('a.test', RecordType.A, 60, '1.1.1.1')]))
		);
		const [r1, r2] = await Promise.all([p1, p2]);
		expect(r1).toEqual(['1.1.1.1']);
		expect(r2).toEqual(['2.2.2.2']);
		await session.close();
	});

	it('ignores a response for an unknown id and still answers the real query', async () => {
		const { socket, server } = mockConnection();
		const session = _connectOverSocket(socket, {});
		const p = session.query('a.test', 'A');
		const q = decodeMessage(await readFramed(server));
		// a response whose id does not match any pending query is dropped by the pump
		const bogus = makeResponse({ ...q, id: (q.id ^ 0x1) & 0xffff }, [
			record('a.test', RecordType.A, 60, '9.9.9.9')
		]);
		await writeFramed(server, encodeMessage(bogus));
		await writeFramed(
			server,
			encodeMessage(makeResponse(q, [record('a.test', RecordType.A, 60, '1.1.1.1')]))
		);
		expect(await p).toEqual(['1.1.1.1']);
		await session.close();
	});

	it('returns an empty array on NXDOMAIN (does not throw)', async () => {
		const { socket, server } = mockConnection();
		const session = _connectOverSocket(socket, {});
		const [ips] = await Promise.all([
			session.query('nope.test', 'A'),
			serveOnce(server, (q) => makeResponse(q, [], { rcode: ResponseCode.NXDOMAIN }))
		]);
		expect(ips).toEqual([]);
		await session.close();
	});

	it('throws ProtocolError on SERVFAIL', async () => {
		const { socket, server } = mockConnection();
		const session = _connectOverSocket(socket, {});
		const [result] = await Promise.allSettled([
			session.query('broken.test', 'A'),
			serveOnce(server, (q) => makeResponse(q, [], { rcode: ResponseCode.SERVFAIL }))
		]);
		expect(result.status).toBe('rejected');
		if (result.status === 'rejected') expect(result.reason).toBeInstanceOf(ProtocolError);
		await session.close();
	});

	it('rejects the specific query with ProtocolError on a malformed response', async () => {
		const { socket, server } = mockConnection();
		const session = _connectOverSocket(socket, {});
		const p = session.query('a.test', 'A');
		const q = decodeMessage(await readFramed(server));
		// claim one answer record that is not actually present -> decode overruns the buffer
		const bytes = encodeMessage(makeResponse(q, []));
		bytes[6] = 0x00;
		bytes[7] = 0x01;
		await writeFramed(server, bytes);
		await expect(p).rejects.toBeInstanceOf(ProtocolError);
		await session.close();
	});

	it('sets the EDNS0 DO bit when dnssec is requested', async () => {
		const { socket, server } = mockConnection();
		const session = _connectOverSocket(socket, {});
		const [ips, query] = await Promise.all([
			session.query('example.com', { type: 'A', dnssec: true }),
			serveOnce(server, (q) =>
				makeResponse(q, [record('example.com', RecordType.A, 60, '1.2.3.4')])
			)
		]);
		const opt = query.additional.find((rr) => rr.type === RecordType.OPT);
		expect(opt).toBeDefined();
		expect(decodeOpt(opt!).dnssecOk).toBe(true);
		expect(ips).toEqual(['1.2.3.4']);
		await session.close();
	});
});

describe('dns raw (level 3) query', () => {
	it('returns the full message with authority and additional sections', async () => {
		const { socket, server } = mockConnection();
		const session = _connectOverSocket(socket, {});
		const soa = record('z.test', RecordType.SOA, 300, {
			mname: 'ns1.z.test',
			rname: 'hostmaster.z.test',
			serial: 1,
			refresh: 2,
			retry: 3,
			expire: 4,
			minimum: 5
		});
		const glue = record('ns1.z.test', RecordType.A, 300, '10.0.0.53');
		const [res] = await Promise.all([
			session.query({ questions: [{ name: 'host.z.test', type: 'A' }], recursionDesired: true }),
			serveOnce(server, (q) =>
				makeResponse(q, [record('host.z.test', RecordType.A, 300, '10.0.0.9')], {
					authority: [soa],
					additional: [glue]
				})
			)
		]);
		expect(res.rcode).toBe(ResponseCode.NOERROR);
		expect(res.answers[0]!.data).toBe('10.0.0.9');
		expect((res.authority[0]!.data as SoaRecord).mname).toBe('ns1.z.test');
		expect(res.additional[0]!.data).toBe('10.0.0.53');
		await session.close();
	});

	it('exposes an error rcode on the raw path without throwing', async () => {
		const { socket, server } = mockConnection();
		const session = _connectOverSocket(socket, {});
		const [res] = await Promise.all([
			session.query({ questions: [{ name: 'nope.test', type: 'A' }] }),
			serveOnce(server, (q) => makeResponse(q, [], { rcode: ResponseCode.NXDOMAIN }))
		]);
		expect(res.rcode).toBe(ResponseCode.NXDOMAIN);
		expect(res.answers).toEqual([]);
		await session.close();
	});
});

// encodes a one-record message and decodes it back, returning the round-tripped record
function roundtripRecord(rr: ResourceRecord): ResourceRecord {
	const msg: DnsMessage = {
		id: 1,
		flags: {
			qr: true,
			opcode: 0,
			aa: false,
			tc: false,
			rd: false,
			ra: false,
			z: false,
			ad: false,
			cd: false,
			rcode: 0
		},
		question: [],
		answer: [rr],
		authority: [],
		additional: []
	};
	return decodeMessage(encodeMessage(msg)).answer[0]!;
}

describe('dns niche rdata roundtrips', () => {
	it('NAPTR', () => {
		const naptr: NaptrRecord = {
			order: 100,
			preference: 10,
			flags: 'S',
			service: 'SIP+D2U',
			regexp: '',
			replacement: '_sip._udp.z.test'
		};
		expect(roundtripRecord(record('z.test', RecordType.NAPTR, 60, naptr)).data).toEqual(naptr);
	});

	it('SSHFP', () => {
		const sshfp: SshfpRecord = { algorithm: 4, fpType: 2, fingerprint: 'abcdef0123456789' };
		expect(roundtripRecord(record('h.z.test', RecordType.SSHFP, 60, sshfp)).data).toEqual(sshfp);
	});

	it('DS', () => {
		const ds: DsRecord = { keyTag: 12345, algorithm: 8, digestType: 2, digest: 'aabbccddeeff' };
		expect(roundtripRecord(record('z.test', RecordType.DS, 60, ds)).data).toEqual(ds);
	});

	it('DNSKEY', () => {
		const dnskey: DnskeyRecord = { flags: 257, protocol: 3, algorithm: 8, publicKey: 'AQIDBA==' };
		expect(roundtripRecord(record('z.test', RecordType.DNSKEY, 60, dnskey)).data).toEqual(dnskey);
	});

	it('TLSA', () => {
		const tlsa: TlsaRecord = { usage: 3, selector: 1, matchingType: 1, cert: 'aabbccdd' };
		expect(roundtripRecord(record('_443._tcp.z.test', RecordType.TLSA, 60, tlsa)).data).toEqual(
			tlsa
		);
	});

	it('RRSIG', () => {
		const rrsig: RrsigRecord = {
			typeCovered: RecordType.A,
			algorithm: 8,
			labels: 2,
			originalTtl: 3600,
			expiration: 1700000000,
			inception: 1699000000,
			keyTag: 12345,
			signerName: 'z.test',
			signature: 'AQIDBA=='
		};
		expect(roundtripRecord(record('z.test', RecordType.RRSIG, 60, rrsig)).data).toEqual(rrsig);
	});

	it('SVCB / HTTPS', () => {
		const svcb: SvcbRecord = {
			priority: 1,
			target: 'z.test',
			params: [{ key: 1, value: new Uint8Array([0x02, 0x68, 0x32]) }]
		};
		const back = roundtripRecord(record('z.test', RecordType.HTTPS, 60, svcb)).data as SvcbRecord;
		expect(back.priority).toBe(1);
		expect(back.target).toBe('z.test');
		expect(back.params[0]!.key).toBe(1);
		expect([...back.params[0]!.value]).toEqual([0x02, 0x68, 0x32]);
	});

	it('keeps an un-decoded TYPE as raw rdata bytes', () => {
		// HINFO (13) is not decoded; the raw rdata round-trips unchanged
		const rr = roundtripRecord(record('z.test', 13, 60, new Uint8Array([0x01, 0x61, 0x01, 0x62])));
		expect(rr.data).toBeInstanceOf(Uint8Array);
		expect([...(rr.data as Uint8Array)]).toEqual([0x01, 0x61, 0x01, 0x62]);
	});
});

describe('dns type-name helpers', () => {
	it('maps a numeric TYPE to its name, or the number for an unknown TYPE', () => {
		expect(recordTypeName(RecordType.AAAA)).toBe('AAAA');
		expect(recordTypeName(9999)).toBe('9999');
	});

	it('resolves a TYPE name or number to its numeric value', () => {
		expect(recordTypeNumber('AAAA')).toBe(28);
		expect(recordTypeNumber(RecordType.MX)).toBe(15);
	});

	it('round-trips flags through encode/decode', () => {
		const flags = {
			qr: true,
			opcode: 0,
			aa: true,
			tc: false,
			rd: true,
			ra: true,
			z: false,
			ad: false,
			cd: false,
			rcode: ResponseCode.NOERROR
		};
		expect(decodeFlags(encodeFlags(flags))).toEqual(flags);
	});
});

describe('dns codec error branches', () => {
	it('rejects a name with a reserved label length form', () => {
		expect(() => decodeName(new Uint8Array([0x80, 0x00]), 0)).toThrow(ProtocolError);
	});

	it('rejects a truncated compression pointer', () => {
		expect(() => decodeName(new Uint8Array([0xc0]), 0)).toThrow(ProtocolError);
	});

	it('rejects a label that runs past the end of the message', () => {
		expect(() => decodeName(new Uint8Array([0x03, 0x61]), 0)).toThrow(ProtocolError);
	});

	it('rejects a name with no terminating root label', () => {
		expect(() => decodeName(new Uint8Array([0x01, 0x61, 0x01, 0x62]), 0)).toThrow(ProtocolError);
	});

	it('rejects a non-digit IPv4 octet', () => {
		expect(() => parseIpv4('1.2.3.x')).toThrow(ProtocolError);
	});

	it('rejects malformed IPv6 addresses', () => {
		expect(() => parseIpv6('de::ad::beef')).toThrow(ProtocolError);
		expect(() => parseIpv6('gg::1')).toThrow(ProtocolError);
		expect(() => parseIpv6('1:2:3:4:5:6:7:8:9')).toThrow(ProtocolError);
	});

	it('rejects a non-16-octet IPv6 buffer in formatIpv6', () => {
		expect(() => formatIpv6(new Uint8Array(15))).toThrow(ProtocolError);
	});

	it('rejects an empty label and an over-long name in encodeName', () => {
		expect(() => encodeName('a..b')).toThrow(ProtocolError);
		const tooLong = ['a', 'b', 'c', 'd'].map((c) => c.repeat(63)).join('.');
		expect(() => encodeName(tooLong)).toThrow(ProtocolError);
	});

	it('rejects a character-string over 255 octets (TXT)', () => {
		expect(() => encodeRdata(RecordType.TXT, ['x'.repeat(256)])).toThrow(ProtocolError);
	});

	it('rejects encoding structured rdata for an unknown TYPE', () => {
		expect(() => encodeRdata(9999, { junk: true } as unknown as string)).toThrow(ProtocolError);
	});

	it('rejects decodeOpt on a non-OPT record', () => {
		expect(() => decodeOpt(record('z.test', RecordType.A, 60, '1.2.3.4'))).toThrow(ProtocolError);
	});

	it('rejects a message shorter than the 12-byte header', () => {
		expect(() => decodeMessage(new Uint8Array([0x00, 0x00]))).toThrow(ProtocolError);
	});

	it('rejects a record whose rdlength runs past the message', () => {
		// header (an=1), then a root-name A record claiming 255 rdata octets with none present
		const hex = '000000000000000100000000' + '00' + '0001' + '0001' + '00000000' + '00ff';
		expect(() => decodeMessage(fromHex(hex))).toThrow(ProtocolError);
	});

	it('rejects rdata too short for its TYPE (reader underrun)', () => {
		// an A record with only 2 rdata octets where 4 are required
		const hex = '000000000000000100000000' + '00' + '0001' + '0001' + '00000000' + '0002' + '0102';
		expect(() => decodeMessage(fromHex(hex))).toThrow(ProtocolError);
	});
});

describe('dnsServer and staticZone', () => {
	const soa = record('example.test', RecordType.SOA, 3600, {
		mname: 'ns.example.test',
		rname: 'hostmaster.example.test',
		serial: 1,
		refresh: 3600,
		retry: 600,
		expire: 86400,
		minimum: 60
	});
	const zone = staticZone(
		[
			record('www.example.test', RecordType.A, 300, '192.0.2.10'),
			record('WWW.example.test.', RecordType.A, 300, '192.0.2.11'),
			record('www.example.test', RecordType.TXT, 300, ['hello']),
			record('alias.example.test', RecordType.CNAME, 300, 'www.example.test'),
			record('loop1.example.test', RecordType.CNAME, 300, 'loop2.example.test'),
			record('loop2.example.test', RecordType.CNAME, 300, 'loop1.example.test'),
			record('a.b.example.test', RecordType.A, 300, '192.0.2.20'),
			soa
		],
		{ soa }
	);
	const handler = dnsServer({ answer: zone });

	const flags = (over: Partial<DnsMessage['flags']> = {}) => ({
		qr: false,
		opcode: 0,
		aa: false,
		tc: false,
		rd: true,
		ra: false,
		z: false,
		ad: false,
		cd: false,
		rcode: 0,
		...over
	});
	const query = (
		name: string,
		type: number,
		over: { id?: number; qclass?: number; edns?: number; version?: number; flags?: object } = {}
	) =>
		encodeMessage({
			id: over.id ?? 0x1234,
			flags: flags(over.flags),
			question: [{ name, type, class: over.qclass ?? RecordClass.IN }],
			answer: [],
			authority: [],
			additional:
				over.edns === undefined
					? []
					: [encodeOptRecord({ udpPayloadSize: over.edns, version: over.version ?? 0 })]
		});
	const ask = async (bytes: Uint8Array, h = handler) =>
		(await serveUdp(h, [bytes])).map((r) => decodeMessage(r));
	const framed = (m: Uint8Array) => Uint8Array.of(m.length >> 8, m.length & 0xff, ...m);
	const unframe = (b: Uint8Array) => {
		const out: DnsMessage[] = [];
		for (let at = 0; at < b.length;) {
			const n = (b[at]! << 8) | b[at + 1]!;
			out.push(decodeMessage(b.slice(at + 2, at + 2 + n)));
			at += 2 + n;
		}
		return out;
	};

	it('answers an A query authoritatively with the id, question and rd of the query', async () => {
		const [r] = await ask(query('Www.Example.Test', RecordType.A));
		expect(r!.id).toBe(0x1234);
		expect(r!.flags).toMatchObject({ qr: true, aa: true, rd: true, ra: false, rcode: 0 });
		expect(r!.question[0]!.name).toBe('Www.Example.Test');
		expect(r!.answer.map((rr) => rr.data)).toEqual(['192.0.2.10', '192.0.2.11']);
	});

	it('follows a CNAME inside the zone, stops a loop and returns every type for ANY', async () => {
		const [c] = await ask(query('alias.example.test', RecordType.A));
		expect(c!.answer.map((rr) => rr.type)).toEqual([RecordType.CNAME, RecordType.A, RecordType.A]);
		const [loop] = await ask(query('loop1.example.test', RecordType.A));
		expect(loop!.answer.length).toBe(8);
		const [any] = await ask(query('www.example.test', RecordType.ANY));
		expect(any!.answer.length).toBe(3);
		const [direct] = await ask(query('alias.example.test', RecordType.CNAME));
		expect(direct!.answer.length).toBe(1);
	});

	it('answers NODATA and NXDOMAIN with the SOA, and NODATA for a name with names below it', async () => {
		const [nodata] = await ask(query('www.example.test', RecordType.AAAA));
		expect(nodata!.flags.rcode).toBe(ResponseCode.NOERROR);
		expect(nodata!.answer).toEqual([]);
		expect(nodata!.authority.map((rr) => rr.type)).toEqual([RecordType.SOA]);
		const [nx] = await ask(query('missing.example.test', RecordType.A));
		expect(nx!.flags.rcode).toBe(ResponseCode.NXDOMAIN);
		expect(nx!.authority.length).toBe(1);
		const [terminal] = await ask(query('b.example.test', RecordType.A));
		expect(terminal!.flags.rcode).toBe(ResponseCode.NOERROR);
	});

	it('refuses names outside the zone and zone transfers, and defaults the apex from the SOA', async () => {
		const [outside] = await ask(query('www.other.test', RecordType.A));
		expect(outside!.flags).toMatchObject({ rcode: ResponseCode.REFUSED, aa: false });
		const [axfr] = await ask(query('example.test', 252));
		expect(axfr!.flags.rcode).toBe(ResponseCode.REFUSED);
		const [ixfr] = await ask(query('example.test', 251));
		expect(ixfr!.flags.rcode).toBe(ResponseCode.REFUSED);
		const viaSoa = dnsServer({ answer: staticZone([soa], { soa }) });
		const [r] = await ask(query('elsewhere.test', RecordType.A), viaSoa);
		expect(r!.flags.rcode).toBe(ResponseCode.REFUSED);
		const noApex = dnsServer({ answer: staticZone([]) });
		const [open] = await ask(query('anything.test', RecordType.A), noApex);
		expect(open!.flags.rcode).toBe(ResponseCode.NXDOMAIN);
		expect(open!.authority).toEqual([]);
	});

	it('answers FORMERR to garbage with a header, NOTIMP to other opcodes and FORMERR to odd counts', async () => {
		const garbage = new Uint8Array(20).fill(0xff);
		garbage[0] = 0xab;
		garbage[1] = 0xcd;
		const raw = await serveUdp(handler, [garbage]);
		expect(raw[0]!.length).toBe(12);
		expect((raw[0]![0]! << 8) | raw[0]![1]!).toBe(0xabcd);
		expect(raw[0]![2]! & 0x80).toBe(0x80);
		expect(raw[0]![3]! & 0x0f).toBe(ResponseCode.FORMERR);
		const [notimp] = await ask(query('www.example.test', 1, { flags: { opcode: 4 } }));
		expect(notimp!.flags.rcode).toBe(ResponseCode.NOTIMP);
		const none = encodeMessage({
			id: 7,
			flags: flags(),
			question: [],
			answer: [],
			authority: [],
			additional: []
		});
		const [formerr] = await ask(none);
		expect(formerr!.flags.rcode).toBe(ResponseCode.FORMERR);
		const [ch] = await ask(query('www.example.test', 1, { qclass: RecordClass.CH }));
		expect(ch!.flags.rcode).toBe(ResponseCode.REFUSED);
	});

	it('stays silent for a short packet and for a response', async () => {
		const response = encodeMessage({
			id: 1,
			flags: flags({ qr: true }),
			question: [],
			answer: [],
			authority: [],
			additional: []
		});
		expect(await serveUdp(handler, [new Uint8Array(5), response])).toEqual([]);
	});

	it('answers SERVFAIL when the answer function throws, and lets it override flags', async () => {
		const failing = dnsServer({
			answer: () => {
				throw new Error('boom');
			}
		});
		const [r] = await ask(query('x.test', 1), failing);
		expect(r!.flags.rcode).toBe(ResponseCode.SERVFAIL);
		const recursive = dnsServer({
			authoritative: false,
			answer: async (q) => ({
				authoritative: q.name === 'aa.test',
				answer: [record(q.name, RecordType.A, 1, '192.0.2.1')],
				additional: [record('extra.test', RecordType.A, 1, '192.0.2.2')]
			})
		});
		const [plain] = await ask(query('x.test', 1), recursive);
		expect(plain!.flags.aa).toBe(false);
		expect(plain!.additional.length).toBe(1);
		const [forced] = await ask(query('aa.test', 1), recursive);
		expect(forced!.flags.aa).toBe(true);
	});

	it('echoes an OPT record for an EDNS query and answers BADVERS to a version it lacks', async () => {
		const [r] = await ask(query('www.example.test', 1, { edns: 4096 }));
		const opt = r!.additional.find((rr) => rr.type === RecordType.OPT)!;
		expect(decodeOpt(opt)).toMatchObject({ udpPayloadSize: 1200, version: 0, extendedRcode: 0 });
		const [bad] = await ask(query('www.example.test', 1, { edns: 4096, version: 1 }));
		expect(bad!.answer).toEqual([]);
		expect(decodeOpt(bad!.additional.find((rr) => rr.type === RecordType.OPT)!).extendedRcode).toBe(
			1
		);
	});

	describe('size limits', () => {
		const big = Array.from({ length: 30 }, (_, i) =>
			record('big.example.test', RecordType.TXT, 60, [`record ${i} ${'x'.repeat(90)}`])
		);
		const bigServer = dnsServer({ answer: () => ({ answer: big }) });
		const smallServer = dnsServer({
			answer: () => ({ answer: big.slice(0, 5) })
		});

		it('truncates a UDP answer over the ceiling to an empty one with TC set', async () => {
			const [r] = await ask(query('big.example.test', RecordType.TXT, { edns: 4096 }), bigServer);
			expect(r!.flags.tc).toBe(true);
			expect(r!.answer).toEqual([]);
			expect(r!.additional.some((rr) => rr.type === RecordType.OPT)).toBe(true);
		});

		it('holds a client without EDNS to 512 bytes and a small EDNS size to 512', async () => {
			const [plain] = await ask(query('big.example.test', RecordType.TXT), smallServer);
			expect(plain!.flags.tc).toBe(true);
			const [tiny] = await ask(
				query('big.example.test', RecordType.TXT, { edns: 100 }),
				smallServer
			);
			expect(tiny!.flags.tc).toBe(true);
			const [roomy] = await ask(
				query('big.example.test', RecordType.TXT, { edns: 1200 }),
				smallServer
			);
			expect(roomy!.flags.tc).toBe(false);
			expect(roomy!.answer.length).toBe(5);
		});

		it('honors maxUdpBytes and never cuts a TCP answer', async () => {
			const tight = dnsServer({ answer: () => ({ answer: big.slice(0, 5) }), maxUdpBytes: 300 });
			const [cut] = await ask(query('big.example.test', RecordType.TXT, { edns: 4096 }), tight);
			expect(cut!.flags.tc).toBe(true);
			const wire = await serveTcp(bigServer, [framed(query('big.example.test', RecordType.TXT))]);
			const [full] = unframe(wire);
			expect(full!.flags.tc).toBe(false);
			expect(full!.answer.length).toBe(30);
		});
	});

	it('limits UDP queries per client', async () => {
		const limiter = new PeerLimiter({ limit: 1, windowMs: 60_000 });
		const limited = dnsServer({ answer: zone, limiter });
		const replies = await serveUdp(limited, [
			query('www.example.test', 1),
			query('www.example.test', 1)
		]);
		expect(replies.length).toBe(1);
	});

	describe('over TCP', () => {
		it('answers pipelined queries on one connection in order, across chunk boundaries', async () => {
			const a = framed(query('www.example.test', 1, { id: 1 }));
			const b = framed(query('missing.example.test', 1, { id: 2 }));
			const both = Uint8Array.of(...a, ...b);
			const wire = await serveTcp(handler, [both.slice(0, 1), both.slice(1, 9), both.slice(9)]);
			const replies = unframe(wire);
			expect(replies.map((r) => r.id)).toEqual([1, 2]);
			expect(replies.map((r) => r.flags.rcode)).toEqual([0, ResponseCode.NXDOMAIN]);
		});

		it('skips a response sent as a query and closes a client over its budget', async () => {
			const response = encodeMessage({
				id: 1,
				flags: flags({ qr: true }),
				question: [],
				answer: [],
				authority: [],
				additional: []
			});
			expect((await serveTcp(handler, [framed(response)])).length).toBe(0);
			const limiter = new PeerLimiter({ limit: 1, windowMs: 60_000 });
			const limited = dnsServer({ answer: zone, limiter });
			const one = framed(query('www.example.test', 1));
			const wire = await serveTcp(limited, [Uint8Array.of(...one, ...one)]);
			expect(unframe(wire).length).toBe(1);
		});
	});
});
