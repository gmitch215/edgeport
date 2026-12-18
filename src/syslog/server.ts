/**
 * @fileoverview A syslog receiver for an inbound UDP or TCP port.
 *
 * Spectrum forwards a declared port to a Worker's `connect()` handler. {@link syslogReceiver}
 * parses what arrives (RFC 5424, RFC 3164 and bare lines) and hands each message to a callback,
 * over UDP datagrams (RFC 5426) or TCP streams in either RFC 6587 framing.
 *
 * @author Gregory Mitchell
 * @since 1.2.0
 */
import type { PeerLimiter } from '../inbound/limit.js';
import type { FlowInfo, InboundHandler } from '../inbound/types.js';
import { udpResponder } from '../inbound/udp.js';
import type { StructuredDataElement } from './index.js';

const decoder = new TextDecoder();

/**
 * One received syslog message.
 *
 * @since 1.2.0
 */
export interface SyslogMessage {
	/** Facility code, 0 to 23. */
	facility: number;
	/** Severity code, 0 (emergency) to 7 (debug). */
	severity: number;
	/** Which grammar matched: RFC 5424, RFC 3164, or a line with no valid header. */
	format: '5424' | '3164' | 'raw';
	/** The RFC 5424 timestamp or the RFC 3164 `Mmm dd hh:mm:ss` text, as received. */
	timestamp?: string;
	/** The sending host, when the header named one. */
	hostname?: string;
	/** The application name (RFC 5424) or tag (RFC 3164). */
	appName?: string;
	/** The process id. */
	procId?: string;
	/** The RFC 5424 message id. */
	msgId?: string;
	/** The RFC 5424 structured data elements; empty for the other formats. */
	structuredData: StructuredDataElement[];
	/** The message text. */
	message: string;
	/** The whole line as received. */
	raw: string;
}

const nil = (v: string | undefined) => (v === undefined || v === '-' ? undefined : v);

// reads `[id name="v" ...]` elements from the start of `s`; returns them and the rest of the input
function parseStructuredData(s: string): { sd: StructuredDataElement[]; rest: string } | null {
	if (s.startsWith('-')) return { sd: [], rest: s.slice(1) };
	const sd: StructuredDataElement[] = [];
	let i = 0;
	while (s[i] === '[') {
		i++;
		let id = '';
		while (i < s.length && s[i] !== ' ' && s[i] !== ']') id += s[i++];
		const params: Record<string, string> = {};
		while (s[i] === ' ') {
			i++;
			let name = '';
			while (i < s.length && s[i] !== '=') name += s[i++];
			if (s[i++] !== '=' || s[i++] !== '"') return null;
			let value = '';
			while (i < s.length && s[i] !== '"') {
				if (s[i] === '\\' && '"\\]'.includes(s[i + 1] ?? '\0')) i++;
				value += s[i++];
			}
			if (s[i++] !== '"') return null;
			params[name] = value;
		}
		if (s[i++] !== ']') return null;
		sd.push({ id, params });
	}
	return sd.length ? { sd, rest: s.slice(i) } : null;
}

const BSD =
	/^([A-Z][a-z]{2} [ 0-9]\d \d\d:\d\d:\d\d) (\S+) ([^\s:[]+)(?:\[([^\]]*)\])?:? ?([\s\S]*)$/;

/**
 * Parses one syslog line.
 *
 * A line that starts with `<PRI>` is read as RFC 5424 when a version `1` follows, and as RFC 3164
 * (`Mmm dd hh:mm:ss host tag[pid]: message`) otherwise. A line that matches neither keeps its
 * priority when it has one, and gets facility 1 and severity 5 (RFC 3164 section 4.3.3) when it
 * has none. It never throws.
 *
 * @param line - The message without its framing.
 * @returns The parsed message.
 * @since 1.2.0
 * @example
 * ```typescript
 * import { parseSyslog } from 'edgeport/syslog';
 *
 * const m = parseSyslog('<34>1 2026-12-18T12:00:00Z web01 sshd 811 ID47 - failed login');
 * // m.severity === 2, m.facility === 4, m.appName === 'sshd', m.message === 'failed login'
 * ```
 */
export function parseSyslog(line: string): SyslogMessage {
	const raw = line;
	const pri = /^<(\d{1,3})>/.exec(line);
	if (!pri || Number(pri[1]) > 191) {
		return { facility: 1, severity: 5, format: 'raw', structuredData: [], message: line, raw };
	}
	const code = Number(pri[1]);
	const base = { facility: code >> 3, severity: code & 7, structuredData: [], raw };
	const body = line.slice(pri[0].length);
	if (body.startsWith('1 ')) {
		const parts = body.slice(2).split(' ');
		const [timestamp, hostname, appName, procId, msgId] = parts;
		if (parts.length >= 6 && parts.slice(0, 5).every(Boolean)) {
			const afterHeader = parts.slice(5).join(' ');
			const parsed = parseStructuredData(afterHeader);
			if (parsed) {
				const text = parsed.rest.startsWith(' ') ? parsed.rest.slice(1) : parsed.rest;
				return {
					...base,
					format: '5424',
					timestamp: nil(timestamp),
					hostname: nil(hostname),
					appName: nil(appName),
					procId: nil(procId),
					msgId: nil(msgId),
					structuredData: parsed.sd,
					message: text.replace(/^\uFEFF/, '')
				};
			}
		}
	}
	const bsd = BSD.exec(body);
	if (bsd) {
		return {
			...base,
			format: '3164',
			timestamp: bsd[1],
			hostname: bsd[2],
			appName: bsd[3],
			procId: bsd[4] || undefined,
			message: bsd[5]!
		};
	}
	return { ...base, format: '3164', message: body };
}

/**
 * Options for {@link syslogReceiver}.
 *
 * @since 1.2.0
 */
export interface SyslogReceiverOptions<Env = unknown> {
	/**
	 * Called once per message, in arrival order. A throw ends the TCP connection or the UDP
	 * flow, so catch what should not stop the stream.
	 */
	onMessage: (message: SyslogMessage, flow: FlowInfo, env: Env) => void | Promise<void>;
	/** Longest TCP message accepted in bytes; a longer one closes the connection (default 16384). */
	maxMessageBytes?: number;
	/** Drops a message from a client that is over its budget; a TCP connection is closed. */
	limiter?: PeerLimiter;
}

/**
 * Builds the handler for a syslog port, over UDP or TCP.
 *
 * A UDP datagram is one message and is never answered. A TCP stream is framed by what its first
 * byte shows (RFC 6587): a digit starts octet-counting (`<length> <message>`), anything else
 * starts LF framing. A trailing CR before the LF is dropped. Syslog over TLS is not served,
 * since a Worker cannot terminate TLS; use a Spectrum edge TLS setting or send plain.
 *
 * @typeParam Env - The Worker's bindings.
 * @typeParam Ctx - The execution context type.
 * @param opts - The message callback, the size cap and an optional limiter.
 * @returns One handler for both the UDP and the TCP route of a port.
 * @since 1.2.0
 * @example
 * ```typescript
 * import { createConnectRouter } from 'edgeport/inbound';
 * import { syslogReceiver } from 'edgeport/syslog';
 *
 * const syslog = syslogReceiver<Env>({
 * 	onMessage: async (m, flow, env) => {
 * 		if (m.severity <= 3) await env.ALERTS.send({ host: m.hostname, text: m.message });
 * 	}
 * });
 * export default {
 * 	connect: createConnectRouter<Env>({ udp: { 514: syslog }, tcp: { 514: syslog } })
 * };
 * ```
 */
export function syslogReceiver<Env = unknown, Ctx = unknown>(
	opts: SyslogReceiverOptions<Env>
): InboundHandler<Env, Ctx> {
	const max = opts.maxMessageBytes ?? 16384;
	const udp = udpResponder<Env, Ctx>(
		async (payload, flow, env) => {
			await opts.onMessage(parseSyslog(decoder.decode(payload).replace(/[\r\n]+$/, '')), flow, env);
		},
		{ limiter: opts.limiter }
	);
	return async (socket, flow, env, ctx) => {
		if (socket.protocol === 'udp') return udp(socket, flow, env, ctx);
		const reader = socket.readable.getReader();
		let buf = new Uint8Array(0);
		let counted: boolean | undefined;
		const deliver = async (bytes: Uint8Array) => {
			if (opts.limiter && !opts.limiter.allow(flow.remoteAddress)) return false;
			await opts.onMessage(parseSyslog(decoder.decode(bytes)), flow, env);
			return true;
		};
		try {
			for (;;) {
				// take every complete message in the buffer
				for (;;) {
					if (counted === undefined) {
						let skip = 0;
						while (skip < buf.length && (buf[skip] === 0x0a || buf[skip] === 0x0d)) skip++;
						buf = buf.slice(skip);
						if (!buf.length) break;
						counted = buf[0]! >= 0x31 && buf[0]! <= 0x39;
					}
					if (counted) {
						const space = buf.indexOf(0x20);
						if (space < 0) {
							if (buf.length > 8) return;
							break;
						}
						const prefix = decoder.decode(buf.subarray(0, space));
						const length = /^\d{1,8}$/.test(prefix) ? Number(prefix) : -1;
						if (length < 0 || length > max) return;
						if (buf.length < space + 1 + length) break;
						const message = buf.slice(space + 1, space + 1 + length);
						buf = buf.slice(space + 1 + length);
						if (!(await deliver(message))) return;
					} else {
						const lf = buf.indexOf(0x0a);
						if (lf < 0) {
							if (buf.length > max) return;
							break;
						}
						let end = lf;
						if (end > 0 && buf[end - 1] === 0x0d) end--;
						const message = buf.slice(0, end);
						buf = buf.slice(lf + 1);
						if (message.length && !(await deliver(message))) return;
					}
				}
				const { value, done } = await reader.read();
				if (done) {
					// a final LF-framed line may arrive without its newline
					if (counted === false && buf.length) await deliver(buf);
					return;
				}
				const next = new Uint8Array(buf.length + value.length);
				next.set(buf);
				next.set(value, buf.length);
				buf = next;
			}
		} finally {
			reader.releaseLock();
			await socket.close().catch(() => {});
		}
	};
}
