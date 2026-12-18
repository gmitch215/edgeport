/**
 * @fileoverview SSH protocol version exchange (RFC 4253 section 4.2).
 *
 * @author Gregory Mitchell
 * @since 1.0.0
 */
import { CLIENT_IDENTIFICATION } from '../../constants.js';
import { ProtocolError } from '../../core/errors.js';
import type { FramedReader, FramedWriter } from '../../core/framing.js';

const encoder = new TextEncoder();

/** Sends our identification line and returns its bytes (V_C or V_S, without CRLF). */
export async function sendIdentification(
	writer: FramedWriter,
	line: string = CLIENT_IDENTIFICATION
): Promise<Uint8Array> {
	await writer.writeLine(line);
	return encoder.encode(line);
}

async function readBoundedLine(reader: FramedReader, max: number): Promise<string> {
	const raw = await reader.readUntil(new Uint8Array([0x0a]), max, 15_000);
	if (raw.length > max) throw new ProtocolError('ssh identification line too long');
	let end = raw.length - 1;
	if (end > 0 && raw[end - 1] === 0x0d) end -= 1;
	return new TextDecoder().decode(raw.subarray(0, end));
}

/**
 * Reads the server identification line (V_S), skipping any preamble lines the server may
 * send before the `SSH-` line.
 *
 * @param reader - The transport reader.
 * @returns The server identification bytes (no CRLF).
 * @throws {ProtocolError} If no valid `SSH-2.0`/`SSH-1.99` line arrives.
 * @since 1.0.0
 */
export async function readIdentification(
	reader: FramedReader,
	opts: { preamble?: number; maxLine?: number } = {}
): Promise<Uint8Array> {
	for (let i = 0; i < (opts.preamble ?? 50); i++) {
		// a bounded read when the peer is untrusted (a server reading a client); RFC 4253 caps the line at 255
		const line = opts.maxLine
			? await readBoundedLine(reader, opts.maxLine)
			: await reader.readLine(15_000);
		if (line.startsWith('SSH-')) {
			if (!line.startsWith('SSH-2.0') && !line.startsWith('SSH-1.99')) {
				throw new ProtocolError(`unsupported SSH protocol version: ${line}`);
			}
			return encoder.encode(line);
		}
	}
	throw new ProtocolError('no SSH identification string received');
}
