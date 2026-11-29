import { expect, it } from 'vitest';
import { EdgeportError } from '../../src/core/errors';
import { connectRaw } from '../../src/core/raw';
import { connect } from '../../src/core/socket';

it('connects to openssh and reads the banner line via the framed reader', async () => {
	await using socket = await connect({ hostname: '127.0.0.1', port: 2222 });
	const banner = await socket.reader.readLine(5000);
	expect(banner.startsWith('SSH-2.0')).toBe(true);
});

it('rejects with an EdgeportError when the peer cannot be reached in time', async () => {
	// 127.0.0.1:1 is unused; opening either refuses or never completes - both wrap to EdgeportError
	await expect(
		connect({ hostname: '127.0.0.1', port: 1, connectTimeoutMs: 200 })
	).rejects.toBeInstanceOf(EdgeportError);
});

it('connectRaw reads one chunk of the openssh banner with readSome', async () => {
	await using socket = await connectRaw({ hostname: '127.0.0.1', port: 2222 });
	const chunk = await socket.readSome(4096, 5000);
	expect(new TextDecoder().decode(chunk!).startsWith('SSH-2.0')).toBe(true);
});

it('connectRaw half-closes: redis answers after closeWrite, then the stream ends', async () => {
	await using socket = await connectRaw({ hostname: '127.0.0.1', port: 6379 });
	await socket.write('AUTH testpass\r\nPING\r\n');
	await socket.closeWrite();
	let reply = '';
	for (let c = await socket.readSome(4096, 5000); c; c = await socket.readSome(4096, 5000)) {
		reply += new TextDecoder().decode(c);
	}
	expect(reply).toBe('+OK\r\n+PONG\r\n');
	expect(await socket.readSome(16, 1000)).toBeNull();
});
