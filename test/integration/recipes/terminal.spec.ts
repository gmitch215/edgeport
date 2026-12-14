// recipe: a browser terminal (xterm.js) bridged to an SSH pseudo-terminal over a WebSocket
import { describe, expect, it } from 'vitest';
import { connect, type SshSession, type SshTerminalHandle } from '../../../src/ssh/index';
import { waitFor } from './_helpers';

const base = { hostname: '127.0.0.1', port: 2222, username: 'tester', password: 'testpass' };
// CSI and OSC sequences a shell prints around its prompt (bracketed paste, window titles)
const ESCAPES = /\x1b\[[0-?]*[ -/]*[@-~]|\x1b\][^\x07]*\x07/g;

// the recipe's bridge: keystrokes arrive as binary frames and size changes as JSON text
// frames; the shell's output goes back as binary frames
function bridge(server: WebSocket, ssh: SshSession, shell: SshTerminalHandle): void {
	server.binaryType = 'arraybuffer'; // binary frames otherwise arrive as Blobs
	server.addEventListener('message', ({ data }) => {
		let sent: Promise<void>;
		if (typeof data === 'string') {
			const { cols, rows } = JSON.parse(data) as { cols: number; rows: number };
			sent = shell.resize(cols, rows);
		} else sent = shell.write(new Uint8Array(data as ArrayBuffer));
		sent.catch(() => {}); // input that races the shell's exit has nowhere to go
	});
	server.addEventListener('close', () => void ssh.close().catch(() => {}));
	void (async () => {
		try {
			for await (const chunk of shell.stdout) server.send(chunk);
			await shell.exit; // let the channel finish closing before the socket's close ends ssh
			server.close(1000, 'shell exited');
		} catch {
			// the page went away (send after close) or the ssh connection dropped
			server.close(1011, 'connection lost');
		}
	})();
}

// the page side: what xterm.js would draw, and how the socket closed
function page(client: WebSocket) {
	client.binaryType = 'arraybuffer';
	client.accept();
	const decoder = new TextDecoder();
	const state = { screen: '', closed: null as number | null };
	client.addEventListener('message', ({ data }) => {
		state.screen += decoder.decode(new Uint8Array(data as ArrayBuffer), { stream: true });
	});
	client.addEventListener('close', ({ code }) => (state.closed = code));
	const shows = async (re: RegExp) =>
		(await waitFor(() => re.test(state.screen.replace(ESCAPES, '')), 10000)) === true;
	return { state, shows };
}

describe('browser terminal (ssh pty over a websocket)', () => {
	it('carries keystrokes, output and resizes, and closes when the shell exits', async () => {
		await using ssh = await connect(base);
		const shell = await ssh.shell({ pty: { cols: 80, rows: 24 } });
		const { 0: client, 1: server } = new WebSocketPair();
		server.accept();
		bridge(server, ssh, shell);
		const { state, shows } = page(client);

		expect(await shows(/[$#%>] $/)).toBe(true); // a prompt: the shell has a terminal

		client.send(JSON.stringify({ cols: 132, rows: 50 }));
		client.send(new TextEncoder().encode('stty size\n'));
		expect(await shows(/^50 132\r?$/m)).toBe(true);

		client.send(new TextEncoder().encode('exit\n'));
		expect(await waitFor(() => state.closed, 10000)).toBe(1000);
		expect((await shell.exit).code).toBe(0);
	});

	it('closes the ssh session when the page goes away mid-shell', async () => {
		await using ssh = await connect(base);
		const shell = await ssh.shell({ pty: true });
		const { 0: client, 1: server } = new WebSocketPair();
		server.accept();
		bridge(server, ssh, shell);
		const { shows } = page(client);
		expect(await shows(/[$#%>] $/)).toBe(true);

		client.close(1001, 'tab closed');
		// the bridge closes ssh, which fails the open shell; that must end quietly, not as an
		// unhandled rejection from the output loop
		const exit = await shell.exit;
		expect(exit.code).toBeNull();
	});
});
