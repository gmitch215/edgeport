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
	server.addEventListener('message', ({ data }) => {
		if (typeof data === 'string') {
			const { cols, rows } = JSON.parse(data) as { cols: number; rows: number };
			void shell.resize(cols, rows);
		} else void shell.write(new Uint8Array(data as ArrayBuffer));
	});
	server.addEventListener('close', () => void ssh.close().catch(() => {}));
	void (async () => {
		for await (const chunk of shell.stdout) server.send(chunk);
		server.close(); // the shell exited
	})();
}

describe('browser terminal (ssh pty over a websocket)', () => {
	it('carries keystrokes, output and resizes, and closes when the shell exits', async () => {
		await using ssh = await connect(base);
		const shell = await ssh.shell({ pty: { cols: 80, rows: 24 } });
		const { 0: client, 1: server } = new WebSocketPair();
		server.accept();
		client.accept();
		bridge(server, ssh, shell);

		// the page side: what xterm.js would draw, and whether the socket closed
		const decoder = new TextDecoder();
		let screen = '';
		let closed = false;
		client.addEventListener('message', ({ data }) => {
			screen += decoder.decode(new Uint8Array(data as ArrayBuffer), { stream: true });
		});
		client.addEventListener('close', () => (closed = true));
		const shows = async (re: RegExp) =>
			(await waitFor(() => re.test(screen.replace(ESCAPES, '')), 10000)) === true;

		expect(await shows(/[$#%>] $/)).toBe(true); // a prompt: the shell has a terminal

		client.send(JSON.stringify({ cols: 132, rows: 50 }));
		client.send(new TextEncoder().encode('stty size\n'));
		expect(await shows(/^50 132\r?$/m)).toBe(true);

		client.send(new TextEncoder().encode('exit\n'));
		expect(await waitFor(() => closed, 10000)).toBe(true);
	});
});
