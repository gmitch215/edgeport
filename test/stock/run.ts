import { execFile } from 'node:child_process';

// the inbound triggers listen on loopback
export const HOST = '127.0.0.1';

// clients that are not on every machine (dig, logger, ntpdig, stunclient) run from the tools
// image on the host network, so they reach the loopback triggers
export function tool(cmd: string, args: string[]) {
	return run('docker', ['run', '--rm', '--network', 'host', 'edgeport-tools:local', cmd, ...args]);
}

export function run(cmd: string, args: string[]): Promise<{ code: number; out: string }> {
	return new Promise((resolve) => {
		const child = execFile(cmd, args, { timeout: 30000 }, (err, stdout, stderr) => {
			const code = err ? (typeof err.code === 'number' ? err.code : 1) : 0;
			resolve({ code, out: stdout + stderr });
		});
		// curl's telnet:// blocks reading an open stdin and never reaches its --max-time
		child.stdin?.end();
	});
}
