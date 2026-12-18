/**
 * @fileoverview Public SSH client API for the Cloudflare Workers runtime.
 *
 * Open a stateful {@link SshSession} with {@link connect} (usable via `await using`), or
 * run a single command with the {@link exec} one-shot. All transport, key exchange,
 * authentication, and channel handling sit behind this surface; the only runtime
 * dependency is the private core socket.
 *
 * Supported algorithms: curve25519-sha256 / ecdh-sha2-nistp256 key exchange; Ed25519,
 * ECDSA-P256, and RSA-SHA2 host/user keys; aes-gcm@openssh.com, chacha20-poly1305@openssh.com,
 * and aes-ctr+hmac-sha2 ciphers. chacha20-poly1305 is assembled from @noble/ciphers since
 * Workers WebCrypto lacks it.
 *
 * @example
 * ```typescript
 * import { exec } from 'edgeport/ssh';
 *
 * const { stdout, code } = await exec({
 *   hostname: 'example.com',
 *   username: 'deploy',
 *   privateKey: { pem: PRIVATE_KEY_PEM },
 *   command: 'uname -a'
 * });
 * console.log(code, new TextDecoder().decode(stdout));
 * ```
 *
 * @author Gregory Mitchell
 * @since 1.0.0
 */
import { authenticate, type KeyboardPrompt } from '../auth/index.js';
import { ProtocolError } from '../core/errors.js';
import { connect as coreConnect } from '../core/socket.js';
import { concatBytes } from '../crypto/primitives.js';
import type { AlgorithmPrefs } from '../kex/kexinit.js';
import { toBase64 } from '../util/index.js';
import {
	SshConnection,
	type ChannelExit,
	type SshChannel,
	type SshForwardHandler,
	type SshPtyOptions
} from './connection.js';
import { assertSafeDeletePath, shellQuote } from './shell-quote.js';
import { SshTransport, type HostKeyVerifier } from './transport/transport.js';

export type { KeyboardPrompt } from '../auth/index.js';
export { TerminalMode } from '../constants.js';
export type {
	ChannelExit,
	SshForwardHandler,
	SshPtyOptions,
	SshTerminalModes
} from './connection.js';
export type { HostKeyVerifier } from './transport/transport.js';

/**
 * A remote (`-R`) listener opened by {@link SshSession.forwardIn}.
 *
 * @since 1.2.0
 */
export interface SshRemoteForward {
	/** The port the server is listening on. */
	readonly port: number;
	/** Stops the listener; connections already carried stay open until they end. */
	cancel(): Promise<void>;
}

/** Per-connection algorithm preference overrides. */
export type SshAlgorithmPrefs = AlgorithmPrefs;

/** Options for {@link connect} and {@link exec}. */
export interface SshConnectOptions {
	/** Host to connect to. */
	hostname: string;
	/** TCP port (default 22). */
	port?: number;
	/** Login username. */
	username: string;
	/** Password for password authentication. */
	password?: string;
	/** Private key for publickey authentication (PKCS8 PEM or an extractable CryptoKey). */
	privateKey?:
		| {
				/** The private key text, PKCS#8 or OpenSSH format. */
				pem: string;
				/** Decrypts an encrypted key. */
				passphrase?: string;
		  }
		| CryptoKey;
	/** Callback answering keyboard-interactive prompts. */
	onKeyboardInteractive?: (prompts: KeyboardPrompt[]) => Promise<string[]>;
	/** Host-key pinning hook (TOFU if omitted; the host signature is always verified). */
	hostKey?: HostKeyVerifier;
	/** Algorithm preference overrides (e.g. to force a cipher). */
	algorithms?: SshAlgorithmPrefs;
	/** Connect timeout in milliseconds. */
	timeoutMs?: number;
	/** Auto re-exchange keys after roughly this many bytes (default 1 GiB; 0 disables). */
	rekeyThresholdBytes?: number;
	/**
	 * Sends a `keepalive@openssh.com` request this often while connected, like OpenSSH's
	 * `ServerAliveInterval`: an integer number of milliseconds up to 2147483647 (the longest a
	 * timer can wait), or 0 to send none (the default). It keeps an idle connection open through
	 * NAT and firewalls, and closes it once the server stops answering (see
	 * {@link keepaliveCountMax}). In a Durable Object it keeps the object in memory, and billed for
	 * duration, as long as the session is open; see ADVANCED_USAGE.md, "Long-Lived SSH in a
	 * Durable Object".
	 *
	 * @since 1.1.1
	 */
	keepaliveIntervalMs?: number;
	/**
	 * Keepalive intervals in a row that may pass without a packet from the server before the
	 * connection is closed, like OpenSSH's `ServerAliveCountMax`: a positive integer (default 3).
	 * As in OpenSSH, any packet counts, not only a keepalive reply, so a busy connection or a key
	 * re-exchange in progress is never mistaken for a silent server.
	 *
	 * @since 1.1.1
	 */
	keepaliveCountMax?: number;
}

/** The result of running a command to completion. */
export interface ExecResult {
	/** Raw standard-output bytes. */
	stdout: Uint8Array;
	/** Raw standard-error bytes. */
	stderr: Uint8Array;
	/** The command's exit status (0 on success). */
	code: number;
	/**
	 * {@link stdout} decoded as UTF-8, for the common text-output case so callers do not build a
	 * `TextDecoder` themselves. The raw bytes remain on {@link stdout}.
	 *
	 * @since 1.0.4
	 */
	stdoutText: string;
	/**
	 * {@link stderr} decoded as UTF-8. The raw bytes remain on {@link stderr}.
	 *
	 * @since 1.0.4
	 */
	stderrText: string;
	/**
	 * Splits {@link stdoutText} into lines (a single trailing newline is dropped, so a clean
	 * one-line output yields exactly one entry). The basis for the line accessors below.
	 *
	 * @returns The stdout lines.
	 * @since 1.0.4
	 */
	lines(): string[];
	/**
	 * The first line of stdout, or `''` if there was no output.
	 *
	 * @returns The first line.
	 * @since 1.0.4
	 */
	firstLine(): string;
	/**
	 * The last line of stdout, or `''` if there was no output - handy for commands whose result is
	 * the final line (e.g. `id -u`, `hostname`).
	 *
	 * @returns The last line.
	 * @since 1.0.4
	 */
	lastLine(): string;
	/**
	 * The stdout line at `index` (0-based; a negative index counts from the end, like `Array.at`),
	 * or `undefined` if out of range.
	 *
	 * @param index - The line index.
	 * @returns The line, or `undefined`.
	 * @since 1.0.4
	 */
	lineAt(index: number): string | undefined;
	/**
	 * The first `n` lines of stdout (fewer if there are fewer).
	 *
	 * @param n - How many leading lines to take.
	 * @returns Up to `n` lines from the start.
	 * @since 1.0.4
	 */
	firstLines(n: number): string[];
	/**
	 * The last `n` lines of stdout (fewer if there are fewer).
	 *
	 * @param n - How many trailing lines to take.
	 * @returns Up to `n` lines from the end.
	 * @since 1.0.4
	 */
	lastLines(n: number): string[];
}

/**
 * A live duplex channel (interactive shell or subsystem).
 *
 * Reading drives the channel's flow control (RFC 4254 section 5.2): unread `stdout` and
 * `stderr` together, plus what the server may still send, never exceed one 2 MiB receive
 * window, so once 2 MiB is waiting the server pauses until it is read. Read both streams, or
 * `cancel()` the one you do not need so its data is dropped instead (see ADVANCED_USAGE.md,
 * "Reading SSH Channel Output").
 */
export interface SshChannelHandle extends AsyncDisposable {
	/** The remote stdout; reading it lets the server send more. */
	readonly stdout: ReadableStream<Uint8Array>;
	/** The remote stderr; read or `cancel()` it, as unread stderr holds stdout back too. */
	readonly stderr: ReadableStream<Uint8Array>;
	/**
	 * Writes to the channel's stdin. A string is UTF-8 encoded, so callers do not build a
	 * `TextEncoder`; pass a {@link Uint8Array} for binary input.
	 *
	 * @param data - The stdin data (string or bytes).
	 */
	write(data: Uint8Array | string): Promise<void>;
	/** Signals end of input (closes the remote stdin). */
	eof(): Promise<void>;
	/** Resolves when the channel closes, with the exit status if the server sent one. */
	readonly exit: Promise<ChannelExit>;
	/** Closes the channel. */
	close(): Promise<void>;
}

/**
 * The channel handle {@link SshTerminalSession.shell} and {@link SshTerminalSession.execStream}
 * return when given options: a {@link SshChannelHandle} that can also report terminal size changes when it
 * carries a pseudo-terminal. On a pseudo-terminal the remote side writes its stderr to the
 * terminal too, so it arrives on `stdout`.
 *
 * @since 1.1.1
 */
export interface SshTerminalHandle extends SshChannelHandle {
	/**
	 * Tells the server the terminal changed size (an RFC 4254 section 6.7 `window-change`), so
	 * the remote pty is resized and its programs receive `SIGWINCH`. It only has an effect on a
	 * channel opened with a `pty`; servers ignore it otherwise. No reply is awaited, and nothing
	 * is sent once the channel is closing.
	 *
	 * @param cols - Width in character columns.
	 * @param rows - Height in rows.
	 * @param width - Width in pixels (default 0, which leaves it unspecified).
	 * @param height - Height in pixels (default 0, which leaves it unspecified).
	 * @returns Nothing once the request is sent.
	 * @throws {ProtocolError} If a size is not an integer from 0 to 4294967295.
	 * @since 1.1.1
	 * @example
	 * ```typescript
	 * await using shell = await ssh.shell({ pty: { cols: 80, rows: 24 } });
	 * await shell.resize(120, 40); // e.g. from xterm.js onResize
	 * ```
	 */
	resize(cols: number, rows: number, width?: number, height?: number): Promise<void>;
}

/**
 * Options for {@link SshTerminalSession.shell} and {@link SshTerminalSession.execStream}.
 *
 * @since 1.1.1
 */
export interface SshTerminalOptions {
	/**
	 * Requests a pseudo-terminal before the shell or command starts: `true` for the
	 * {@link SshPtyOptions} defaults (`xterm-256color`, 80x24), or the settings to use. Default
	 * none.
	 */
	pty?: boolean | SshPtyOptions;
}

/**
 * What {@link SshSession.stat} reports about a remote path.
 *
 * @since 1.0.2
 */
export interface SshFileStat {
	/** Size in bytes. */
	size: number;
	/** The file mode bits, including the file type. */
	mode: number;
	/** Modification time in seconds since the Unix epoch. */
	mtime: number;
	/** Whether the path is a directory. */
	isDirectory: boolean;
	/** Whether the path is a symbolic link. */
	isSymlink: boolean;
}

/**
 * One filesystem row from {@link SshSession.df}.
 *
 * @since 1.0.2
 */
export interface SshDiskUsage {
	/** The device or filesystem name. */
	filesystem: string;
	/** Total size in kibibytes. */
	sizeKb: number;
	/** Used space in kibibytes. */
	usedKb: number;
	/** Available space in kibibytes. */
	availKb: number;
	/** Use percentage, 0 to 100. */
	usePercent: number;
	/** The mount point. */
	mountedOn: string;
}

/** A stateful SSH session. */
export interface SshSession extends AsyncDisposable {
	/** Runs a command and resolves with its captured output and exit code. */
	exec(command: string): Promise<ExecResult>;
	/**
	 * Opens an interactive shell channel without a terminal: the shell reads plain stdin and
	 * prints no prompt. {@link SshTerminalSession.shell}, on the session {@link connect} returns,
	 * also takes `pty` for one a browser terminal can drive.
	 *
	 * @returns The live channel handle.
	 * @throws {ConnectionError} If the channel cannot be opened.
	 * @throws {ProtocolError} If the server rejects the shell request.
	 * @since 1.0.0
	 */
	shell(): Promise<SshChannelHandle>;
	/**
	 * Runs a command on a fresh session channel and returns the live duplex handle without
	 * waiting for it to finish, so you can stream `write()` to its stdin, read `stdout`/
	 * `stderr` as they arrive, and `await` its `exit`. Use this when you need to interact
	 * with the command (feed it stdin, react to partial output) rather than just collect a
	 * final result - {@link exec} is the collect-to-completion shortcut over this.
	 *
	 * @param command - The command line to run (interpreted by the remote login shell).
	 * @returns The live channel handle.
	 * @throws {ConnectionError} If the channel cannot be opened.
	 * @throws {ProtocolError} If the server rejects the exec request.
	 * @since 1.0.2
	 * @example
	 * ```typescript
	 * await using ssh = await connect({ hostname: 'h', username: 'u', password: 'p' });
	 * await using ch = await ssh.execStream('cat'); // echoes stdin back on stdout
	 * await ch.write(new TextEncoder().encode('hello\n'));
	 * await ch.eof();
	 * const reader = ch.stdout.getReader();
	 * const { value } = await reader.read();
	 * console.log(new TextDecoder().decode(value)); // "hello"
	 * await ch.exit;
	 * ```
	 */
	execStream(command: string): Promise<SshChannelHandle>;
	/** Opens a subsystem channel (e.g. `sftp`). */
	subsystem(name: string): Promise<SshChannelHandle>;
	/**
	 * Opens a `direct-tcpip` tunnel: the server connects to `host:port` on your behalf and
	 * pipes the bytes back over a duplex channel (the `-L`-style reach-through). Use it to
	 * reach a service - a database, an internal API - that sits behind an SSH bastion.
	 *
	 * @param host - The target host the server should connect to.
	 * @param port - The target port.
	 * @returns A duplex channel: `stdout` is inbound bytes, `write()` sends outbound.
	 * @throws {ConnectionError} If the server refuses the forward (e.g. policy/host unreachable).
	 * @since 1.0.0
	 * @example
	 * ```typescript
	 * await using ssh = await connect({ hostname: 'bastion', username: 'u', password: p });
	 * await using pg = await ssh.forwardOut('10.0.0.5', 5432); // reach internal Postgres
	 * await pg.write(startupPacket);
	 * for await (const chunk of pg.stdout) handle(chunk);
	 * ```
	 */
	forwardOut(host: string, port: number): Promise<SshChannelHandle>;
	/**
	 * Asks the server to listen on `bindAddress:bindPort` and carry each connection back over
	 * this session (the `-R` remote forward). Each connection arrives as a channel for `handler`,
	 * which reads `stdout` and writes to it like any other channel. Pass port `0` to let the
	 * server choose; the returned listener reports the port it bound.
	 *
	 * @param bindAddress - The address the server listens on, for example `127.0.0.1`.
	 * @param bindPort - The port to listen on, or 0 for a server-chosen port.
	 * @param handler - Receives the channel for each forwarded connection.
	 * @returns The bound port and a `cancel` that stops the listener.
	 * @throws {ProtocolError} If the server refuses the forward (its `AllowTcpForwarding` or
	 *   `GatewayPorts` policy).
	 * @since 1.2.0
	 * @example
	 * ```typescript
	 * await using ssh = await connect({ hostname: 'h', username: 'u', password: 'p' });
	 * const fwd = await ssh.forwardIn('127.0.0.1', 0, async (ch) => {
	 * 	for await (const chunk of ch.stdout) await ch.write(chunk); // echo
	 * });
	 * console.log('server listens on', fwd.port);
	 * ```
	 */
	forwardIn(
		bindAddress: string,
		bindPort: number,
		handler: SshForwardHandler
	): Promise<SshRemoteForward>;
	/** Forces a key re-exchange now; resolves when new keys are installed. */
	rekey(): Promise<void>;
	/**
	 * Runs a command, decodes its stdout as UTF-8, and returns it. Throws when the command
	 * exits nonzero, putting the exit code and the decoded stderr in the error message.
	 *
	 * The command is interpreted by the remote login shell, so quote/escape it yourself if
	 * it interpolates untrusted values (the typed helpers like {@link mkdirp} do this for
	 * you via single-quote wrapping).
	 *
	 * The typed helpers ({@link mkdirp}/{@link rm}/{@link chmod}/{@link stat}/{@link df}/
	 * {@link which}/{@link readTextFile}/{@link writeTextFile}/{@link spawnDetached}) assume a
	 * POSIX shell, so they work against Linux, macOS, and other Unix remotes (`stat` and
	 * `spawnDetached` handle the GNU/BSD differences). For a Windows (`cmd.exe`/PowerShell) or
	 * other non-POSIX remote, use `run`/`exec`/`execStream` directly with native commands.
	 *
	 * @param command - The command line to run.
	 * @param opts - `trim` strips leading/trailing whitespace from stdout (default `true`).
	 * @returns The command's decoded stdout.
	 * @throws {ProtocolError} If the command exits with a nonzero code.
	 * @since 1.0.2
	 * @example
	 * ```typescript
	 * await using ssh = await connect({ hostname: 'h', username: 'u', password: 'p' });
	 * const host = await ssh.run('hostname');
	 * ```
	 */
	run(command: string, opts?: { trim?: boolean }): Promise<string>;
	/**
	 * Runs a command and reports whether it succeeded (exit code `0`). Never throws on a
	 * nonzero exit - that maps to `false` - so it reads cleanly as a predicate.
	 *
	 * @param command - The command line to run.
	 * @returns `true` if the command exited `0`, else `false`.
	 * @since 1.0.2
	 * @example
	 * ```typescript
	 * if (await ssh.test('command -v docker')) console.log('docker present');
	 * ```
	 */
	test(command: string): Promise<boolean>;
	/**
	 * Reports whether a filesystem path exists (runs `test -e` on the quoted path).
	 *
	 * @param path - The path to check.
	 * @returns `true` if the path exists, else `false`.
	 * @since 1.0.2
	 */
	exists(path: string): Promise<boolean>;
	/**
	 * Creates a directory and any missing parents (`mkdir -p`).
	 *
	 * @param path - The directory to create.
	 * @param opts - `mode` sets the octal permission bits (passed as `mkdir -m`).
	 * @returns Nothing on success.
	 * @throws {ProtocolError} If `mkdir` exits nonzero.
	 * @since 1.0.2
	 * @example
	 * ```typescript
	 * await ssh.mkdirp('/srv/app/releases', { mode: 0o755 });
	 * ```
	 */
	mkdirp(path: string, opts?: { mode?: number }): Promise<void>;
	/**
	 * Removes one or more paths (`rm`). Each target is checked by an internal guard that
	 * refuses empty, `/`, `~`, `.`, and `..`, then the paths are passed after `--` so a
	 * leading-dash name cannot be read as a flag.
	 *
	 * @param path - A path or array of paths to remove.
	 * @param opts - `recursive` adds `-r`; `force` adds `-f`.
	 * @returns Nothing on success.
	 * @throws {ProtocolError} If any target is a refused dangerous path, or `rm` exits nonzero.
	 * @since 1.0.2
	 * @example
	 * ```typescript
	 * await ssh.rm('/tmp/build', { recursive: true, force: true });
	 * ```
	 */
	rm(path: string | string[], opts?: { recursive?: boolean; force?: boolean }): Promise<void>;
	/**
	 * Changes permission bits on one or more paths (`chmod`). A numeric `mode` is rendered
	 * as octal; a string mode (e.g. `'u+x'`) is passed through. Paths follow `--`.
	 *
	 * @param path - A path or array of paths.
	 * @param mode - Numeric mode (rendered octal) or a symbolic/string mode.
	 * @param opts - `recursive` adds `-R`.
	 * @returns Nothing on success.
	 * @throws {ProtocolError} If `chmod` exits nonzero.
	 * @since 1.0.2
	 * @example
	 * ```typescript
	 * await ssh.chmod('/srv/app/run.sh', 0o755);
	 * ```
	 */
	chmod(
		path: string | string[],
		mode: number | string,
		opts?: { recursive?: boolean }
	): Promise<void>;
	/**
	 * Stats a single path. Portable across GNU (Linux) `stat -c` and BSD (macOS) `stat -f`:
	 * it tries the GNU form and falls back to the BSD form, then normalizes both.
	 *
	 * @param path - The path to stat.
	 * @returns Size in bytes, numeric `mode` (the full `st_mode`), `mtime` in epoch seconds,
	 *   and `isDirectory`/`isSymlink` flags.
	 * @throws {ProtocolError} If `stat` exits nonzero (e.g. the path does not exist).
	 * @since 1.0.2
	 */
	stat(path: string): Promise<SshFileStat>;
	/**
	 * Reports filesystem usage via `df -Pk` (POSIX 1K-block columns).
	 *
	 * @param path - Optional path to limit the report to its filesystem.
	 * @returns One row per filesystem with sizes in kibibytes and the use percentage.
	 * @throws {ProtocolError} If `df` exits nonzero.
	 * @since 1.0.2
	 */
	df(path?: string): Promise<SshDiskUsage[]>;
	/**
	 * Resolves the path of an executable on the remote `PATH` (`command -v`).
	 *
	 * @param name - The command/executable name to look up.
	 * @returns The resolved path, or `null` if not found.
	 * @since 1.0.2
	 */
	which(name: string): Promise<string | null>;
	/**
	 * Reads a text file (`cat`) and returns its contents undecorated (no trimming).
	 *
	 * @param path - The file to read.
	 * @returns The file's contents decoded as UTF-8.
	 * @throws {ProtocolError} If `cat` exits nonzero (e.g. the file does not exist).
	 * @since 1.0.2
	 */
	readTextFile(path: string): Promise<string>;
	/**
	 * Writes text to a file by streaming the bytes to `cat`'s stdin, so the payload is never
	 * shell-quoted. Truncates by default; `append` appends instead (`cat >>`).
	 *
	 * @param path - The file to write.
	 * @param content - The text to write (UTF-8 encoded onto stdin).
	 * @param opts - `append` appends rather than truncating.
	 * @returns Nothing on success.
	 * @throws {ProtocolError} If the write command exits nonzero.
	 * @since 1.0.2
	 * @example
	 * ```typescript
	 * await ssh.writeTextFile('/srv/app/.env', 'PORT=8080\n');
	 * ```
	 */
	writeTextFile(path: string, content: string, opts?: { append?: boolean }): Promise<void>;
	/**
	 * Launches a command detached so it outlives the SSH channel, with stdin closed and
	 * stdout/stderr redirected (default `/dev/null`). Uses `nohup` (POSIX; works on Linux and
	 * macOS, unlike the Linux-only `setsid`). Returns once the launcher returns; it does not
	 * wait for the spawned process.
	 *
	 * @param command - The command to run in the background.
	 * @param opts - `stdout`/`stderr` redirect targets (default `/dev/null`).
	 * @returns Nothing once the process is launched.
	 * @throws {ProtocolError} If the launcher exits nonzero.
	 * @since 1.0.2
	 * @example
	 * ```typescript
	 * await ssh.spawnDetached('/srv/app/worker', { stdout: '/var/log/worker.log' });
	 * ```
	 */
	spawnDetached(command: string, opts?: { stdout?: string; stderr?: string }): Promise<void>;
	/** Closes the session and underlying transport. */
	close(): Promise<void>;
}

/**
 * The session {@link connect} returns: an {@link SshSession} whose `shell()` and `execStream()`
 * also take {@link SshTerminalOptions}, to run on a pseudo-terminal. Called without options they
 * behave, and are typed, exactly as on {@link SshSession}, which keeps its 1.1.0 shape so
 * existing implementations of it still compile.
 *
 * @since 1.1.1
 */
export interface SshTerminalSession extends SshSession {
	/** Opens an interactive shell channel without a terminal, as {@link SshSession.shell}. */
	shell(): Promise<SshChannelHandle>;
	/**
	 * Opens an interactive shell channel, on a pseudo-terminal when `opts.pty` is set.
	 *
	 * A pseudo-terminal (an RFC 4254 section 6.2 `pty-req`) gives prompts, echo, line editing,
	 * job control, and full-screen programs - what a browser terminal such as xterm.js drives.
	 * Report later size changes with {@link SshTerminalHandle.resize}. If the pty or shell
	 * request fails, the channel is closed before the error is thrown.
	 *
	 * @param opts - Whether and how to request a pseudo-terminal.
	 * @returns The live channel handle.
	 * @throws {ConnectionError} If the channel cannot be opened.
	 * @throws {ProtocolError} If the server rejects the pty or shell request, or a pty setting is
	 *   out of range.
	 * @since 1.1.1
	 * @example
	 * ```typescript
	 * await using ssh = await connect({ hostname: 'h', username: 'u', password: 'p' });
	 * await using shell = await ssh.shell({ pty: { term: 'xterm-256color', cols: 120, rows: 40 } });
	 * await shell.write('top\n');
	 * await shell.resize(160, 50); // the terminal grew
	 * ```
	 */
	shell(opts?: SshTerminalOptions): Promise<SshTerminalHandle>;
	/** Runs a command on a fresh session channel, as {@link SshSession.execStream}. */
	execStream(command: string): Promise<SshChannelHandle>;
	/**
	 * Runs a command like {@link execStream}, on a pseudo-terminal when `opts.pty` is set - like
	 * `ssh -t host command`. The terminal merges stderr into stdout. If the pty or exec request
	 * fails, the channel is closed before the error is thrown.
	 *
	 * @param command - The command line to run (interpreted by the remote login shell).
	 * @param opts - Whether and how to request a pseudo-terminal.
	 * @returns The live channel handle.
	 * @throws {ConnectionError} If the channel cannot be opened.
	 * @throws {ProtocolError} If the server rejects the pty or exec request, or a pty setting is
	 *   out of range.
	 * @since 1.1.1
	 * @example
	 * ```typescript
	 * await using top = await ssh.execStream('top', { pty: { cols: 120, rows: 40 } });
	 * ```
	 */
	execStream(command: string, opts?: SshTerminalOptions): Promise<SshTerminalHandle>;
}

// shared codecs for the command helpers
const textDecoder = new TextDecoder();
const textEncoder = new TextEncoder();

// splits captured output into lines, dropping the empty element a single trailing newline leaves
function splitLines(text: string): string[] {
	if (text.length === 0) return [];
	const lines = text.split(/\r?\n/);
	if (lines[lines.length - 1] === '') lines.pop();
	return lines;
}

/**
 * Builds an {@link ExecResult} from captured output, attaching the decoded-text fields and the
 * line accessors. Used by {@link SshSession.exec} and the sudo helpers so the conveniences live
 * in one place.
 *
 * @param stdout - Raw standard-output bytes.
 * @param stderr - Raw standard-error bytes.
 * @param code - The exit status.
 * @returns The assembled result.
 * @internal
 */
export function _makeExecResult(stdout: Uint8Array, stderr: Uint8Array, code: number): ExecResult {
	const stdoutText = textDecoder.decode(stdout);
	const stderrText = textDecoder.decode(stderr);
	const lines = splitLines(stdoutText);
	return {
		stdout,
		stderr,
		code,
		stdoutText,
		stderrText,
		lines: () => lines.slice(),
		firstLine: () => lines[0] ?? '',
		lastLine: () => lines[lines.length - 1] ?? '',
		lineAt: (index: number) => lines.at(index),
		firstLines: (n: number) => lines.slice(0, Math.max(0, n)),
		lastLines: (n: number) => (n <= 0 ? [] : lines.slice(-n))
	};
}

/** @internal collects a readable stream of bytes into a single buffer. */
export async function collect(stream: ReadableStream<Uint8Array>): Promise<Uint8Array> {
	const reader = stream.getReader();
	const chunks: Uint8Array[] = [];
	for (;;) {
		const { value, done } = await reader.read();
		if (done) break;
		if (value) chunks.push(value);
	}
	return concatBytes(...chunks);
}

/**
 * Computes the OpenSSH SHA-256 fingerprint of a raw SSH key blob.
 *
 * This is the `SHA256:...` form that `ssh-keygen -l` prints and that servers advertise for
 * host-key pinning: the base64 (standard alphabet, no `=` padding) of the SHA-256 digest of
 * the wire-encoded key. Pass the raw key bytes a {@link HostKeyVerifier} receives to derive a
 * stable fingerprint to compare against a trusted value (trust-on-first-use, then pin).
 *
 * @param key - The raw SSH key blob (the bytes handed to {@link HostKeyVerifier.verify}).
 * @returns The fingerprint string, e.g. `SHA256:n3b0K...` (43 base64 chars after the prefix).
 * @since 1.0.4
 * @example
 * ```typescript
 * import { connect, fingerprint } from 'edgeport/ssh';
 *
 * const session = await connect({
 * 	hostname: 'box',
 * 	username: 'u',
 * 	password: pw,
 * 	hostKey: {
 * 		async verify(_type, key) {
 * 			const fp = await fingerprint(key);
 * 			return fp === trustedFingerprint; // pin against a stored value
 * 		}
 * 	}
 * });
 * ```
 */
export async function fingerprint(key: Uint8Array): Promise<string> {
	const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', key as BufferSource));
	return `SHA256:${toBase64(digest, { pad: false })}`;
}

/** @internal the concrete session; exported only so unit tests can exercise the helpers. */
export class Session implements SshTerminalSession {
	constructor(private readonly conn: SshConnection) {}

	async exec(command: string): Promise<ExecResult> {
		const ch = await this.conn.openSession();
		await ch.exec(command);
		const [stdout, stderr] = await Promise.all([collect(ch.stdout), collect(ch.stderr)]);
		const { code } = await ch.exit;
		await ch.close().catch(() => {});
		return _makeExecResult(stdout, stderr, code ?? 0);
	}

	shell(): Promise<SshChannelHandle>;
	shell(opts?: SshTerminalOptions): Promise<SshTerminalHandle>;
	shell(opts?: SshTerminalOptions): Promise<SshTerminalHandle> {
		return this.#start(opts, (ch) => ch.shell());
	}

	execStream(command: string): Promise<SshChannelHandle>;
	execStream(command: string, opts?: SshTerminalOptions): Promise<SshTerminalHandle>;
	execStream(command: string, opts?: SshTerminalOptions): Promise<SshTerminalHandle> {
		return this.#start(opts, (ch) => ch.exec(command));
	}

	// opens a session channel, requests the pty if asked, then starts it; a failed step closes
	// the channel instead of leaving it open on the server
	async #start(
		opts: SshTerminalOptions | undefined,
		start: (ch: SshChannel) => Promise<void>
	): Promise<SshTerminalHandle> {
		const ch = await this.conn.openSession();
		try {
			if (opts?.pty) await ch.pty(opts.pty === true ? {} : opts.pty);
			await start(ch);
			return ch;
		} catch (err) {
			await ch.close().catch(() => {});
			throw err;
		}
	}

	rekey(): Promise<void> {
		return this.conn.rekey();
	}

	async run(command: string, opts?: { trim?: boolean }): Promise<string> {
		const { stdout, stderr, code } = await this.exec(command);
		if (code !== 0) {
			const err = textDecoder.decode(stderr).trim();
			throw new ProtocolError(`command exited ${code}: ${command}${err ? ` - ${err}` : ''}`, {
				protocol: 'ssh'
			});
		}
		const out = textDecoder.decode(stdout);
		return opts?.trim === false ? out : out.trim();
	}

	async test(command: string): Promise<boolean> {
		const { code } = await this.exec(command);
		return code === 0;
	}

	exists(path: string): Promise<boolean> {
		return this.test(`test -e ${shellQuote(path)}`);
	}

	async mkdirp(path: string, opts?: { mode?: number }): Promise<void> {
		const mode = opts?.mode !== undefined ? ` -m ${opts.mode.toString(8)}` : '';
		await this.run(`mkdir -p${mode} ${shellQuote(path)}`);
	}

	async rm(
		path: string | string[],
		opts?: { recursive?: boolean; force?: boolean }
	): Promise<void> {
		const paths = Array.isArray(path) ? path : [path];
		for (const p of paths) assertSafeDeletePath(p);
		const flags = `${opts?.recursive ? ' -r' : ''}${opts?.force ? ' -f' : ''}`;
		const quoted = paths.map(shellQuote).join(' ');
		await this.run(`rm${flags} -- ${quoted}`);
	}

	async chmod(
		path: string | string[],
		mode: number | string,
		opts?: { recursive?: boolean }
	): Promise<void> {
		const paths = Array.isArray(path) ? path : [path];
		const m = typeof mode === 'number' ? mode.toString(8) : mode;
		const flags = opts?.recursive ? ' -R' : '';
		const quoted = paths.map(shellQuote).join(' ');
		await this.run(`chmod${flags} ${m} -- ${quoted}`);
	}

	async stat(path: string): Promise<SshFileStat> {
		const q = shellQuote(path);
		// portable stat: GNU `-c` first, BSD (macOS) `-f` as the fallback. each branch prints a
		// leading tag (g/b) so we know the mode's base - GNU %f is hex, BSD %p is octal. type
		// words match after lowercasing ("directory", "symbolic link") on both.
		const out = await this.run(
			`stat -c 'g %s %f %Y %F' ${q} 2>/dev/null || stat -f 'b %z %p %m %HT' ${q}`
		);
		const parts = out.split(/\s+/);
		const size = Number(parts[1]);
		const mode = parseInt(parts[2] ?? '', parts[0] === 'b' ? 8 : 16);
		const mtime = Number(parts[3]);
		const type = parts.slice(4).join(' ').toLowerCase();
		return {
			size,
			mode,
			mtime,
			isDirectory: type === 'directory',
			isSymlink: type.includes('symbolic link')
		};
	}

	async df(path?: string): Promise<SshDiskUsage[]> {
		const arg = path !== undefined ? ` ${shellQuote(path)}` : '';
		const out = await this.run(`df -Pk${arg}`);
		const lines = out.split('\n').filter((l) => l.trim() !== '');
		// drop the header row; POSIX columns are fixed: fs, 1K-blocks, used, avail, use%, mount
		return lines.slice(1).map((line) => {
			const c = line.split(/\s+/);
			return {
				filesystem: c[0] ?? '',
				sizeKb: Number(c[1]),
				usedKb: Number(c[2]),
				availKb: Number(c[3]),
				usePercent: Number((c[4] ?? '').replace('%', '')),
				mountedOn: c.slice(5).join(' ')
			};
		});
	}

	async which(name: string): Promise<string | null> {
		const { stdout, code } = await this.exec(`command -v ${shellQuote(name)}`);
		if (code !== 0) return null;
		return textDecoder.decode(stdout).trim();
	}

	readTextFile(path: string): Promise<string> {
		return this.run(`cat -- ${shellQuote(path)}`, { trim: false });
	}

	async writeTextFile(path: string, content: string, opts?: { append?: boolean }): Promise<void> {
		const redirect = opts?.append ? '>>' : '>';
		// feed bytes via stdin so the payload is never shell-quoted
		const ch = await this.execStream(`cat ${redirect} ${shellQuote(path)}`);
		try {
			await ch.write(textEncoder.encode(content));
			await ch.eof();
			const { code } = await ch.exit;
			if (code !== 0 && code !== null)
				throw new ProtocolError(`writeTextFile exited ${code}: ${path}`, {
					protocol: 'ssh'
				});
		} finally {
			await ch.close().catch(() => {});
		}
	}

	async spawnDetached(command: string, opts?: { stdout?: string; stderr?: string }): Promise<void> {
		const out = opts?.stdout ?? '/dev/null';
		const err = opts?.stderr ?? '/dev/null';
		// nohup (ignores SIGHUP) + redirected stdio + & so the child outlives the channel;
		// nohup is POSIX (linux + macos), setsid is linux-only
		await this.run(`nohup sh -c ${shellQuote(command)} >${out} 2>${err} </dev/null &`);
	}

	async subsystem(name: string): Promise<SshChannelHandle> {
		const ch = await this.conn.openSession();
		await ch.subsystem(name);
		return ch;
	}

	forwardOut(host: string, port: number): Promise<SshChannelHandle> {
		return this.conn.openDirectTcpip(host, port);
	}

	async forwardIn(
		bindAddress: string,
		bindPort: number,
		handler: SshForwardHandler
	): Promise<SshRemoteForward> {
		const { port, cancel } = await this.conn.forwardIn(bindAddress, bindPort, handler);
		return { port, cancel };
	}

	close(): Promise<void> {
		return this.conn.close();
	}

	[Symbol.asyncDispose](): Promise<void> {
		return this.close();
	}
}

/**
 * Opens an SSH session: connects, runs the transport handshake, authenticates, and
 * returns a session ready for {@link SshSession.exec}, {@link SshSession.shell}, or
 * {@link SshSession.subsystem}.
 *
 * @param opts - Connection and authentication options.
 * @returns The authenticated session, whose `shell()` and `execStream()` can also request a
 *   pseudo-terminal ({@link SshTerminalSession}).
 * @throws {ConnectionError} If the connection or handshake fails.
 * @throws {AuthError} If authentication is rejected.
 * @throws {ProtocolError} If negotiation fails (e.g. no common cipher), or a keepalive option is
 *   out of range (checked before connecting).
 * @since 1.0.0
 * @example
 * ```typescript
 * import { connect } from 'edgeport/ssh';
 *
 * await using ssh = await connect({ hostname: 'h', username: 'u', password: 'p' });
 * const { stdout } = await ssh.exec('ls -la');
 * ```
 */
export async function connect(opts: SshConnectOptions): Promise<SshTerminalSession> {
	const keepalive = keepaliveSettings(opts);
	const socket = await coreConnect({
		hostname: opts.hostname,
		port: opts.port ?? 22,
		tls: 'off',
		connectTimeoutMs: opts.timeoutMs
	});
	const transport = new SshTransport(socket);
	if (opts.rekeyThresholdBytes !== undefined)
		transport.rekeyThresholdBytes = opts.rekeyThresholdBytes;
	try {
		await transport.handshake({ algorithms: opts.algorithms, hostKey: opts.hostKey });
		await authenticate(transport, {
			username: opts.username,
			password: opts.password,
			privateKey: opts.privateKey,
			onKeyboardInteractive: opts.onKeyboardInteractive
		});
	} catch (err) {
		await transport.close().catch(() => {});
		throw err;
	}
	const connection = new SshConnection(transport);
	connection._keepAlive(keepalive.intervalMs, keepalive.countMax);
	return new Session(connection);
}

// the longest delay a timer takes; longer ones overflow
const MAX_TIMER_MS = 2 ** 31 - 1;

// checks the keepalive options before anything is opened; an interval of 0 turns it off
function keepaliveSettings(opts: SshConnectOptions): { intervalMs: number; countMax: number } {
	const intervalMs = opts.keepaliveIntervalMs ?? 0;
	const countMax = opts.keepaliveCountMax ?? 3;
	if (!Number.isInteger(intervalMs) || intervalMs < 0 || intervalMs > MAX_TIMER_MS)
		throw new ProtocolError(
			`keepaliveIntervalMs must be an integer from 0 to ${MAX_TIMER_MS}, got ${intervalMs}`,
			{ protocol: 'ssh' }
		);
	if (!Number.isSafeInteger(countMax) || countMax < 1)
		throw new ProtocolError(`keepaliveCountMax must be a positive integer, got ${countMax}`, {
			protocol: 'ssh'
		});
	return { intervalMs, countMax };
}

/**
 * Runs a single command over a fresh connection and returns its output.
 *
 * @param opts - Connection options plus the `command` to run.
 * @returns The command's stdout, stderr, and exit code.
 * @since 1.0.0
 * @example
 * ```typescript
 * import { exec } from 'edgeport/ssh';
 * const { stdout, code } = await exec({ hostname: 'h', username: 'u', password: 'p', command: 'whoami' });
 * ```
 */
export async function exec(opts: SshConnectOptions & { command: string }): Promise<ExecResult> {
	const session = await connect(opts);
	try {
		return await session.exec(opts.command);
	} finally {
		await session.close().catch(() => {});
	}
}

/**
 * One-shot: connects, runs a command, decodes stdout, and closes the session.
 *
 * Throws when the command exits nonzero (message includes the exit code and stderr), the
 * same as {@link SshSession.run}.
 *
 * @param opts - Connect options plus the `command` to run and an optional `trim` flag.
 * @returns The command's decoded stdout (trimmed unless `trim` is `false`).
 * @throws {ProtocolError} If the command exits nonzero.
 * @throws {ConnectionError} If the connection or handshake fails.
 * @throws {AuthError} If authentication is rejected.
 * @since 1.0.2
 * @example
 * ```typescript
 * import { run } from 'edgeport/ssh';
 * const host = await run({ hostname: 'h', username: 'u', password: 'p', command: 'hostname' });
 * ```
 */
export async function run(
	opts: SshConnectOptions & { command: string; trim?: boolean }
): Promise<string> {
	const session = await connect(opts);
	try {
		return await session.run(opts.command, { trim: opts.trim });
	} finally {
		await session.close().catch(() => {});
	}
}

/**
 * One-shot: connects, runs a command as a predicate, and closes the session.
 *
 * @param opts - Connect options plus the `command` to run.
 * @returns `true` if the command exited `0`, else `false`.
 * @throws {ConnectionError} If the connection or handshake fails.
 * @throws {AuthError} If authentication is rejected.
 * @since 1.0.2
 * @example
 * ```typescript
 * import { test } from 'edgeport/ssh';
 * const ok = await test({ hostname: 'h', username: 'u', password: 'p', command: 'command -v git' });
 * ```
 */
export async function test(opts: SshConnectOptions & { command: string }): Promise<boolean> {
	const session = await connect(opts);
	try {
		return await session.test(opts.command);
	} finally {
		await session.close().catch(() => {});
	}
}

/**
 * One-shot: connects, checks whether a path exists, and closes the session.
 *
 * @param opts - Connect options plus the `path` to check.
 * @returns `true` if the path exists, else `false`.
 * @throws {ConnectionError} If the connection or handshake fails.
 * @throws {AuthError} If authentication is rejected.
 * @since 1.0.2
 * @example
 * ```typescript
 * import { exists } from 'edgeport/ssh';
 * const there = await exists({ hostname: 'h', username: 'u', password: 'p', path: '/etc/hosts' });
 * ```
 */
export async function exists(opts: SshConnectOptions & { path: string }): Promise<boolean> {
	const session = await connect(opts);
	try {
		return await session.exists(opts.path);
	} finally {
		await session.close().catch(() => {});
	}
}

export {
	dynamicForward,
	localForward,
	type DynamicForwardOptions,
	type SshForwarder,
	type SshForwardOptions
} from './forward.js';
export {
	sshServer,
	type SshAuthEvent,
	type SshHostKeyInput,
	type SshPublicKey,
	type SshServerOptions,
	type SshServerPty,
	type SshServerSession,
	type SshSessionHandler
} from './server.js';
export { sudo, sudoExec, type SudoOptions } from './sudo.js';
