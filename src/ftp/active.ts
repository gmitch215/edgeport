/**
 * @fileoverview The listening half of FTP active mode: a port the server dials back for each
 * transfer.
 *
 * In active mode the client sends `PORT` (or `EPRT`) naming an address and port, and the server
 * opens the data connection to it. A Worker cannot listen by itself, but Spectrum forwards a
 * declared port to its `connect()` handler. {@link FtpActivePort} lives in a Durable Object
 * beside the FTP control session: the router hands the inbound socket to the object, which
 * parks it for the transfer that is waiting for it.
 *
 * @author Gregory Mitchell
 * @since 1.2.0
 */
import { ConnectionError, TimeoutError } from '../core/errors.js';
import type { FlowInfo, InboundSocket } from '../inbound/types.js';

/**
 * A data connection the server opened, and the call that lets {@link FtpActivePort.accept} return.
 *
 * @since 1.2.0
 */
export interface FtpAcceptedData {
	/** The inbound socket carrying the transfer. */
	socket: InboundSocket;
	/** Ends `accept`, which lets the hand-off call return. Call it when the transfer is done. */
	release(): void;
}

/**
 * A transfer waiting for the server's connection.
 *
 * @since 1.2.0
 */
export interface FtpPendingData {
	/** Settles with the connection, or rejects with {@link TimeoutError} when none arrives. */
	readonly accepted: Promise<FtpAcceptedData>;
	/** Stops waiting; a connection that arrives later is closed. Safe after it settled. */
	cancel(): void;
}

/**
 * The data socket was used outside the request that holds the FTP control session.
 *
 * The runtime refuses I/O on a socket from a different request. A stateless Worker runs the
 * `connect()` handler and the `fetch()` that drives the session as separate requests, so the
 * hand-over fails there. A Durable Object runs both in one context: put the session and the
 * {@link FtpActivePort} in the same object and hand the inbound socket to it with `handOff`.
 *
 * @since 1.2.0
 * @example
 * ```typescript
 * try {
 * 	await ftp.get('/pub/file.txt');
 * } catch (err) {
 * 	if (err instanceof FtpActiveContextError) console.log('move the session into the object');
 * }
 * ```
 */
export class FtpActiveContextError extends ConnectionError {
	constructor(cause: unknown) {
		super(
			'the active-mode data socket belongs to another request; run the FTP session in the ' +
				'Durable Object that receives the inbound connection (see FtpActivePort)',
			{ protocol: 'ftp', cause }
		);
	}
}

/**
 * Maps the runtime's cross-request refusal to {@link FtpActiveContextError}; passes anything
 * else through.
 *
 * @internal
 */
export function _asActiveError(err: unknown): unknown {
	const message = err instanceof Error ? err.message : '';
	return /different request/i.test(message) ? new FtpActiveContextError(err) : err;
}

/**
 * The port an FTP server connects back to in active mode.
 *
 * Keep one in the Durable Object that runs the FTP session. Give the object an `accept` method
 * that calls {@link FtpActivePort.accept}, register `handOff` for the declared Spectrum port in
 * the connect router, and pass the port, with its public address, as the session's `active`
 * option. The session and the data connection then share the object's I/O context. One transfer
 * waits at a time; a connection that arrives with none waiting is closed.
 *
 * @since 1.2.0
 * @example
 * ```typescript
 * import { DurableObject } from 'cloudflare:workers';
 * import { connect, FtpActivePort } from 'edgeport/ftp';
 * import { createConnectRouter, handOff, type FlowInfo } from 'edgeport/inbound';
 *
 * export class Files extends DurableObject {
 * 	port = new FtpActivePort();
 * 	accept(socket: Socket, flow: FlowInfo) {
 * 		return this.port.accept(socket, flow);
 * 	}
 * 	async list() {
 * 		await using ftp = await connect({
 * 			hostname: 'files.example.com',
 * 			username: 'u',
 * 			password: 'p',
 * 			active: { address: '203.0.113.7', port: 2121, listener: this.port }
 * 		});
 * 		return ftp.list('/');
 * 	}
 * }
 *
 * export default {
 * 	connect: createConnectRouter<Env>({
 * 		tcp: { 2121: handOff((flow, env) => env.FILES.getByName('main')) }
 * 	})
 * };
 * ```
 */
export class FtpActivePort {
	readonly #allowFrom?: (remoteAddress: string) => boolean;
	#waiting: { resolve: (a: FtpAcceptedData) => void } | null = null;

	/**
	 * @param opts - `allowFrom` decides whether to take a connection from a client address
	 *   (`host:port`); without it any peer that reaches the port is taken, so a server's address
	 *   is worth checking.
	 */
	constructor(opts: { allowFrom?: (remoteAddress: string) => boolean } = {}) {
		this.#allowFrom = opts.allowFrom;
	}

	/**
	 * Takes the server's data connection. Call it from the object method `handOff` invokes; it
	 * returns once the transfer ends and the session releases the socket.
	 *
	 * @param socket - The inbound TCP socket.
	 * @param flow - The connection facts, from which `allowFrom` reads the peer address.
	 */
	async accept(socket: InboundSocket, flow: Pick<FlowInfo, 'remoteAddress'>): Promise<void> {
		const waiting = this.#waiting;
		if (!waiting || (this.#allowFrom && !this.#allowFrom(flow.remoteAddress))) {
			await socket.close().catch(() => {});
			return;
		}
		this.#waiting = null;
		await new Promise<void>((release) => waiting.resolve({ socket, release }));
	}

	/**
	 * Waits for the server's next data connection.
	 *
	 * @param timeoutMs - How long to wait before rejecting with {@link TimeoutError}.
	 * @returns The pending connection.
	 */
	expect(timeoutMs: number): FtpPendingData {
		let waiting!: { resolve: (a: FtpAcceptedData) => void };
		let timer: ReturnType<typeof setTimeout> | undefined;
		const accepted = new Promise<FtpAcceptedData>((resolve, reject) => {
			waiting = { resolve };
			timer = setTimeout(() => {
				if (this.#waiting === waiting) this.#waiting = null;
				reject(new TimeoutError('the FTP server did not open the data connection'));
			}, timeoutMs);
		}).finally(() => clearTimeout(timer));
		accepted.catch(() => {});
		this.#waiting = waiting;
		return {
			accepted,
			cancel: () => {
				if (this.#waiting === waiting) this.#waiting = null;
				clearTimeout(timer);
			}
		};
	}
}
