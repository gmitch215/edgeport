/**
 * @fileoverview A small client for the Cloudflare Spectrum REST API: create, list and remove the
 * applications that route public TCP and UDP traffic to a Worker.
 *
 * Every call takes the account id, zone id and API token as arguments; nothing here reads the
 * environment. It uses `fetch` only, so it runs in a Worker, node or bun, and a test can pass its
 * own `fetch`.
 *
 * @author Gregory Mitchell
 * @since 1.2.0
 */
import { AuthError, ConnectionError, ProtocolError } from '../core/errors.js';

const API = 'https://api.cloudflare.com/client/v4';

/**
 * The account and zone a call acts on, and the token that authorizes it.
 *
 * @since 1.2.0
 */
export interface SpectrumAuth {
	/** The account that owns the Worker; only {@link workerTag} reads it. */
	accountId: string;
	/** The zone that holds the application's hostname. */
	zoneId: string;
	/** An API token that can edit Spectrum applications and read Workers scripts. */
	token: string;
	/** A replacement `fetch`, for tests. */
	fetch?: typeof fetch;
	/** A replacement API root, for tests. */
	baseUrl?: string;
}

/**
 * The DNS record Spectrum maintains for an application.
 *
 * @since 1.2.0
 */
export interface SpectrumDns {
	/** The record type, `'CNAME'`. */
	type: string;
	/** The hostname. */
	name: string;
}

/**
 * A Spectrum application as the API returns it, reduced to the fields edgeport reads.
 *
 * @since 1.2.0
 */
export interface SpectrumApp {
	/** The application id. */
	id: string;
	/** The `tcp/<port>` or `udp/<port>` edge protocol. */
	protocol: string;
	/** The hostname clients connect to. */
	dns: SpectrumDns;
	/** `'worker'` for an application whose origin is a Worker. */
	traffic_type?: string;
	/** The tag of the origin Worker. */
	origin_worker_id?: string;
}

/**
 * What {@link createSpectrumApp} needs to route one port to a Worker.
 *
 * @since 1.2.0
 */
export interface SpectrumAppSpec {
	/** The hostname clients connect to; a CNAME is created for it in the zone. */
	hostname: string;
	/** `'tcp'` or `'udp'`. */
	protocol: 'tcp' | 'udp';
	/** The edge port. Spectrum takes one port per application, never a range. */
	port: number;
	/** The Worker's tag from {@link workerTag}; the script name is not accepted. */
	workerTag: string;
}

interface Envelope<T> {
	success: boolean;
	errors?: { code?: number; message?: string }[];
	result: T;
}

async function call<T>(
	auth: SpectrumAuth,
	method: string,
	path: string,
	body?: unknown
): Promise<T> {
	const doFetch = auth.fetch ?? fetch;
	let res: Response;
	try {
		res = await doFetch(`${auth.baseUrl ?? API}${path}`, {
			method,
			headers: {
				authorization: `Bearer ${auth.token}`,
				...(body === undefined ? {} : { 'content-type': 'application/json' })
			},
			body: body === undefined ? undefined : JSON.stringify(body)
		});
	} catch (cause) {
		throw new ConnectionError('the Cloudflare API is unreachable', { protocol: 'spectrum', cause });
	}
	const env = (await res.json().catch(() => null)) as Envelope<T> | null;
	if (res.status === 401 || res.status === 403) {
		throw new AuthError(`the Cloudflare API refused the token (${res.status})`, {
			protocol: 'spectrum'
		});
	}
	if (!res.ok || !env?.success) {
		const why = env?.errors?.map((e) => `${e.code ?? ''} ${e.message ?? ''}`.trim()).join('; ');
		throw new ProtocolError(`${method} ${path} failed (${res.status}): ${why || 'no error body'}`, {
			protocol: 'spectrum'
		});
	}
	return env.result;
}

/**
 * Finds a Worker's tag, the id Spectrum takes as the application's origin.
 *
 * @param auth - The account and token.
 * @param scriptName - The deployed Worker's name.
 * @returns The Worker's tag.
 * @throws {ProtocolError} If no deployed Worker has that name, or the API refuses the request.
 * @throws {AuthError} If the token is rejected.
 * @since 1.2.0
 * @example
 * ```typescript
 * import { workerTag } from 'edgeport/spectrum';
 *
 * const tag = await workerTag({ accountId, zoneId, token }, 'game-edge');
 * ```
 */
export async function workerTag(auth: SpectrumAuth, scriptName: string): Promise<string> {
	const scripts = await call<{ id: string; tag?: string }[]>(
		auth,
		'GET',
		`/accounts/${auth.accountId}/workers/scripts`
	);
	const found = scripts.find((s) => s.id === scriptName);
	if (!found?.tag) {
		throw new ProtocolError(`no deployed Worker named ${scriptName} with a tag`, {
			protocol: 'spectrum'
		});
	}
	return found.tag;
}

/**
 * Creates an application that routes one TCP or UDP port to a Worker.
 *
 * Deploy the Worker first. The application sets no TLS, origin or proxy options, which the
 * Worker origin does not take; UDP also needs a Worker with compatibility date 2026-12-16 or the
 * `udp_ingress` flag.
 *
 * @param auth - The zone and token.
 * @param spec - The hostname, protocol, port and Worker tag.
 * @returns The created application.
 * @throws {ProtocolError} If the API refuses it (plan limit, port in use, bad tag).
 * @throws {AuthError} If the token is rejected.
 * @since 1.2.0
 * @example
 * ```typescript
 * import { createSpectrumApp } from 'edgeport/spectrum';
 *
 * const app = await createSpectrumApp(auth, {
 * 	hostname: 'game.example.com',
 * 	protocol: 'udp',
 * 	port: 9000,
 * 	workerTag: tag
 * });
 * ```
 */
export function createSpectrumApp(auth: SpectrumAuth, spec: SpectrumAppSpec): Promise<SpectrumApp> {
	return call<SpectrumApp>(auth, 'POST', `/zones/${auth.zoneId}/spectrum/apps`, {
		dns: { type: 'CNAME', name: spec.hostname },
		protocol: `${spec.protocol}/${spec.port}`,
		traffic_type: 'worker',
		origin_worker_id: spec.workerTag
	});
}

/**
 * Lists the zone's Spectrum applications.
 *
 * @param auth - The zone and token.
 * @returns Every application in the zone.
 * @throws {ProtocolError} If the API refuses the request.
 * @throws {AuthError} If the token is rejected.
 * @since 1.2.0
 * @example
 * ```typescript
 * const apps = await listSpectrumApps({ accountId, zoneId, token });
 * console.log(apps.map((app) => app.protocol));
 * ```
 */
export function listSpectrumApps(auth: SpectrumAuth): Promise<SpectrumApp[]> {
	return call<SpectrumApp[]>(auth, 'GET', `/zones/${auth.zoneId}/spectrum/apps`);
}

/**
 * Removes a Spectrum application.
 *
 * @param auth - The zone and token.
 * @param appId - The application id from {@link createSpectrumApp} or {@link listSpectrumApps}.
 * @throws {ProtocolError} If the API refuses the request.
 * @throws {AuthError} If the token is rejected.
 * @since 1.2.0
 * @example
 * ```typescript
 * await removeSpectrumApp({ accountId, zoneId, token }, app.id);
 * ```
 */
export async function removeSpectrumApp(auth: SpectrumAuth, appId: string): Promise<void> {
	await call<{ id: string }>(auth, 'DELETE', `/zones/${auth.zoneId}/spectrum/apps/${appId}`);
}
