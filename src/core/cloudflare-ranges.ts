/**
 * @fileoverview Cloudflare's published IP ranges, the source for the `cloudflare` refusal in
 * {@link workersRefusal}.
 *
 * Each list is the body of `https://www.cloudflare.com/ips-v4` or `ips-v6`, one CIDR per
 * element, fetched on the UTC date below. The sha256 beside each list is over the response body
 * exactly as served (the elements joined by `\n`, no trailing newline), so a refresh can be
 * checked against the source. Cloudflare changes these lists rarely, and an address inside them
 * is refused while an address outside them may still be a Cloudflare-hosted address.
 *
 * @author Gregory Mitchell
 * @since 1.1.0
 */

/** The UTC time both lists were fetched. */
export const CLOUDFLARE_RANGES_FETCHED = '2026-11-27T03:14:37Z';

/** `https://www.cloudflare.com/ips-v4` at {@link CLOUDFLARE_RANGES_FETCHED}. */
export const CLOUDFLARE_IPS_V4 = [
	'173.245.48.0/20',
	'103.21.244.0/22',
	'103.22.200.0/22',
	'103.31.4.0/22',
	'141.101.64.0/18',
	'108.162.192.0/18',
	'190.93.240.0/20',
	'188.114.96.0/20',
	'197.234.240.0/22',
	'198.41.128.0/17',
	'162.158.0.0/15',
	'104.16.0.0/13',
	'104.24.0.0/14',
	'172.64.0.0/13',
	'131.0.72.0/22'
] as const;

/** sha256 of the `ips-v4` response body. */
export const CLOUDFLARE_IPS_V4_SHA256 =
	'f02c6d83bc01ab0ae8577160e036d700c7455359bce054df884e5d7d9e4e9e7b';

/** `https://www.cloudflare.com/ips-v6` at {@link CLOUDFLARE_RANGES_FETCHED}. */
export const CLOUDFLARE_IPS_V6 = [
	'2400:cb00::/32',
	'2606:4700::/32',
	'2803:f800::/32',
	'2405:b500::/32',
	'2405:8100::/32',
	'2a06:98c0::/29',
	'2c0f:f248::/32'
] as const;

/** sha256 of the `ips-v6` response body. */
export const CLOUDFLARE_IPS_V6_SHA256 =
	'9e9d39e3e83bad00c4decafd53c63fa62029f3d95db68de937d2be28234ca0a9';
