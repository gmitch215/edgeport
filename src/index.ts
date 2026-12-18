/**
 * edgeport - native TCP protocol clients for the Cloudflare Workers runtime.
 *
 * This bare entry point re-exports the shared error vocabulary and each protocol as a
 * namespace for convenience. For the smallest bundles, import a protocol from its own
 * subpath instead so bundlers can drop the ones you do not use:
 *
 * ```typescript
 * import { exec } from 'edgeport/ssh';
 * import { send } from 'edgeport/smtp';
 * import { connect } from 'edgeport/ws';
 * import { AuthError } from 'edgeport';
 * ```
 *
 * @author Gregory Mitchell
 * @license MIT
 * @since 1.0.0
 */
export * as dns from './dns/index.js';
export * from './errors.js';
export * as ftp from './ftp/index.js';
export * as imap from './imap/index.js';
export * as inbound from './inbound/index.js';
export * as irc from './irc/index.js';
export * as ldap from './ldap/index.js';
export * as ldaps from './ldaps/index.js';
export * as mqtt from './mqtt/index.js';
export * as nats from './nats/index.js';
export * as ntp from './ntp/index.js';
export * as pop3 from './pop3/index.js';
export * as redis from './redis/index.js';
export * as sftp from './sftp/index.js';
export * as sip from './sip/index.js';
export * as smpp from './smpp/index.js';
export * as smtp from './smtp/index.js';
export * as spectrum from './spectrum/index.js';
export * as ssh from './ssh/index.js';
export * as stomp from './stomp/index.js';
export * as stun from './stun/index.js';
export * as syslog from './syslog/index.js';
export * as util from './util/index.js';
export * as ws from './ws/index.js';
export * as xmpp from './xmpp/index.js';
