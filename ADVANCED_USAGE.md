# Advanced Usage: Cross-Protocol Recipes

edgeport's protocols are designed to compose. This document walks through realistic,
multi-protocol workflows - the kind of "interface engine" / "edge ops" wiring that real
deployments need - with a runnable code sketch for each, and points at the integration test
that exercises it end-to-end against real servers under `workerd`.

Every recipe below has a corresponding spec in `test/integration/recipes/`
that runs against the Dockerized servers in [`docker/compose.yml`](./docker/compose.yml).
Run them with:

```sh
docker compose -f docker/compose.yml up -d --wait
INTEGRATION=1 bunx vitest run test/integration/recipes
docker compose -f docker/compose.yml down -v
```

A shared helper, [`test/integration/recipes/_helpers.ts`](./test/integration/recipes/_helpers.ts),
provides `readSyslog()` (reads back what was sent to the syslog sink so logging can be
asserted), `artifact(n)` (a deterministic binary blob for transfer tests), `uniqueId()`,
and `waitFor()`.

> The snippets below are application-level sketches using the public API (env vars stand in
> for config). The linked spec is the exact, asserted version that runs in CI.

## Environment & Services

Every recipe reads its configuration from `env` (Worker [secrets/vars](https://developers.cloudflare.com/workers/configuration/secrets/) -
set with `wrangler secret put NAME` or in `wrangler.jsonc` `vars`). Each recipe lists the
exact variables it needs under **Prerequisites**; this is the catalog of what they are, what
the values look like, and where they come from.

| Variable                                 | Service / what it is                                            | Example value                                            | How to get it                                                                  |
| ---------------------------------------- | --------------------------------------------------------------- | -------------------------------------------------------- | ------------------------------------------------------------------------------ |
| `BOX` / `deviceHost`                     | SSH/SFTP host (your server, bastion, or edge device)            | `ssh.example.com` or `10.0.0.7`                          | the hostname/IP of a box you can reach on port 22                              |
| `SSH_KEY`                                | SSH private key (PKCS#8 or OpenSSH PEM)                         | `-----BEGIN PRIVATE KEY-----\n...`                       | `ssh-keygen -t ed25519`; install the `.pub` in the box's `authorized_keys`     |
| `SSH_KEY_PASSPHRASE`                     | passphrase for an encrypted private key                         | `correct horse battery staple`                           | whatever you set at `ssh-keygen` time                                          |
| `BOX_HOST_KEY`                           | SHA256 fingerprint of the SSH host key, to pin                  | `SHA256:mJk4...`                                         | `ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub` on the box                  |
| `MAIL` / `SMTP` / `SMTP_HOST`            | SMTP (and IMAP/POP3) server host                                | `smtp.example.com` or `smtp.mx.cloudflare.net`           | your mail provider, or Cloudflare Email Service (see below)                    |
| `MAIL_USER` / `SMTP_USER`                | SMTP/IMAP/POP3 login                                            | `postmaster@example.com` (or literal `api_token` for CF) | provider mailbox; for CF Email Service the username is the literal `api_token` |
| `MAIL_PW` / `SMTP_PW` / `CF_EMAIL_TOKEN` | mailbox password or API token                                   | a password, or `v1.0-abc...` token                       | provider; for CF, an API token with **Email Sending: Edit**                    |
| `ONCALL` / `OPS` / `STAKEHOLDERS`        | recipient email address(es)                                     | `oncall@example.com`                                     | your distribution list                                                         |
| `LDAP`                                   | LDAP/LDAPS directory host                                       | `ldap.example.com`                                       | your directory server (389 plaintext/StartTLS, 636 LDAPS)                      |
| `SVC_DN` / `SVC_PW`                      | service bind DN + password                                      | `cn=svc,dc=example,dc=org` / a password                  | create a bind account in your directory                                        |
| `NATS`                                   | NATS server host                                                | `nats.example.com` or `connect.ngs.global`               | self-hosted NATS, or Synadia Cloud (NGS)                                       |
| `NATS_TOKEN` / `NATS_CREDS`              | NATS auth token, or a `.creds` file's contents                  | `s3cr3t-token`                                           | server config; NGS issues a `.creds` file                                      |
| `BROKER`                                 | MQTT broker host                                                | `broker.example.com`                                     | self-hosted Mosquitto/EMQX, or a cloud broker                                  |
| `MQTT_USER` / `MQTT_PASS`                | MQTT credentials (or omit for anonymous)                        | `device` / a password                                    | broker config                                                                  |
| `MQ` / `MQ_USER` / `MQ_PASS`             | STOMP broker host + creds (ActiveMQ/RabbitMQ)                   | `mq.example.com` / `admin` / `admin`                     | broker config                                                                  |
| `FTP` / `LANDING` / `DR`                 | FTP server host(s)                                              | `files.example.com`                                      | your FTP server (passive mode; ports 21 + a passive range)                     |
| `GW`                                     | WebSocket gateway host (for `wss://`)                           | `gateway.example.com`                                    | your realtime/WS endpoint                                                      |
| `SIEM`                                   | syslog collector host (RFC 5424 over TLS)                       | `logs.example.com`                                       | your SIEM/log aggregator (Datadog, Splunk, rsyslog, ...) listening on 6514     |
| `SMSC`                                   | SMPP SMSC host (carrier/aggregator or a simulator)              | `smsc.example.com`                                       | your SMS provider's SMPP endpoint (port 2775)                                  |
| `SMPP_SYSTEM_ID` / `SMPP_PW`             | SMPP bind credentials (ESME system id + password)               | `esme` / a password                                      | issued by your SMS provider                                                    |
| `SIP` / `SIP_DOMAIN`                     | SIP registrar/proxy host + served SIP domain                    | `sip.example.com` / `example.com`                        | your PBX / SIP trunk (Asterisk, FreeSWITCH, Kamailio, Twilio/Telnyx)           |
| `SIP_USER` / `SIP_PW`                    | SIP account username + password (digest)                        | `alice` / a password                                     | your SIP provider / PBX account                                                |
| `REDIS`                                  | Redis host                                                      | `redis.example.com`                                      | self-hosted Redis, or a managed provider (port 6379, or 6380 for TLS)          |
| `REDIS_USER` / `REDIS_PW`                | Redis ACL username + password (omit the user for `requirepass`) | `worker` / a password                                    | `ACL SETUSER` on the server, or the provider's console                         |

**Cloudflare Email Service (SMTP):** set `SMTP`/`MAIL` to `smtp.mx.cloudflare.net`, `tls: 'implicit'`
(port 465), the username to the literal string `api_token`, and the password to a Cloudflare API
token scoped **Email Sending: Edit**; the `from` domain must be onboarded to Email Sending. See
the [Cloudflare Email Service SMTP docs](https://developers.cloudflare.com/email-service/api/send-emails/smtp/).

## Recipe Index

| Recipe                                                                | Modules                                  | What it proves                                                                                                   |
| --------------------------------------------------------------------- | ---------------------------------------- | ---------------------------------------------------------------------------------------------------------------- |
| [Mail Service Stack](#mail-service-stack)                             | SMTP + IMAP + POP3 + LDAP + Syslog       | LDAP recipient validation, cross-protocol consistency, audit                                                     |
| [Secure Deploy/Ops](#secure-deployops)                                | SSH + SFTP                               | Exec, upload+resume, shell tail, clean disconnect                                                                |
| [Browser Terminal](#browser-terminal)                                 | SSH + Workers WebSocket                  | xterm.js on a pty: keys, output, resize, auth + host-key gate                                                    |
| [CI / Observability](#ci--observability)                              | Syslog + SMTP + IMAP                     | Structured logs -> error alert -> verified email                                                                 |
| [Realtime Chat](#realtime-chat)                                       | WebSocket + NATS + LDAP + MQTT           | Auth, routing, presence, reconnect/ordering                                                                      |
| [Resilience & Recovery](#resilience--recovery)                        | NATS (JetStream) + MQTT + Syslog         | Durable continuity, persistent-session drain                                                                     |
| [Device Fleet Management](#device-fleet-management)                   | SSH + SFTP + MQTT + Syslog               | Telemetry, LWT offline, firmware push+resume                                                                     |
| [HL7 Integration Engine](#hl7-integration-engine)                     | FTP + SFTP + MQTT + STOMP + Syslog       | Parse, fan-out, ack semantics, audit                                                                             |
| [Mainframe Nightly Batch](#mainframe-nightly-batch)                   | FTP + SFTP + Syslog + SMTP               | Insecure-inside / secure-outside transfer                                                                        |
| [Passive-FTP Monitoring](#passive-ftp-monitoring)                     | FTP + Syslog + SMTP                      | PASV/EPSV, port pressure, failure alerting                                                                       |
| [Scheduled Reports](#scheduled-reports)                               | SSH + SFTP + SMTP + Syslog               | Exec job, checksum, email attachment, failure alert                                                              |
| [Transactional Messaging](#transactional-messaging)                   | STOMP + MQTT + NATS + Syslog             | STOMP commit/abort, ack modes, cross-broker bridge                                                               |
| [Centralized Authentication](#centralized-authentication)             | LDAP + SSH + SFTP + Syslog               | LDAP bind + group gate for SSH/SFTP, audit                                                                       |
| [Notification Fan-Out](#notification-fan-out)                         | NATS + WebSocket + MQTT + STOMP + Syslog | One event -> three transports, ordering, slow-consumer isolation                                                 |
| [Credential-Protecting Gateway](#credential-protecting-gateway)       | LDAPS + SSH + SFTP + Syslog              | LDAPS fail-closed, no downgrade, server-identity gate                                                            |
| [Certificate Lifecycle](#certificate-lifecycle)                       | LDAPS + Syslog + SMTP                    | Cert validation fails closed -> alert + audit                                                                    |
| [Carrier SMS Delivery](#carrier-sms-delivery)                         | SMPP + SMS-over-email + Syslog + util    | Carrier SMPP delivery + receipt, email-gateway fallback, audit                                                   |
| [SIP Messaging & Alerting](#sip-messaging--alerting)                  | SIP + Syslog                             | Register (RFC 5626), digest MESSAGE routing send+receive, audit                                                  |
| [DNS Recovery Agent](#dns-recovery-agent)                             | DNS + SSH + SMTP + Syslog                | DNS discovery, SSH health probe + recovery, ordered audit, email                                                 |
| [XMPP ChatOps Bot](#xmpp-chatops-bot)                                 | XMPP + SSH + Syslog + SMTP               | Chat command drives SSH exec + reply, audit, email-on-failure                                                    |
| [IRC NOC Alert Bridge](#irc-noc-alert-bridge)                         | IRC + DNS + SMTP + Syslog                | DNS-driven status to an ops channel, audit, emailed digest                                                       |
| [Idempotent Webhook Fan-Out](#idempotent-webhook-fan-out)             | Redis + DNS + Syslog + SMTP              | SET NX dedupe across isolates, queue + pub/sub fan-out, audit                                                    |
| [Inbound Services Behind Spectrum](#inbound-services-behind-spectrum) | Inbound + Spectrum + SSH + FTP + servers | Router, DO hand-off, proxy, UDP flows, `-L` / `-D`, FTP active, syslog / NTP / STUN / SOCKS5 / DNS / FTP servers |

---

## Mail Service Stack

**Modules:** SMTP + IMAP + POP3 + LDAP + Syslog: [`mail.spec.ts`](./test/integration/recipes/mail.spec.ts)

### Prerequisites

- **Mail server** `MAIL` + `MAIL_USER`/`MAIL_PW`: a host speaking SMTP+IMAP+POP3 (a mailbox provider, or `smtp.mx.cloudflare.net` via the Cloudflare Email Service).
- **Directory** `LDAP` + `SVC_DN`/`SVC_PW`: for recipient validation (e.g. `cn=svc,dc=example,dc=org`).
- **Syslog collector** `SIEM`: for the audit trail.

See [Environment & Services](#environment--services) for value formats and how to obtain each.

A complete mail server: recipients are validated against LDAP before send, mail is submitted
via SMTP and read back via both IMAP (multi-device) and POP3 (download), cross-protocol
mailbox consistency holds (a POP3 read without delete leaves the IMAP view intact), and every
transaction is audited to Syslog. An unknown recipient is rejected at the directory gate.

```typescript
import { send } from 'edgeport/smtp';
import { connect as imapConnect } from 'edgeport/imap';
import { search as ldapSearch, eq } from 'edgeport/ldap';
import { connect as syslogConnect } from 'edgeport/syslog';

const auth = { username: env.MAIL_USER, password: env.MAIL_PW };
await using audit = await syslogConnect({
	hostname: env.SIEM,
	port: 6514,
	tls: 'implicit',
	appName: 'mta'
});

// 1. validate the recipient against the directory (reject unknown addresses).
// eq() carries the address literally, so an untrusted recipient can't inject filter syntax
const found = await ldapSearch({
	hostname: env.LDAP,
	bindDN: env.SVC_DN,
	password: env.SVC_PW,
	base: 'ou=people,dc=example,dc=org',
	filter: eq('mail', recipient)
});
if (found.length === 0) {
	await audit.warn(`rejected unknown recipient ${recipient}`);
	throw new Error('unknown recipient');
}

// 2. submit (tls:'off' for a trusted internal relay; or 587/STARTTLS, 465/implicit)
await send({
	hostname: env.MAIL,
	tls: 'off',
	auth,
	from: 'bot@example.org',
	to: recipient,
	subject: 'Hi',
	text: 'body'
});
await audit.info(`delivered to ${recipient}`);

// 3. the same message is visible via IMAP and POP3; a POP3 read (no DELE) doesn't disturb IMAP
await using imap = await imapConnect({ hostname: env.MAIL, tls: 'off', auth });
await imap.select('INBOX');
const uids = await imap.search({ subject: 'Hi' });
const messages = await imap.fetch(uids, { body: true });
```

**Use case:** a full mail-handling service with directory-validated recipients and a
compliance audit trail.

## Secure Deploy/Ops

**Modules:** SSH + SFTP, [`secure.spec.ts`](./test/integration/recipes/secure.spec.ts)

### Prerequisites

- **SSH host** `BOX` + **private key** `SSH_KEY`; a box reachable on port 22 with your public key in `authorized_keys`.

See [Environment & Services](#environment--services) for value formats and how to obtain each.

A deploy/ops loop over one connection: read free space with the `df('/')` helper (parsed rows,
no text munging), upload a build artifact over an SFTP session **reused from the SSH connection**,
resume an interrupted upload with `writeFile(path, data, { offset })`, `chmod()` + restart, tail
logs over an interactive `shell()` channel, and verify a clean `await using` disconnect.

```typescript
import { connect as sshConnect } from 'edgeport/ssh';
import { connect as sftpConnect } from 'edgeport/sftp';
import { toUtf8 } from 'edgeport/util';

await using ssh = await sshConnect({
	hostname: env.BOX,
	username: 'deploy',
	privateKey: { pem: env.SSH_KEY }
});

// check disk before shipping (df() returns parsed rows, no text munging)
const [root] = await ssh.df('/'); // { filesystem, sizeKb, usedKb, availKb, usePercent, mountedOn }

// upload over a REUSED session, resuming if the first attempt was cut short
await using sftp = await sftpConnect({ session: ssh });
try {
	await sftp.writeFile('/srv/app.tar', artifact);
} catch {
	const { size } = await sftp.stat('/srv/app.tar'); // resume from the partial size
	await sftp.writeFile('/srv/app.tar', artifact.subarray(size), { offset: size });
}

// apply + restart, then tail the log over an interactive shell
await ssh.chmod('/srv/app.tar', 0o600);
await ssh.exec('systemctl restart app');
await using shell = await ssh.shell();
await shell.write('tail -n 20 /var/log/app.log\n');
for await (const chunk of shell.stdout) {
	console.log(toUtf8(chunk));
	break;
}
// the `await using` scope closes both channels cleanly on exit
```

**Use case:** CI/CD deploy steps, remote maintenance, log inspection from a Worker.

## Browser Terminal

**Modules:** SSH + a Workers `WebSocketPair`, [`terminal.spec.ts`](./test/integration/recipes/terminal.spec.ts)

### Prerequisites

- **SSH host** `BOX` + **private key** `SSH_KEY`, and the host key fingerprint `BOX_HOST_KEY` to pin.
- A way to tell who is asking for the terminal: your session cookie, a Cloudflare Access JWT, or similar (`isOperator` below).

See [Environment & Services](#environment--services) for value formats and how to obtain each.

A terminal page in the browser ([xterm.js](https://xtermjs.org/)) talks to a Worker over a
WebSocket, and the Worker holds the SSH connection with a pseudo-terminal on the server (the
[README](./README.md#browser-terminals) explains what a pseudo-terminal is). Keystrokes travel as
binary frames, size changes as JSON text frames, and the shell's output comes back as binary
frames.

A terminal is a remote shell, so the Worker checks two things before it opens one:

- **Authenticate the WebSocket upgrade.** Browsers attach cookies to a cross-site WebSocket
  upgrade as well, so check the `Origin` header along with the signed-in user; otherwise any page
  the operator visits could open a shell in their name.
- **Verify the SSH host key.** Pin the server's key fingerprint in `hostKey.verify`, so the
  credentials and every keystroke go only to the server you meant, never to one in the middle.

```typescript
import { connect, fingerprint } from 'edgeport/ssh';

export default {
	async fetch(request: Request, env: Env): Promise<Response> {
		if (request.headers.get('Upgrade') !== 'websocket')
			return new Response('expected a websocket', { status: 426 });
		// your own check: the signed-in user plus the Origin header
		if (!(await isOperator(request, env))) return new Response('forbidden', { status: 403 });

		const ssh = await connect({
			hostname: env.BOX,
			username: 'deploy',
			privateKey: { pem: env.SSH_KEY },
			// refuse any server but the one whose key you pinned
			hostKey: { verify: async (_type, key) => (await fingerprint(key)) === env.BOX_HOST_KEY }
		});
		const shell = await ssh.shell({ pty: { cols: 80, rows: 24 } });

		const { 0: client, 1: server } = new WebSocketPair();
		server.binaryType = 'arraybuffer'; // binary frames otherwise arrive as Blobs
		server.accept();
		server.addEventListener('message', ({ data }) => {
			let sent: Promise<void>;
			if (typeof data === 'string') {
				const { cols, rows } = JSON.parse(data);
				sent = shell.resize(cols, rows);
			} else sent = shell.write(new Uint8Array(data));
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
		return new Response(null, { status: 101, webSocket: client });
	}
};
```

In the page, xterm.js wires to the same socket:

```typescript
const ws = new WebSocket('wss://ops.example.com/terminal');
ws.binaryType = 'arraybuffer';
ws.onmessage = ({ data }) => term.write(new Uint8Array(data));
term.onData((keys) => ws.send(new TextEncoder().encode(keys)));
term.onResize(({ cols, rows }) => ws.send(JSON.stringify({ cols, rows })));
```

### Terminal Settings

`pty: true` requests an 80x24 `xterm-256color` terminal. An object sets any of:

| Option            | Default          | Meaning                                                                                  |
| ----------------- | ---------------- | ---------------------------------------------------------------------------------------- |
| `term`            | `xterm-256color` | the `TERM` value remote programs see                                                     |
| `cols`, `rows`    | 80, 24           | size in character cells                                                                  |
| `width`, `height` | 0                | size in pixels; 0 leaves it unspecified                                                  |
| `modes`           | none             | terminal modes by POSIX termios name, e.g. `{ ECHO: 0, IUTF8: 1 }`; others keep defaults |

Sizes and mode values are uint32 on the wire, so anything but an integer from 0 to 4294967295
throws a `ProtocolError` before a request is sent. `TerminalMode` (from `edgeport/ssh`) lists the
modes and their opcodes: RFC 4254 section 8, plus `IUTF8` from RFC 8160. Control characters
(`VINTR`, `VERASE`, ...) take a character code, with 255 disabling one; flags take 0 or 1;
`TTY_OP_ISPEED` and `TTY_OP_OSPEED` take a baud rate.

### What Goes Over the Wire

- `pty` sends a `pty-req` channel request (RFC 4254 section 6.2) and waits for the reply before
  the `shell` or `exec` request. If either request is rejected, or a setting is out of range, the
  channel is closed before the error is thrown.
- `resize` sends a `window-change` request (section 6.7). It does not wait for a reply, and it
  sends nothing once the channel is closing: OpenSSH drops the whole connection when a request
  names a channel it has already freed.
- On a pseudo-terminal the remote program writes its errors to the terminal too, so they arrive
  on `stdout` and `stderr` stays empty.
- `execStream(command, { pty })` runs one command on a terminal, like `ssh -t host command`:

```typescript
await using top = await ssh.execStream('top', {
	pty: { term: 'xterm', cols: 120, rows: 40, modes: { IUTF8: 1 } }
});
```

**Use case:** a web console for the servers you operate, without exposing SSH to the browser or
running a separate bastion.

## CI / Observability

**Modules:** Syslog + SMTP + IMAP, [`ci.spec.ts`](./test/integration/recipes/ci.spec.ts)

### Prerequisites

- **Syslog collector** `SIEM`: ingests the RFC 5424 logs (TLS on 6514).
- **SMTP + IMAP** `SMTP` + `SMTP_USER`/`SMTP_PW`, alerting to `ONCALL`: sends and verifies the alert email.

See [Environment & Services](#environment--services) for value formats and how to obtain each.

A service emits high-volume RFC 5424 structured-data logs over Syslog; ingestion and the
structured-data wire format are verified; an error-severity event triggers an alert email
over SMTP, confirmed to land via IMAP. Ingestion + parsing + downstream notification together.

```typescript
import { connect as syslogConnect, Severity } from 'edgeport/syslog';
import { send } from 'edgeport/smtp';

await using log = await syslogConnect({
	hostname: env.SIEM,
	port: 6514,
	tls: 'implicit',
	appName: 'api'
});

for (const event of requestLog) {
	await log.log({
		severity: event.level,
		message: event.msg,
		structuredData: [{ id: 'req@1', params: { ms: String(event.ms), path: event.path } }]
	});

	// an error escalates to an alert email
	if (event.level === Severity.error) {
		await send({
			hostname: env.SMTP,
			port: 587,
			auth: { username: env.SMTP_USER, password: env.SMTP_PW },
			from: 'alerts@example.com',
			to: env.ONCALL,
			subject: `ALERT ${event.msg}`,
			text: event.detail
		});
	}
}
// an IMAP poll later confirms the alert was delivered (see the spec)
```

**Use case:** shipping Worker logs to a SIEM/collector and alerting on errors.

## Realtime Chat

**Modules:** WebSocket + NATS + LDAP + MQTT, [`chat.spec.ts`](./test/integration/recipes/chat.spec.ts)

### Prerequisites

- **Directory** `LDAP` (+ a user DN/password at runtime); the login gate.
- **NATS** `NATS` + `NATS_TOKEN`; message routing with queue groups.
- **MQTT broker** `BROKER`; presence via Last Will.
- **WebSocket gateway** `GW`; the client transport (`wss://`).

See [Environment & Services](#environment--services) for value formats and how to obtain each.

A realtime chat app with presence: authenticate with an LDAP bind, open a WebSocket carrying
a session token, route messages through NATS pub/sub with **queue groups** for multi-server
fan-out, and track presence with an MQTT **Last Will** that fires on an ungraceful disconnect.

```typescript
import { connect as ldapConnect } from 'edgeport/ldaps';
import { escapeDN } from 'edgeport/ldap';
import { connect as wsConnect } from 'edgeport/ws';
import { connect as natsConnect } from 'edgeport/nats';
import { connect as mqttConnect } from 'edgeport/mqtt';

// 1. authenticate the user (LDAP bind is the login gate; escapeDN guards the RDN value)
await using dir = await ldapConnect({
	hostname: env.LDAP,
	bindDN: `uid=${escapeDN(user)},ou=people,dc=example,dc=org`,
	password
});

// 2. presence via an MQTT last-will: if this client drops, the broker announces 'offline'
await using presence = await mqttConnect({
	hostname: env.BROKER,
	clientId: user,
	will: { topic: `presence/${user}`, payload: 'offline', qos: 1, retain: true }
});
await presence.publish(`presence/${user}`, 'online', { retain: true });

// 3. fan messages out across chat servers with a queue group (one server handles each)
await using nc = await natsConnect({ hostname: env.NATS, token: env.NATS_TOKEN });
const room = nc.subscribe('room.general', { queue: 'chat-servers' });

// 4. bridge the client's WebSocket into the bus
const ws = await wsConnect(`wss://${env.GW}/chat?token=${sessionToken}`);
for await (const frame of ws) {
	if (frame.type === 'text') await nc.publish('room.general', frame.data);
}
```

**Use case:** authenticated realtime messaging with horizontal fan-out and presence.

## Resilience & Recovery

**Modules:** NATS (JetStream) + MQTT + Syslog, [`recovery.spec.ts`](./test/integration/recipes/recovery.spec.ts)

### Prerequisites

- **NATS with JetStream** `NATS` + `NATS_TOKEN`; the server must be started with `-js`.
- **MQTT broker** `BROKER`; with persistence enabled for `cleanSession: false` drains.

See [Environment & Services](#environment--services) for value formats and how to obtain each.

Resilience across the stack: NATS JetStream durable streams + consumers verify message
continuity (no loss / no duplication) across a client reconnect, and MQTT persistent sessions
(`cleanSession: false` + a fixed `clientId`) reconnect and **drain** QoS-1 messages queued
while the subscriber was offline.

```typescript
import { connect as mqttConnect } from 'edgeport/mqtt';
import { connect as natsConnect } from 'edgeport/nats';

// MQTT persistent session: messages published while we were gone are waiting on reconnect
await using sub = await mqttConnect({
	hostname: env.BROKER,
	clientId: 'ingest-1',
	cleanSession: false
});
for await (const m of sub.subscribe('ingest/#', { qos: 1 })) {
	// process m here; QoS-1 delivery survives a disconnect/reconnect
}

// NATS JetStream durable continuity is driven over core request-reply to $JS.API.*:
await using nc = await natsConnect({ hostname: env.NATS, token: env.NATS_TOKEN });
await nc.requestJson('$JS.API.STREAM.CREATE.EVENTS', { name: 'EVENTS', subjects: ['events.>'] });
await nc.publishJson('events.created', { id: 1 }); // acked + persisted by the stream
// a durable consumer replays un-acked messages after a reconnect - see the spec for the full dance
```

> Tests run under `workerd` and cannot restart Docker, so "failover" is modeled as a client
> reconnect rather than a server-node kill - the message-continuity guarantees are what matter
> and are fully asserted.

**Use case:** at-least-once pipelines that must survive disconnects without losing messages.

## Long-Lived SSH in a Durable Object

An SSH session opened in a Worker lasts as long as the request that opened it. To keep one open
for longer, such as a browser terminal that survives a page reload, hold it in a Durable Object
and turn on keepalive:

```typescript
// inside a Durable Object
this.ssh = await connect({
	hostname: this.env.BOX,
	username: 'deploy',
	privateKey: { pem: this.env.SSH_KEY },
	keepaliveIntervalMs: 30_000, // one keepalive@openssh.com every 30 s
	keepaliveCountMax: 3 // closed after 3 intervals in a row with nothing from the server
});
```

**Why the object stays in memory.** A Durable Object with nothing to do is evicted after 70-140
seconds. An open outbound socket postpones that, but each I/O operation only does so for up to 15
minutes from when it starts, so an idle SSH session is dropped about 15 minutes after its last
traffic. Every keepalive is new traffic, so with an interval well under 15 minutes the object, and
the session with it, stays in memory until you close it or the server stops answering (see the
[Durable Object lifecycle](https://developers.cloudflare.com/durable-objects/concepts/durable-object-lifecycle/)).

**What it costs.** A Durable Object is billed for duration, the wall-clock time it spends in
memory on its full 128 MB allocation, whenever it is running or idle but unable to hibernate, and
an open socket keeps it from hibernating. So the object is billed for as long as the session is
open, and keepalive turns "at most about 15 idle minutes" into "until you close it": one object
held all day is 0.125 GB x 86,400 s = 10,800 GB-s (see
[Durable Objects pricing](https://developers.cloudflare.com/durable-objects/platform/pricing/)).
Close sessions nobody is using, for example after a few idle minutes, instead of keeping them
open indefinitely.

Outside a Durable Object, keepalive still notices a server that has gone away and keeps NAT and
firewall state alive, for the cost of a few bytes per interval.

## Device Fleet Management

**Modules:** SSH + SFTP + MQTT + Syslog, [`recovery-agent.spec.ts`](./test/integration/recipes/recovery-agent.spec.ts)

### Prerequisites

- **MQTT broker** `BROKER`; device telemetry + Last Will.
- **SSH/SFTP host** `deviceHost` + **private key** `SSH_KEY`; the device the operator reaches.

See [Environment & Services](#environment--services) for value formats and how to obtain each.

The IoT/edge ops loop: devices report telemetry over MQTT (QoS 1) with a **Last Will** for
offline detection; an operator SSHes in and pushes a firmware blob over SFTP with a SHA-256
checksum verified on the device and **resume-on-drop** via `{ offset }`; SSH exec applies and
restarts; the device's Syslog confirms.

```typescript
import { connect as mqttConnect } from 'edgeport/mqtt';
import { connect as sshConnect } from 'edgeport/ssh';
import { connect as sftpConnect } from 'edgeport/sftp';

// device side: telemetry + last-will so the fleet sees it drop
await using device = await mqttConnect({
	hostname: env.BROKER,
	clientId: deviceId,
	will: { topic: `devices/${deviceId}/status`, payload: 'offline', qos: 1 }
});
await device.publishJson(`devices/${deviceId}/telemetry`, { cpu: 0.31 }, { qos: 1 });

// operator side: push firmware, verify the checksum on the box, apply, restart
await using ssh = await sshConnect({
	hostname: deviceHost,
	username: 'ops',
	privateKey: { pem: env.SSH_KEY }
});
await using sftp = await sftpConnect({ session: ssh });
await sftp.writeFile('/tmp/fw.bin', firmware);

const digest = [...new Uint8Array(await crypto.subtle.digest('SHA-256', firmware))]
	.map((b) => b.toString(16).padStart(2, '0'))
	.join('');
const { stdout } = await ssh.exec('sha256sum /tmp/fw.bin');
if (!stdout.includes(digest)) throw new Error('firmware checksum mismatch');
await ssh.exec('fwupdate /tmp/fw.bin && reboot');
```

**Use case:** remote device/firmware management and health monitoring.

## HL7 Integration Engine

**Modules:** FTP + SFTP + MQTT + STOMP + Syslog, [`healthcare.spec.ts`](./test/integration/recipes/healthcare.spec.ts)

### Prerequisites

- **FTP server** `FTP` (+ username/password at runtime); the lab drop zone.
- **MQTT broker** `BROKER` and **STOMP broker** `MQ` + `MQ_USER`/`MQ_PASS`; the two downstream consumers.
- **Syslog collector** `SIEM`; the audit trail.

See [Environment & Services](#environment--services) for value formats and how to obtain each.

A healthcare interface engine (Mirth/Rhapsody-class): a lab drops an HL7 batch over FTP, the
engine parses it into messages/segments (MSH/PID) and republishes events to **two** downstream
consumers - MQTT and STOMP. The STOMP (EHR) subscriber uses `ack: 'client'`; an acked message
is not redelivered. Every stage writes an audited Syslog trail.

```typescript
import { getFile } from 'edgeport/ftp';
import { toUtf8 } from 'edgeport/util';
import { connect as mqttConnect } from 'edgeport/mqtt';
import { connect as stompConnect } from 'edgeport/stomp';
import { connect as syslogConnect } from 'edgeport/syslog';

// pick up the batch the lab dropped (plain FTP; FTPS is not supported - see note)
const batch = toUtf8(await getFile({ hostname: env.FTP, username, password, path: '/in/lab.hl7' }));
const messages = batch.split('\r\r'); // one HL7 message per block

await using mqtt = await mqttConnect({ hostname: env.BROKER, clientId: 'hl7-engine' });
await using mq = await stompConnect({ hostname: env.MQ, login: env.MQ_USER, passcode: env.MQ_PW });
await using audit = await syslogConnect({
	hostname: env.SIEM,
	port: 6514,
	tls: 'implicit',
	appName: 'hl7'
});

for (const hl7 of messages) {
	const pid = hl7.split('\r').find((s) => s.startsWith('PID'));
	await mqtt.publish('hl7/adt', hl7, { qos: 1 }); // downstream consumer A
	await mq.send('/queue/hl7.ehr', hl7); // downstream consumer B (acks delivery)
	await audit.info(`routed ${pid}`);
}

// the EHR side acks what it has durably stored:
const ehr = mq.subscribe('/queue/hl7.ehr', { ack: 'client' });
for await (const m of ehr) {
	// persist m.body (the EHR write) here
	await m.ack?.();
}
```

> The recipe calls for FTPS; edgeport doesn't provide FTPS (Workers `startTls` can't reuse the
> control channel's TLS session), so plain `edgeport/ftp` is used - noted in the spec.

**Use case:** transactional message routing with delivery acks and a full audit trail.

## Mainframe Nightly Batch

**Modules:** FTP + SFTP + Syslog + SMTP, [`mainframe.spec.ts`](./test/integration/recipes/mainframe.spec.ts)

### Prerequisites

- **Landing FTP** `LANDING` and **secure SFTP** `DR` (+ username/password at runtime); the insecure-in / secure-out legs.
- **Syslog collector** `SIEM` and **SMTP** `SMTP` + `SMTP_USER`/`SMTP_PW` to `OPS`; per-leg audit + the job-summary email.

See [Environment & Services](#environment--services) for value formats and how to obtain each.

The classic "insecure-inside, secure-outside" hybrid: a legacy system pushes fixed-width,
CRLF-terminated records over **plain FTP** into a landing zone; a transfer agent re-sends them
**securely over SFTP** (with resume-on-interruption); each leg emits Syslog; a job-summary
email goes out over SMTP at the end.

```typescript
import { connect as ftpConnect } from 'edgeport/ftp';
import { connect as sftpConnect } from 'edgeport/sftp';
import { connect as syslogConnect } from 'edgeport/syslog';
import { send } from 'edgeport/smtp';

await using audit = await syslogConnect({
	hostname: env.SIEM,
	port: 6514,
	tls: 'implicit',
	appName: 'erp-batch'
});

// 1. pull the fixed-width file the mainframe dropped over plain FTP
await using ftp = await ftpConnect({ hostname: env.LANDING, username, password });
const file = await ftp.get('NIGHTLY.DAT');
await audit.info('landed NIGHTLY.DAT');

// 2. forward it securely over SFTP (byte-exact; resumes if interrupted)
await using sftp = await sftpConnect({ hostname: env.DR, username, password });
await sftp.writeFile('/incoming/nightly.dat', file);
await audit.info('forwarded NIGHTLY.DAT');

// 3. job-summary email
await send({
	hostname: env.SMTP,
	port: 587,
	auth: { username: env.SMTP_USER, password: env.SMTP_PW },
	from: 'batch@example.com',
	to: env.OPS,
	subject: 'nightly batch complete',
	text: `${file.length} bytes transferred`
});
```

> The recipe calls for active-mode FTP. Active mode needs a Spectrum port the server can dial
> (see [Inbound Services Behind Spectrum](#inbound-services-behind-spectrum)), which the
> integration setup does not have, so passive mode is used. The CRLF-terminated fixed-width records are
> forwarded in BINARY mode and asserted byte-exact end to end - preserving them verbatim is a
> binary-transfer property, since a spec-compliant FTP server normalizes CRLF in ASCII (TYPE A)
> mode.

**Use case:** legacy ERP/mainframe file exchange bridged to modern secure transfer.

## Passive-FTP Monitoring

**Modules:** FTP + Syslog + SMTP, [`monitoring.spec.ts`](./test/integration/recipes/monitoring.spec.ts)

### Prerequisites

- **FTP server** `FTP` (+ username/password at runtime); passive mode, ports 21 + a passive range.
- **Syslog collector** `SIEM` and **SMTP** `SMTP` + `SMTP_USER`/`SMTP_PW` to `ONCALL`; failure audit + alert.

See [Environment & Services](#environment--services) for value formats and how to obtain each.

The parts of passive FTP that actually break in production: EPSV-first/PASV-fallback
negotiation, passive-port-range pressure (sequential transfers forcing port reuse),
control-connection survival during a large transfer, and failure handling - a failed transfer
is caught, logged to Syslog, and alerted over SMTP.

```typescript
import { connect as ftpConnect } from 'edgeport/ftp';
import { connect as syslogConnect, Severity } from 'edgeport/syslog';
import { send } from 'edgeport/smtp';

await using audit = await syslogConnect({
	hostname: env.SIEM,
	port: 6514,
	tls: 'implicit',
	appName: 'ftp-mon'
});
await using ftp = await ftpConnect({ hostname: env.FTP, username, password }); // EPSV-first, PASV fallback

try {
	const data = await ftp.get('exports/large.csv');
	await audit.info(`transfer ok ${data.length}b`);
	await ftp.list('exports'); // control connection still healthy after a large data transfer
} catch (err) {
	// the data channel stalled/failed - log it and page on-call
	await audit.log({ severity: Severity.alert, message: `FTP transfer failed: ${err}` });
	await send({
		hostname: env.SMTP,
		port: 587,
		auth: { username: env.SMTP_USER, password: env.SMTP_PW },
		from: 'mon@example.com',
		to: env.ONCALL,
		subject: 'FTP transfer failed',
		text: String(err)
	});
}
```

Resume uses real RFC 959 `REST` offset resume - `put(path, rest, { append: true })` to
continue an upload and `get(path, { offset })` to fetch just the tail.

**Use case:** monitoring and alerting for passive-FTP-behind-NAT deployments.

## Scheduled Reports

**Modules:** SSH + SFTP + SMTP + Syslog, [`report.spec.ts`](./test/integration/recipes/report.spec.ts)

### Prerequisites

- **SSH/SFTP host** `BOX` + **private key** `SSH_KEY`; runs and serves the report.
- **SMTP** `SMTP` to `ONCALL`/`STAKEHOLDERS`; distributes the report (attachment) and failure alerts.

See [Environment & Services](#environment--services) for value formats and how to obtain each.

The classic reporting cron: a scheduler SSHes into a host to run a report job, pulls the
output over SFTP with a SHA-256 integrity check, emails it to stakeholders as a MIME
attachment, logs the run to Syslog, and alerts on failure.

```typescript
import { connect as sshConnect } from 'edgeport/ssh';
import { connect as sftpConnect } from 'edgeport/sftp';
import { send } from 'edgeport/smtp';

await using ssh = await sshConnect({
	hostname: env.BOX,
	username: 'reports',
	privateKey: { pem: env.SSH_KEY }
});
const { code } = await ssh.exec('generate-daily-report > /var/reports/today.csv');
if (code !== 0) {
	await send({
		hostname: env.SMTP,
		tls: 'off',
		from: 'cron@x',
		to: env.ONCALL,
		subject: 'report FAILED',
		text: 'job exited nonzero'
	});
	throw new Error('report job failed');
}

// pull + verify integrity
await using sftp = await sftpConnect({ session: ssh });
const csv = await sftp.readFile('/var/reports/today.csv');
const digest = [...new Uint8Array(await crypto.subtle.digest('SHA-256', csv))]
	.map((b) => b.toString(16).padStart(2, '0'))
	.join('');
if (!(await ssh.exec('sha256sum /var/reports/today.csv')).stdout.includes(digest))
	throw new Error('checksum mismatch');

// distribute as an attachment
await send({
	hostname: env.SMTP,
	tls: 'off',
	from: 'cron@x',
	to: env.STAKEHOLDERS,
	subject: 'Daily report',
	text: 'Attached.',
	attachments: [{ filename: 'today.csv', content: csv, contentType: 'text/csv' }]
});
```

**Use case:** ops/reporting cron jobs that generate, fetch, and distribute artifacts.

## Transactional Messaging

**Modules:** STOMP + MQTT + NATS + Syslog, [`messaging.spec.ts`](./test/integration/recipes/messaging.spec.ts)

### Prerequisites

- **STOMP broker** `MQ` + `MQ_USER`/`MQ_PASS`; the transactional producer/consumer (ActiveMQ/RabbitMQ).
- **MQTT broker** `BROKER` and **NATS** `NATS` + `NATS_TOKEN`; the bridged downstream consumers.

See [Environment & Services](#environment--services) for value formats and how to obtain each.

Transactional produce with multiple consumers: a producer stages sends in a STOMP
transaction (a rolled-back transaction never reaches subscribers), ack modes (`client` vs
`client-individual`) behave correctly, and committed messages are bridged - at the
application level, since the brokers are separate - to MQTT and NATS subscribers byte-for-byte.

```typescript
import { connect as stompConnect } from 'edgeport/stomp';
import { connect as mqttConnect } from 'edgeport/mqtt';
import { connect as natsConnect } from 'edgeport/nats';

await using mq = await stompConnect({ hostname: env.MQ, login: env.MQ_USER, passcode: env.MQ_PW });
await using mqtt = await mqttConnect({ hostname: env.BROKER, clientId: 'bridge' });
await using nc = await natsConnect({ hostname: env.NATS, token: env.NATS_TOKEN });

// stage two sends; commit releases both atomically (abort would deliver neither)
const tx = await mq.begin();
await tx.send('/queue/orders', payload);
await tx.send('/queue/audit', entry);
await tx.commit();

// a subscriber consumes the committed message and the worker bridges it to other transports
for await (const m of mq.subscribe('/queue/orders', { ack: 'client' })) {
	await mqtt.publish('orders', m.body, { qos: 1 });
	await nc.publish('orders', m.body);
	await m.ack();
	break;
}
```

**Use case:** transactional pipelines whose events must reach heterogeneous consumers.

## Centralized Authentication

**Modules:** LDAP + SSH + SFTP + Syslog, [`auth.spec.ts`](./test/integration/recipes/auth.spec.ts)

### Prerequisites

- **Directory** `LDAP` + `SVC_DN`/`SVC_PW`; identity + group membership (with `ou=people` / `ou=groups`).
- **SSH/SFTP host** `BOX` + **private key** `SSH_KEY`; the gated action target.

See [Environment & Services](#environment--services) for value formats and how to obtain each.

LDAP as the single identity source for a fleet: a bind verifies the password, a group lookup
authorizes the action, locked accounts are denied, and only then does the SSH/SFTP action run -
every decision and command audited to Syslog.

```typescript
import { authenticate, search as ldapSearch, eq } from 'edgeport/ldap';
import { connect as sshConnect } from 'edgeport/ssh';

async function authorize(uid: string, password: string): Promise<boolean> {
	// 1. authenticate via bind-search-bind in one call; eq() keeps an untrusted uid from
	// injecting filter syntax. returns the located entry, or null on bad password / no match
	const entry = await authenticate({
		hostname: env.LDAP,
		bindDN: env.SVC_DN,
		bindPassword: env.SVC_PW,
		base: 'ou=people,dc=example,dc=org',
		userFilter: eq('uid', uid),
		password
	});
	if (!entry) return false;
	// 2. authorize: not locked, and a member of cn=admins
	if (entry.attributes.employeeType?.includes('locked')) return false;
	const admins = await ldapSearch({
		hostname: env.LDAP,
		bindDN: env.SVC_DN,
		password: env.SVC_PW,
		base: 'cn=admins,ou=groups,dc=example,dc=org',
		filter: '(objectClass=*)'
	});
	return admins[0]?.attributes.member?.some((m) => m.startsWith(`uid=${uid},`)) ?? false;
}

if (await authorize(uid, password)) {
	await using ssh = await sshConnect({
		hostname: env.BOX,
		username: 'svc',
		privateKey: { pem: env.SSH_KEY }
	});
	await ssh.exec('systemctl restart app'); // gated action
}
```

> The SSH box authenticates its own service account; the LDAP bind + group check is the
> application authorization gate in front of it (the standard "LDAP-backed fleet" pattern).
> The edgeport LDAP module is bind+search, so access changes are shown via seeded membership.

**Use case:** centralized, audited authorization for a fleet of hosts.

## Notification Fan-Out

**Modules:** NATS + WebSocket + MQTT + STOMP + Syslog, [`notifications.spec.ts`](./test/integration/recipes/notifications.spec.ts)

### Prerequisites

- **NATS** `NATS` + `NATS_TOKEN`; the notification core.
- **WebSocket gateway** `GW`, **MQTT broker** `BROKER`, **STOMP broker** `MQ` + `MQ_USER`/`MQ_PASS`; the three fan-out transports.

See [Environment & Services](#environment--services) for value formats and how to obtain each.

One event, many transports: a notification core on NATS fans each event out to browsers (WS),
mobile/IoT (MQTT QoS 1), and JVM/legacy consumers (STOMP client-ack) - bridged at the
application level. Ordering is preserved per transport, per-protocol ack/QoS is respected, and
a slow consumer on one transport does not stall the others.

```typescript
import { connect as natsConnect } from 'edgeport/nats';
import { connect as wsConnect } from 'edgeport/ws';
import { connect as mqttConnect } from 'edgeport/mqtt';
import { connect as stompConnect } from 'edgeport/stomp';

await using nc = await natsConnect({ hostname: env.NATS, token: env.NATS_TOKEN });
await using mqtt = await mqttConnect({ hostname: env.BROKER, clientId: 'notify' });
await using mq = await stompConnect({ hostname: env.MQ, login: env.MQ_USER, passcode: env.MQ_PW });
const ws = await wsConnect(`wss://${env.GW}/notify`);

// the core publishes once on NATS; the worker is the fan-out bridge to every transport
for await (const event of nc.subscribe('notifications.>')) {
	ws.send(event.data); // browsers
	await mqtt.publish('notifications', event.data, { qos: 1 }); // mobile / IoT
	await mq.send('/topic/notifications', event.data); // JVM / legacy
}
```

**Use case:** product notification hubs delivering one event to heterogeneous clients.

## Credential-Protecting Gateway

**Modules:** LDAPS + SSH + SFTP + Syslog, [`credentials.spec.ts`](./test/integration/recipes/credentials.spec.ts)

### Prerequisites

- **LDAPS directory** `LDAP` + `SVC_DN`/`SVC_PW`; connect via `edgeport/ldaps` (TLS on 636); the server cert must chain to a CA the runtime trusts.
- **SSH/SFTP host** `BOX` + **private key** `SSH_KEY`; the gated action target.

See [Environment & Services](#environment--services) for value formats and how to obtain each.

An auth gateway binds over LDAPS so the simple-bind password never crosses the wire in
cleartext. The security guarantees live in the TLS layer: an untrusted/self-signed/expired or
hostname-mismatched server certificate makes the bind **fail closed** before any credential is
sent, the client never silently downgrades to plaintext LDAP, and `expectedServerHostname`
pins the server identity. Only after the directory check passes does the gated SSH/SFTP action
run, with every decision audited to Syslog.

```typescript
import { connect as ldapsConnect } from 'edgeport/ldaps';
import { connect as sshConnect } from 'edgeport/ssh';
import { ConnectionError } from 'edgeport';

// fail closed: an untrusted directory cert is rejected before the bind, so no password leaks
try {
	await using dir = await ldapsConnect({
		hostname: env.LDAP,
		expectedServerHostname: env.LDAP, // the cert must match this identity
		bindDN: env.SVC_DN,
		password: env.SVC_PW
	});
	// ... bind succeeded over a verified TLS channel; gate the action here
	await using ssh = await sshConnect({
		hostname: env.BOX,
		username: 'svc',
		privateKey: { pem: env.SSH_KEY }
	});
	await ssh.exec('systemctl restart app');
} catch (err) {
	if (err instanceof ConnectionError) {
		// TLS/cert validation failed - do NOT fall back to plaintext LDAP; deny the action
	}
}
```

> Workers runtime limits (documented in the spec): workerd validates the server cert but cannot
> be made to trust a private CA, so a trusted-CA happy-path bind and on-wire packet capture are
> not testable locally - the recipe asserts the fail-closed gate and no-downgrade behavior.

**Use case:** an identity gateway where credentials must never traverse an unverified channel.

## Certificate Lifecycle

**Modules:** LDAPS + Syslog + SMTP, [`certificates.spec.ts`](./test/integration/recipes/certificates.spec.ts)

### Prerequisites

- **LDAPS directory** `LDAP` + `SVC_DN`/`SVC_PW`; `edgeport/ldaps` on 636; the monitored server certificate.
- **Syslog collector** `SIEM` and **SMTP** `SMTP` to `ONCALL`; cert-failure audit + alert.

See [Environment & Services](#environment--services) for value formats and how to obtain each.

The operational failure mode that breaks LDAPS in production: the directory server's
certificate is untrusted (expired / self-signed / wrong hostname), so binds start failing
closed. The deployment detects it, audits the failure to Syslog, and alerts on-call over SMTP -
and keeps failing closed on retry until the cert is fixed.

```typescript
import { connect as ldapsConnect } from 'edgeport/ldaps';
import { connect as syslogConnect } from 'edgeport/syslog';
import { send } from 'edgeport/smtp';
import { ConnectionError } from 'edgeport';

await using audit = await syslogConnect({
	hostname: env.SIEM,
	port: 6514,
	tls: 'implicit',
	appName: 'ldaps-mon'
});

try {
	await using dir = await ldapsConnect({
		hostname: env.LDAP,
		bindDN: env.SVC_DN,
		password: env.SVC_PW
	});
	// ... bind ok
} catch (err) {
	if (err instanceof ConnectionError) {
		await audit.error('ldaps cert validation failed');
		await send({
			hostname: env.SMTP,
			tls: 'off',
			from: 'ldaps-mon@example.org',
			to: env.ONCALL,
			subject: 'CERT: directory TLS validation failing',
			text: String(err)
		});
	}
}
```

> Workers surfaces one opaque error for all cert problems (it does not distinguish expired vs
> hostname-mismatch vs self-signed vs broken-chain), and a successful post-renewal bind can't be
> shown locally (no trusted cert validates) - the recipe asserts one representative
> fail-closed -> alert + audit path.

**Use case:** detecting and alerting on directory-certificate expiry/rotation failures.

## Carrier SMS Delivery

**Modules:** SMPP + SMS-over-email (SMTP) + Syslog + util, [`sms.spec.ts`](./test/integration/recipes/sms.spec.ts)

### Prerequisites

- **SMSC** `SMSC` + `SMPP_SYSTEM_ID`/`SMPP_PW`: an SMPP v3.4 SMSC (a carrier/aggregator, or a simulator) reachable on 2775.
- **SMTP** `SMTP` + `SMTP_USER`/`SMTP_PW`: the email-to-SMS fallback path.
- **Syslog collector** `SIEM`: the audit trail.

See [Environment & Services](#environment--services) for value formats and how to obtain each.

A two-tier SMS sender: the primary path binds to a carrier SMSC over SMPP and submits with a
requested delivery receipt (carrier-grade delivery, confirmed by the returned `deliver_sm`); if
the SMPP link is unreachable the fallback addresses the recipient's carrier email-to-SMS gateway
and sends it over SMTP. The flaky connect is wrapped in `util.retry` (which retries only
transient transport errors, never an auth/protocol rejection), and every step is audited to
Syslog.

```typescript
import { connect as smppConnect } from 'edgeport/smpp';
import { sendSms } from 'edgeport/smtp';
import { connect as syslogConnect } from 'edgeport/syslog';
import { retry } from 'edgeport/util';

await using audit = await syslogConnect({
	hostname: env.SIEM,
	port: 6514,
	tls: 'implicit',
	appName: 'sms'
});

try {
	// 1. primary: submit over SMPP (retry only transient connect failures)
	await using smpp = await retry(() =>
		smppConnect({
			hostname: env.SMSC,
			systemId: env.SMPP_SYSTEM_ID,
			password: env.SMPP_PW,
			bindMode: 'transceiver'
		})
	);
	const id = await smpp.submit({
		source: 'EDGEPORT',
		destination: number,
		message,
		registeredDelivery: true
	});
	await audit.info(`submitted ${id}`);

	// confirm delivery from the SMSC receipt that arrives on the same session
	for await (const inbound of smpp.messages()) {
		const r = inbound.receipt();
		if (inbound.isDeliveryReceipt && r.id === id) {
			await audit.info(`delivered ${id} ${r.stat}`); // e.g. 'DELIVRD'
			break;
		}
	}
} catch (err) {
	// 2. fallback: the recipient's carrier email-to-SMS gateway over SMTP
	await audit.warn(`smpp failed, using the email gateway: ${err}`);
	const result = await sendSms({
		hostname: env.SMTP,
		auth: { username: env.SMTP_USER, password: env.SMTP_PW },
		from: 'alerts@example.com',
		to: { number, carrier }, // e.g. { number: '12065550100', carrier: 'att' }
		text: message
	});
	await audit.info(`email-sms to ${result.accepted[0]}`);
}
```

> The spec runs the SMPP leg against the `ukarim/smscsim` SMSC simulator (submit + a confirmed
> `DELIVRD` receipt over one session, retry-wrapped) and the email-to-SMS leg against GreenMail
> (the computed `number@gateway` address is accepted and echoed back in the send result),
> auditing every step to the syslog readback sink.

**Use case:** a resilient SMS sender that prefers a carrier SMPP link and falls back to the
email-to-SMS gateway, with delivery confirmation and a full audit trail.

## SIP Messaging & Alerting

**Modules:** SIP + Syslog, [`sip.spec.ts`](./test/integration/recipes/sip.spec.ts)

### Prerequisites

- **SIP server** `SIP` + `SIP_USER`/`SIP_PW`: a SIP registrar/proxy on 5060 (Asterisk, FreeSWITCH, Kamailio, OpenSIPS, or a cloud SIP trunk) that routes `MESSAGE` between registered users.
- **Syslog collector** `SIEM`: the audit trail.

See [Environment & Services](#environment--services) for value formats and how to obtain each.

Deliver an alert to an on-call endpoint over SIP: both sides register with RFC 5626 outbound (so
a listen-less Worker receives inbound requests on its own connection), the sender delivers a
pager-mode `MESSAGE` (RFC 3428, digest-authenticated and routed by the proxy), the on-call side
receives it on its registered flow, and every step is audited to Syslog. SIP + MSRP are the chat
protocols RCS rides on, so this is the RCS-family messaging path against open SIP infrastructure -
it does not reach carrier RCS handsets.

```typescript
import { connect as sipConnect } from 'edgeport/sip';
import { connect as syslogConnect } from 'edgeport/syslog';

await using audit = await syslogConnect({
	hostname: env.SIEM,
	port: 6514,
	tls: 'implicit',
	appName: 'sip-alerts'
});

// the on-call endpoint registers and listens for inbound MESSAGEs on its flow
await using oncall = await sipConnect({
	hostname: env.SIP,
	domain: env.SIP_DOMAIN,
	username: 'oncall',
	password: env.SIP_PW
});
await oncall.register();

// the sender registers and delivers the alert (the proxy challenges + routes it)
await using sender = await sipConnect({
	hostname: env.SIP,
	domain: env.SIP_DOMAIN,
	username: 'alerts',
	password: env.SIP_PW
});
await sender.register();
await sender.message('oncall', 'ALERT disk almost full');
await audit.info('sip alert sent');

for await (const m of oncall.messages()) {
	await audit.info(`sip alert received from ${m.from}`);
	break; // handle m.text() here
}
```

> The spec registers two endpoints against the Dockerized Kamailio (`docker/sip`, realm
> `edgeport.test`), routes a digest-authenticated `MESSAGE` between them, confirms the on-call
> side receives it on its outbound flow, and asserts the ordered register -> send -> receive
> trail on the syslog readback sink. A long-lived registration belongs in a Durable Object (an
> open socket keeps a DO alive ~15 min; the session refreshes REGISTER, and you reconnect on a
> DO alarm).

**Use case:** routing alerts/notifications and two-way messaging over SIP to PBXs, softphones,
and SIP trunks from a Worker.

---

## DNS Recovery Agent

**Modules:** DNS + SSH + SMTP + Syslog, [`dns-recovery.spec.ts`](./test/integration/recipes/dns-recovery.spec.ts)

### Prerequisites

- **DNS resolver** `DNS_RESOLVER`; discovers where the service lives (a non-Cloudflare resolver from a Worker).
- **SSH host** `BOX` + `SSH_KEY`; the box the recovery command runs on.
- **SMTP** `SMTP` + creds; the ops-notification channel.
- **Syslog** `SIEM`; the incident audit trail.

See [Environment & Services](#environment--services) for value formats and how to obtain each.

A self-healing agent for a scheduled Worker: resolve the service's record over DNS, probe its
health over SSH, run a recovery command when it is down, re-confirm, and email ops the before/after
while auditing every stage to Syslog. Because a Worker cannot reach `1.1.1.1`, pass a non-Cloudflare
resolver.

```typescript
import { resolve4, RESOLVERS } from 'edgeport/dns';
import { connect as sshConnect } from 'edgeport/ssh';
import { send as smtpSend } from 'edgeport/smtp';
import { connect as syslogConnect, Severity, Facility } from 'edgeport/syslog';

// 1. discovery: where does the service live right now
const [ip] = await resolve4('app.example.com', { server: env.DNS_RESOLVER ?? RESOLVERS.google });

await using log = await syslogConnect({ hostname: env.SIEM, appName: 'dns-recovery' });
await using ssh = await sshConnect({
	hostname: env.BOX,
	username: 'ops',
	privateKey: { pem: env.SSH_KEY }
});

// 2. health probe over ssh
const probe = await ssh.exec('systemctl is-active myapp || echo DOWN');
const healthy = probe.stdoutText.trim() === 'active';

if (!healthy) {
	await log.log({
		severity: Severity.warning,
		facility: Facility.daemon,
		message: `health-down ${ip}`
	});

	// 3. recovery action, then re-confirm
	await ssh.exec('sudo systemctl restart myapp');
	const after = await ssh.exec('systemctl is-active myapp || echo DOWN');
	const recovered = after.stdoutText.trim() === 'active';
	await log.log({
		severity: Severity.notice,
		facility: Facility.daemon,
		message: `recovery recovered=${recovered}`
	});

	// 4. tell ops what happened
	await smtpSend({
		hostname: env.SMTP,
		auth: { username: env.SMTP_USER, password: env.SMTP_PW },
		from: 'noc@example.com',
		to: env.ONCALL,
		subject: recovered ? 'RECOVERED: myapp' : 'STILL DOWN: myapp',
		text: `app.example.com (${ip}) was down; restart ${recovered ? 'succeeded' : 'FAILED'}.`
	});
}
```

**Use case:** unattended DNS-driven service recovery with an audited paper trail and an ops email.

## XMPP ChatOps Bot

**Modules:** XMPP + SSH + Syslog + SMTP, [`chatops.spec.ts`](./test/integration/recipes/chatops.spec.ts)

### Prerequisites

- **XMPP account** `XMPP_JID` + `XMPP_PW`; the bot's identity.
- **SSH host** `BOX` + `SSH_KEY`; where commands run.
- **Syslog** `SIEM`; the command audit trail.
- **SMTP** `SMTP` + creds; the failure-alert channel.

See [Environment & Services](#environment--services) for value formats and how to obtain each.

A deploy bot that takes commands over chat: an operator messages the bot's JID, the bot runs the
command over SSH, streams the result back over XMPP, audits it to Syslog, and emails ops when a
command fails. A long-lived receiving session belongs in a Durable Object (an open socket keeps a
DO alive ~15 min).

```typescript
import { connect as xmppConnect } from 'edgeport/xmpp';
import { connect as sshConnect } from 'edgeport/ssh';
import { connect as syslogConnect } from 'edgeport/syslog';
import { send as smtpSend } from 'edgeport/smtp';

await using bot = await xmppConnect({ jid: env.XMPP_JID, password: env.XMPP_PW });
await bot.setPresence('online');
await using log = await syslogConnect({ hostname: env.SIEM, appName: 'chatops' });
await using ssh = await sshConnect({
	hostname: env.BOX,
	username: 'deploy',
	privateKey: { pem: env.SSH_KEY }
});

for await (const msg of bot.messages()) {
	if (!msg.body.startsWith('run:')) continue;
	const cmd = msg.body.slice('run:'.length).trim();
	const res = await ssh.exec(cmd);
	await log.info(`chatops from=${msg.from} code=${res.code}`);

	if (res.code !== 0) {
		await smtpSend({
			hostname: env.SMTP,
			auth: { username: env.SMTP_USER, password: env.SMTP_PW },
			from: 'chatops@example.com',
			to: env.ONCALL,
			subject: `deploy failed (${res.code})`,
			text: `command "${cmd}" exited ${res.code}`
		});
	}
	// stream the result back to whoever asked
	await bot.send({
		to: msg.from,
		body: `exit ${res.code}: ${res.stdoutText}`
	});
}
```

**Use case:** authenticated chat-driven operations with an audit trail and failure escalation.

## IRC NOC Alert Bridge

**Modules:** IRC + DNS + SMTP + Syslog, [`noc-alerts.spec.ts`](./test/integration/recipes/noc-alerts.spec.ts)

### Prerequisites

- **IRC server** `IRC` + `IRC_NICK`; the ops channel the bridge posts to.
- **DNS resolver** `DNS_RESOLVER`; discovers the endpoint to check.
- **SMTP** `SMTP` + creds; the emailed digest.
- **Syslog** `SIEM`; the alert audit trail.

See [Environment & Services](#environment--services) for value formats and how to obtain each.

A monitoring bridge that keeps a NOC channel and an inbox in sync: resolve a service endpoint over
DNS, announce its status to an IRC ops channel where on-call sees it live, audit each alert to
Syslog, and email a digest over SMTP.

```typescript
import { connect as ircConnect } from 'edgeport/irc';
import { resolve4, resolveSrv, RESOLVERS } from 'edgeport/dns';
import { connect as syslogConnect } from 'edgeport/syslog';
import { send as smtpSend } from 'edgeport/smtp';

const resolver = env.DNS_RESOLVER ?? RESOLVERS.quad9;
const [ip] = await resolve4('sip.example.com', { server: resolver });
const [srv] = await resolveSrv('_sip._tcp.example.com', { server: resolver });

await using irc = await ircConnect({ hostname: env.IRC, nick: env.IRC_NICK });
await irc.join('#noc');
await using log = await syslogConnect({ hostname: env.SIEM, appName: 'noc-bridge' });

const alert = `ALERT sip.example.com -> ${ip}:${srv?.port} DEGRADED`;
await irc.say('#noc', alert);
await log.error(alert);

await smtpSend({
	hostname: env.SMTP,
	auth: { username: env.SMTP_USER, password: env.SMTP_PW },
	from: 'noc@example.com',
	to: env.ONCALL,
	subject: 'NOC digest',
	text: alert
});
```

**Use case:** DNS-driven service monitoring fanned out to a chat channel, an audit log, and email.

## Idempotent Webhook Fan-Out

### Prerequisites

- **Redis** `REDIS` + `REDIS_PW`; the shared dedupe key, job queue, and fan-out channel.
- **DNS resolver** `DNS_RESOLVER`; discovers the downstream target the job is sent to.
- **Syslog** `SIEM`; the claim/drain audit trail.
- **SMTP** `SMTP` + creds; the processed digest.

See [Environment & Services](#environment--services) for value formats and how to obtain each.

A webhook endpoint that survives retries. Worker isolates share no memory, so the delivery id is
claimed in Redis with `SET NX EX`: the first caller wins and everyone else sees a duplicate. The
accepted job is queued on a Redis list and published to a Redis channel, so a consumer already
listening picks it up immediately while the list keeps it if nobody is. The consumer drains the
queue, audits both stages to Syslog, and emails a digest.

```typescript
import { connect as redisConnect } from 'edgeport/redis';
import { resolve4, RESOLVERS } from 'edgeport/dns';
import { connect as syslogConnect } from 'edgeport/syslog';
import { send as smtpSend } from 'edgeport/smtp';

await using redis = await redisConnect({ hostname: env.REDIS, password: env.REDIS_PW });

// the delivery id is the idempotency key; NX means only the first arrival is accepted
const claimed = await redis.set(`webhook:${deliveryId}`, '1', { nx: true, ex: 3600 });
if (!claimed) return new Response('duplicate', { status: 200 });

const [target] = await resolve4('ingest.example.com', {
	server: env.DNS_RESOLVER ?? RESOLVERS.google
});
const job = JSON.stringify({ deliveryId, target });

await redis.rpush('queue:webhooks', job); // durable if no consumer is live
await redis.publish('jobs:webhooks', job); // immediate if one is
await redis.hset('status:webhooks', { [deliveryId]: 'queued' });
```

The consumer connects with `protocol: 3` so it can stay subscribed and still run commands on the
same connection, which RESP2 forbids:

```typescript
await using consumer = await redisConnect({
	hostname: env.REDIS,
	password: env.REDIS_PW,
	protocol: 3
});
await using log = await syslogConnect({ hostname: env.SIEM, appName: 'webhook-fanout' });
await using sub = await consumer.subscribe('jobs:webhooks');

for await (const msg of sub) {
	const { deliveryId, target } = msg.json<{ deliveryId: string; target: string }>();
	await consumer.lpop('queue:webhooks');
	// deliver the job to `target` here
	await consumer.hset('status:webhooks', { [deliveryId]: 'done' });
	await log.info(`webhook-drained ${deliveryId} target=${target}`);

	const processed = await consumer.incr('processed:webhooks');
	await smtpSend({
		hostname: env.SMTP,
		auth: { username: env.SMTP_USER, password: env.SMTP_PW },
		from: 'hooks@example.com',
		to: env.ONCALL,
		subject: 'Webhook digest',
		text: `Processed ${processed} deliveries; latest ${deliveryId} -> ${target}`
	});
	break;
}
```

**Use case:** at-least-once webhook delivery made effectively-once with shared edge state, then
queued, fanned out, audited, and reported.

## Inbound Services Behind Spectrum

**Modules:** Inbound + Spectrum + SSH + FTP, [`inbound.spec.ts`](./test/integration/inbound.spec.ts)
and the stock-client specs in `test/stock/`

**Use case:** a Worker that serves public TCP and UDP ports: a game or database front end, an SSH
bastion listener, an FTP data port.

### Prerequisites

- A Worker deployed with a `connect` handler, and a Spectrum application with that Worker as its
  origin. Cloudflare's pages disagree on how many Worker-origin applications a zone gets; one
  tested zone allowed one per transport. Confirm the count on yours; Enterprise zones need the
  Spectrum add-on.
- For UDP, compatibility date 2026-12-16 or later, or the `udp_ingress` flag. TCP needs neither.
- A Cloudflare API token that can edit Spectrum applications and read Workers scripts, for the
  helper. The helper takes the token, account id and zone id as arguments and reads no environment.

See [Environment & Services](#environment--services) for the variables the other recipes read.

### How a Connection Reaches Your Code

Spectrum calls `connect(socket, env, ctx)` once per TCP connection and once per UDP flow, a flow
being one client IP and source port. The socket closes when the returned promise settles, so a
handler keeps the promise pending for as long as the connection should live. `createConnectRouter`
reads the edge port from `socket.localAddress` and picks the handler for that protocol and port; a
port with no handler is closed with no reply.

### Durable Object Hand-Off

A TCP `Socket` transfers over Workers RPC, so `handOff` passes it to an object's method and the
Worker leaves the data path. The stub's own `connect(address)` is the outbound form and does not
take a socket, so hand-off uses an ordinary RPC method (`accept` by default). The other way in is
`stub.connect(flow.localAddress)`, which opens a socket whose far end is the object's own
`connect(socket)` handler; the Worker then pipes the two and stays in the path.

```typescript
import { createConnectRouter, handOff, pipe } from 'edgeport/inbound';

export default {
	connect: createConnectRouter<Env>({
		tcp: {
			7000: handOff((flow, env) => env.WORLD.getByName('overworld')),
			7001: (socket, flow, env) =>
				pipe(socket, env.WORLD.getByName('overworld').connect(flow.localAddress))
		}
	})
};
```

`pipe` copies both directions with half-close intact: one side's end closes the other side's
writable and the opposite direction keeps running. A reader that stops reading holds the writer
back, so a fast client cannot make the Worker buffer without bound. The first failure in either
direction rejects `pipe` at once with a `ConnectionError`; close both sockets in a `finally`, as
`proxyTo` does, because the other direction can stay pending until its socket closes.

### UDP Flow Semantics

- One chunk from `socket.readable` is one datagram, and an empty chunk is a valid datagram, not the
  end of the flow.
- A flow ends on an idle timeout. A later packet, or the same client after a NAT rebind, starts a
  new invocation, so keep durable state in an object and per-flow state in local variables.
- Replies go on the inbound flow only. A Worker has no outbound UDP socket, and a UDP `Socket`
  cannot be passed over RPC.
- Spectrum drops fragmented packets, so keep payloads under 1,200 bytes. `UdpFlows.reply` throws
  `UdpPayloadTooLargeError` above that limit.
- `UdpFlows.reply` to a client with no open flow throws `UdpNoFlowError`. The table lives in the
  object's memory, so a restart empties it until each client sends its next datagram.
- Datagrams of one flow reach the object one RPC at a time in arrival order. Separate flows run
  in parallel.
- Replies travel as one byte stream over RPC, so each carries a two-byte length that `udpBridge`
  strips again before writing the datagram.
- Spectrum hands the flow plain `Uint8Array` chunks. Local `wrangler dev` (workerd 1.20261210.1)
  hands `Datagram` objects and its writable accepts only `Datagram` instances. `udpBridge` reads
  either shape and writes the shape of the flow's first chunk, so replies start after the first
  datagram arrives. A handler of your own must do the same to run in both places.
- Local numbers for one flow of 64-byte datagrams (workerd under `wrangler dev`, loopback): the
  stream bridge answers at p50 1.76 ms and p99 7.46 ms, and the return-value variant at p50
  2.72 ms and p99 9.89 ms. Eight flows with eight datagrams in flight each reach about 2,630 and
  2,680 datagrams per second. Only the stream bridge lets the object send without a datagram to
  answer, which is why it ships.

### Spectrum Setup Through the Helper

```typescript
import {
	createSpectrumApp,
	listSpectrumApps,
	removeSpectrumApp,
	workerTag
} from 'edgeport/spectrum';

const auth = { accountId: env.ACCOUNT_ID, zoneId: env.ZONE_ID, token: env.API_TOKEN };
const tag = await workerTag(auth, 'game-edge'); // the origin is the Worker's tag, not its name
const tcp = await createSpectrumApp(auth, {
	hostname: 'play.example.com',
	protocol: 'tcp',
	port: 7000,
	workerTag: tag
});
const udp = await createSpectrumApp(auth, {
	hostname: 'play.example.com',
	protocol: 'udp',
	port: 9000,
	workerTag: tag
});
console.log((await listSpectrumApps(auth)).length);
await removeSpectrumApp(auth, tcp.id);
await removeSpectrumApp(auth, udp.id);
```

Deploy the Worker before creating the application. The Worker's own Spectrum hostname cannot be
dialed from inside the Worker, because outbound TCP to Cloudflare addresses is blocked.
`startTls()` is refused on an inbound socket, so a STARTTLS protocol needs a backend that handles
the upgrade.

### SSH Listeners

`localForward` (`-L`) carries each connection on a port to one target as seen from the SSH server;
`dynamicForward` (`-D`) reads a SOCKS5 `CONNECT` first and carries the connection to the
destination it names. Both take an `SshSession`, or a function returning one, so a Durable Object
can keep one authenticated session open and share it across connections. The SSH server must allow
TCP forwarding. `dynamicForward` takes the same control as `socks5Server`: `authenticate`, `allow`
or `open: true`. It throws at construction without one, so a `-D` listener on a public port cannot
be an open proxy by accident. `allow` runs before any channel opens, and a refusal is answered with
"connection not allowed by ruleset". The stock-client specs drive them with `nc`, `ssh-keyscan` and
`curl --socks5`.

`session.forwardIn(bindAddress, bindPort, handler)` is `-R`: it sends `tcpip-forward`, and each
connection the server takes arrives as a `forwarded-tcpip` channel that `handler` owns. Keep the
session in a Durable Object. A stateless Worker drops its outbound connection when the request ends,
and the server then closes the listener (seen against OpenSSH: the request is acknowledged, the
port refuses connections once the request returns). A stock OpenSSH client binds the same fixture
port, so a refusal from the fixture is its `sshd_config`: the linuxserver image reads
`/config/sshd/sshd_config`, which sets `AllowTcpForwarding no`. Dropbear 2026.95 acknowledges
`tcpip-forward` and never binds, so the `-R` specs use OpenSSH.

### FTP Active Mode

Keep an `FtpActivePort` in the Durable Object that runs the FTP session, add an `accept` method
that calls `port.accept(socket, flow)`, and register `handOff` for the declared port. Pass the port
as `active` when opening the session. The session announces the Spectrum address and port with
`PORT` (`EPRT` for IPv6), and the server dials back for each transfer. The object serves the
`connect()` hand-off and the session in one I/O context, which is what the runtime requires: a data
socket created in a `connect()` request fails with `Cannot perform I/O on behalf of a different
request` when a `fetch()` request uses it, and edgeport raises `FtpActiveContextError` instead.
Set `allowFrom` so only the FTP server's address is accepted.

### Protocol Servers

`edgeport/syslog`, `edgeport/ntp`, `edgeport/stun`, `edgeport/dns`, `edgeport/ftp` and
`edgeport/inbound` each export a handler for one inbound port. They run in the `connect()`
invocation itself, so a stateless Worker serves them with no Durable Object. Three rules apply to
every one.

**One application per port and transport.** A Worker origin takes one port per Spectrum application
and no range. DNS on port 53 over both transports is two applications (`protocol: 'udp'` and
`protocol: 'tcp'`), each pointing at the same Worker. A client that retries a truncated UDP answer
over TCP uses the same port number, so declare both. The zone used to test these servers refused a
second UDP application (error 11034), so confirm your zone's application count before you plan on
several ports.

**UDP replies stay at 1,200 bytes.** `udpResponder` throws `UdpPayloadTooLargeError` for a larger
reply and that ends the flow, so a server that can build a long answer has to cut it first. The DNS
server does this itself: when the answer does not fit the UDP ceiling (1,200 bytes, lowered to the
client's EDNS size, or 512 without EDNS) it sends the question with the truncated bit set and no
records, and the client asks again over TCP.

**The client address is `flow.remoteAddress`.** Spectrum gives a Worker origin the original
client's IP and source port on the socket and sends no PROXY header. STUN, per-peer limits and the
FTP bounce check read it. A platform that reports none leaves the empty string: STUN answers 500,
the FTP server refuses `PORT`, and limits share one budget for the unknown peer.

#### Limits and Exposure

A public port is open to the internet. Give each server a `limiter` (a `PeerLimiter`, ideally held in
a Durable Object when more than one isolate serves the port). `socks5Server` and `dynamicForward`
throw at construction unless one of `authenticate`, `allow` or `open: true` is set, since a handler
with none of them proxies anything for anyone. A public SOCKS port should set `authenticate` or
`allow`; `open: true` is the explicit opt-in for an open proxy. The FTP server refuses a data address that is not the control client's, and any port under
1024, unless `allowThirdPartyData` is set; that setting turns the server into a bounce relay, so
leave it off unless the clients sit behind a gateway on another address.

#### FTP Storage

`ftpServer` takes an `FtpFileSystem` (stat, list, read, write, delete, mkdir, rmdir, rename). The
server resolves every path to an absolute normalized form before the call, so an implementation
never sees `..`. An error from any method is answered as `550` without its message. `filesystem`
can be a function of the login, which is how one server gives each user a separate root. Back it
with R2 or object storage; `memoryFileSystem` forgets everything when the isolate does.

Data moves by `PORT` or `EPRT`: the server dials the client, so a client behind a NAT or a firewall
that blocks inbound connections cannot transfer files. `AUTH TLS` is refused with `534`, since a
Worker cannot terminate TLS. Put the service behind a Spectrum edge TLS setting on an Enterprise
zone if you need FTPS.

#### Syslog Delivery

`onMessage` runs once per message in arrival order, and a throw ends the TCP connection or the UDP
flow. To keep a slow sink from stalling the stream, write to a queue or a Durable Object method and
return. Over TCP a frame past `maxMessageBytes` (16 KiB by default) closes the connection.

### SSH and SFTP Server

`sshServer` is a handler for one inbound TCP port. It reads the client's identification, negotiates
curve25519 or nistp256 key exchange, signs the exchange hash with your host key, authenticates the
user through your callbacks, and then serves `session` channels. Unlike the protocol servers above,
give it a Durable Object. The object keeps the socket, the handler's streams and the storage behind
an SFTP store in one I/O context, which is what a socket needs (the same reason `FtpActivePort`
lives in one). Register the port with `handOff` and call the handler from the object's
`accept(socket, flow)`, as in the README. A Worker `connect()` handler can run it directly for a
session that never leaves its invocation.

**Host keys.** `hostKeys` is a list of `{ pem, passphrase? }` or `CryptoKey` values, or a function of
the flow and `env` that returns one. Read the PEM from a secret binding; the library never reads the
environment and never stores a key. Run `generateHostKey()` once outside the Worker, store `pem` as
the secret, and publish `publicKey` or `fingerprint` so clients can pin it. A key generated at
request time would differ on each start and every client would warn. The server signs with one key
per algorithm (the first of each algorithm wins) and offers exactly the algorithms of the keys it
holds. To rotate without a warning on every client, add a second key of another algorithm (an
ECDSA key beside the Ed25519 one), let clients learn it, and only then replace the first. Replacing
a key of the same algorithm shows a changed-host-key warning to every client that pinned the old
one. Error messages from a key that fails to load never carry key bytes.

**Logins.** Give `authenticatePassword`, `authenticatePublicKey`, or both. A callback returns `true`
to accept; a throw counts as a refusal. Every failure gets the same reply, so the server does not
tell a client whether a user exists. A password callback should compare in constant time against a
stored hash. A public-key callback decides whether this user may use this key (compare
`key.fingerprint` or `key.blob` with an `authorized_keys` value); edgeport checks the signature
itself, rejects `ssh-rsa` with SHA-1, and rejects RSA keys under 2048 bits. OpenSSH 9.6 signed an
RSA login with SHA-1 until the server sent `server-sig-algs`, so edgeport sends it to any client
that offers `ext-info-c`. `maxAuthTries` (6), `authTimeoutMs` (30 s for the handshake and login
together) and a `limiter` bound what an anonymous client can cost. `onAuth` reports each attempt
with the user, the method, the verdict, the client address and a key fingerprint; it never carries
a password or a key blob.

**Sessions.** `exec`, `shell` and `subsystems` take handlers. Each gets `stdin`, `write` (stdout),
`writeError` (stderr), the `pty` the client asked for, `onResize`, the environment names listed in
`acceptEnv`, and a `signal` that aborts when the channel closes. A returned number is the exit
status. A throw ends the channel with status 1 and sends the client nothing about the error. Read
`stdin`, or cancel it, because unread input holds the client's send window shut. A request with no
handler is refused, and so is a second `exec` on one channel. `maxChannels` (10) caps open channels,
and a keepalive request every 30 seconds closes a connection after three silent intervals.

The transport uses strict key exchange (`kex-strict-s-v00@openssh.com`) with any client that offers
it, which resets the packet counters at each key change and rejects extra packets during the
exchange. That closes the Terrapin prefix-truncation attack for those clients. The edgeport SSH
client offers it too, so a client and server built on edgeport negotiate it with each other.
`rekeyThresholdBytes` sets how much traffic passes before the server starts a key re-exchange of
its own (1 GiB by default, 0 for never); the client can start one at any time.

**SFTP.** `sftpSubsystem(fs)` serves version 3 from an `SftpFileSystem` (stat, list, offset reads
and writes, truncate, delete, mkdir, rmdir, rename, and an optional `setAttributes`). Every path
reaches the store absolute and normalized, so it never sees `..`. A store throws
`SftpStatusError` to pick the status, and any other error becomes `FAILURE` with fixed text, never
the error's message. `readOnly` answers `PERMISSION_DENIED` to every change. Pass a function in
place of the store to give each login its own root. OpenSSH 9 `scp` uses SFTP, so `scp -s` works;
legacy `scp -O` runs `scp -t` through your `exec` handler and gets nothing unless you write one.
Requests run one at a time in arrival order, a packet over 256 KiB ends the session, and a
session holds at most 64 open handles.

**What was run.** Against OpenSSH 9.6 on loopback through `wrangler dev` (`test/stock/ssh-server.spec.ts`):
`ssh-keyscan`, a password login with an `SSH_ASKPASS` helper, Ed25519, ECDSA and RSA key logins, a
refused key, exit status and stderr, a 3 MiB reply under flow control, a client rekey every 64 KiB,
a server rekey every 64 KiB, strict key exchange under `chacha20-poly1305@openssh.com` and
`aes256-ctr` as `ssh -vvv` reports it, a pty shell, `sftp` in batch mode and `scp -s` of a 1 MiB file both ways. A subset ran against a
deployed Worker through a Spectrum TCP application: `ssh-keyscan` (twice, with the same key), a key
login with an exec, `sftp get`, `scp -s` of 1 MiB both ways and a refused key. The client address
the handler saw was the real one.

### Local Testing

`wrangler dev` takes `connect` triggers, so the router, hand-off, proxy and UDP bridge run on a
laptop with no Spectrum application:

```jsonc
{
	"compatibility_date": "2026-12-16",
	"connect": [
		{ "protocol": "tcp", "port": 8788 },
		{ "protocol": "udp", "port": 9000, "idle_timeout_ms": 30000 }
	]
}
```

`nc localhost 8788` opens a TCP connection and `nc -u -w 1 localhost 9000` sends a datagram.
`idle_timeout_ms` and `max_pending_bytes` on a UDP trigger simulate the flow timeout and burst
drops. The repository's `test/inbound/` folder holds a worker that serves every
piece on loopback ports, started by the integration run's global setup. Connect triggers bind
loopback only (`wrangler dev --ip` does not move them), so a server in a container reaches one
through a relay on the container network's gateway; the stock suite starts that relay itself.

The servers run against stock clients in `test/stock/servers.spec.ts`: `logger`, busybox `ntpd`,
`turnutils_stunclient`, `curl --socks5`, `dig` over UDP and TCP, and `curl -P -` for FTP. The
clients that are not on every machine come from the `tools` image (`docker/tools`, built by
`bun run test:stock`) and run on the host network, which reaches the loopback triggers on Linux.
`sntp` and `ntpdig` take no port, so NTP is checked with `ntpd -p host:port`.

## Reading SSH Channel Output

Every SSH channel (`shell`, `execStream`, `subsystem`, `forwardOut`) applies SSH flow control
(RFC 4254 section 5.2) to its output: the server may only send as much as the client has
granted, and edgeport grants more only as output is read. Unread `stdout` and `stderr` together,
plus what the server may still send, never exceed one 2 MiB receive window; once 2 MiB is
waiting, the server pauses until you read some of it. That keeps a Worker's memory bounded however
fast the command writes, but it means a channel only moves while its output is consumed:

- **Read both streams, or cancel the one you do not need.** Unread `stderr` holds `stdout` back
  too (and the other way round), so a loop that only reads `stdout` can stall on a command that
  writes a lot of errors. `cancel()` a stream to drop its data instead of holding the window.
- **`exec()` and the one-shot helpers read both for you**, and SFTP reads its own channel; this
  only concerns handles you read yourself.

```typescript
await using ch = await ssh.execStream('tail -f /var/log/app.log');
await ch.stderr.cancel(); // not needed: drop it rather than let it hold the window
for await (const chunk of ch.stdout) console.log(toUtf8(chunk));
```

Until 1.1.1 the window was granted again as soon as data arrived, so a slow or absent reader let
output pile up in memory without limit; now it pauses the server instead.

## Notes on Test Infrastructure

- **Syslog readback:** the Dockerized syslog service ingests on `:5514` and serves the
  captured log back on `:5515`, so tests can assert exactly what was logged (`readSyslog()`).
- **Plaintext transports:** GreenMail's plaintext mail ports are used with `tls: 'off'`
  (workerd rejects GreenMail's self-signed cert on the implicit-TLS ports).
- **Port forwarding:** SSH `forwardOut` (direct-tcpip) is verified against Dropbear, which
  permits TCP forwarding. `linuxserver/openssh` disables it by default; the fixture's init script
  turns it on in `/config/sshd/sshd_config` for the `-R` specs.
- **JetStream:** the NATS server runs with `-js` enabled for the recovery recipe.
- **SMPP:** the `ukarim/smscsim` SMSC simulator accepts any bind, returns a `message_id` on
  `submit_sm`, and emits a delivery-receipt `deliver_sm` (`stat:DELIVRD`) a couple of seconds
  after a `submit_sm` that set `registered_delivery`; mobile-originated messages can be injected
  via its HTTP form on `:12775`.
- **Redis:** the Dockerized server sets `requirepass testpass` (so `AUTH testpass` binds as the
  `default` user) and additionally defines an ACL user `tester` with the same password, which
  covers the two-argument `AUTH <user> <pass>` form. Being Redis 8.8 it speaks both RESP2 and
  RESP3, so the integration suite runs the same command surface under each and asserts the
  normalized results match.
- **SIP:** a Kamailio 5.6 registrar/proxy (`docker/sip`, built at runtime on a digest-pinned
  Debian base) challenges digest in realm `edgeport.test` (creds `tester`/`testpass`, a
  realm-static password so any username binds), accepts RFC 5626 outbound registrations, and
  routes `MESSAGE` between registered AORs over TCP 5060. Its MSRP relay listens on 2855. MSRP
  session-mode chat is unit-tested at the codec level; end-to-end MSRP through the relay needs
  the relay's AUTH handshake (a documented follow-up), so the integration suite covers the SIP
  signaling + pager-mode MESSAGE path.
