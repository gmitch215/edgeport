# edgeport - repo guide

TypeScript TCP-protocol library for the **Cloudflare Workers** runtime built on
`cloudflare:sockets`. Bun + strict ESM. Protocols: SSH, SFTP, SMTP, IMAP, POP3, WebSocket,
NATS, MQTT (+ MQTT-over-WS), STOMP, FTP, LDAP/LDAPS, Syslog, SMPP (v3.4 ESME), SIP + MSRP
(the RCS chat protocol family; signaling/messaging only, no RTP media, no carrier RCS), DNS
(over TCP, RFC 1035 + 7766), XMPP (RFC 6120/6121 + pubsub), IRC (RFC 2812 + IRCv3), Redis
(RESP2 + RESP3). Inbound TCP and UDP behind Cloudflare Spectrum (`edgeport/inbound`, plus the
`edgeport/spectrum` REST helper, SSH `-L` / `-D` listeners, FTP active mode, and syslog, NTP,
STUN, SOCKS5, DNS, FTP and SSH (with SFTP) servers). Also
`edgeport/util` (transport-free hex/base64/random/retry/address/timeout helpers) and SMTP
email-to-SMS gateways (`sendSms`).
Runtime deps: `@noble/ciphers` (SSH ChaCha) and `bcrypt-pbkdf` (encrypted OpenSSH keys) - both
Workers-compatible, external.

## Architecture

- `src/core/` is the **only** code that imports `cloudflare:sockets` (the maintainability
  invariant), and it imports it lazily (`await import(...)` in `_openRuntimeSocket`, so every
  subpath loads under node and bun). It provides `connect` / `startTls` / a buffered framed
  reader+writer / the raw stream socket (`connectRaw`, `fromStreams`) / `workersRefusal` / the
  shared error vocabulary. Never import `cloudflare:sockets` anywhere else, and never make that
  import static.
- Each protocol lives under `src/<proto>/` and builds on the core. WebSocket is the
  exception: it uses the platform WebSocket API (fetch upgrade), not the raw-TCP core.
- Public surface per protocol: `connect(opts) -> session` (AsyncDisposable, `await using`)
  plus one-shot wrappers (`ssh.exec`, `smtp.send`, `sftp.getFile`, `pop3.retrieveAll`, ...).
- Errors are always one of `AuthError` / `ConnectionError` / `ProtocolError` / `TimeoutError`.
- Subpath exports (`edgeport/ssh`, etc.) keep bundles tree-shakeable. `core/` is still the ONLY
  code that imports `cloudflare:sockets`, but as of v1.0.4 it is also published as `edgeport/core`
  (low-level framed-TCP access for protocols edgeport does not ship); the import invariant is
  unchanged (never import `cloudflare:sockets` outside `src/core/`). v1.1.0 adds `RawSocket` and
  `workersRefusal` to it; the Cloudflare range lists in `src/core/cloudflare-ranges.ts` carry
  their fetch date and sha256, so refresh them from `https://www.cloudflare.com/ips-v4` / `ips-v6`.

## Inbound half (v1.2)

- `src/inbound/` serves what Spectrum forwards to a Worker's `connect(socket, env, ctx)` handler:
  `createConnectRouter` (dispatch by `socket.protocol` and the port in `localAddress`), `handOff`
  (RPC hand-off of a TCP socket to a Durable Object method), `pipe` / `proxyTo`, and the UDP
  bridge (`udpBridge`, `UdpFlows`). `src/spectrum/` is the REST helper (create, list, remove an
  application, find a Worker tag); it takes account id, zone id and token as arguments and never
  reads the environment. `src/ssh/forward.ts` (`localForward`, `dynamicForward`) and
  `src/ftp/active.ts` (`FtpActivePort`) are the SSH `-L` / `-D` and FTP active-mode listeners;
  `session.forwardIn` (`src/ssh/connection.ts`) is `-R`. Active mode and `-R` both hold I/O that
  must outlive or share a request, so each lives in a Durable Object (`FtpActiveContextError` when
  a data socket crosses requests).
- Server halves, each one handler for a `createConnectRouter` table: `udpResponder`, `PeerLimiter` /
  `limitPeers` and `proxyHeader` (`proxyTo({ proxyProtocol })`) in `src/inbound/`; `socks5Server`
  (`src/inbound/socks.ts`, its handshake also serves SSH `-D`); `syslogReceiver` / `parseSyslog`
  (`src/syslog/server.ts`); `ntpServer` (`src/ntp/`, subpath `edgeport/ntp`); `stunServer`
  (`src/stun/`, `edgeport/stun`); `dnsServer` / `staticZone` (`src/dns/server.ts`); `ftpServer` /
  `memoryFileSystem` (`src/ftp/server.ts`, PORT and EPRT data dialled out, no passive mode);
  `sshServer` (`src/ssh/server.ts`, in `edgeport/ssh`) with `sftpSubsystem` /
  `memorySftpFileSystem` (`src/sftp/server.ts`, in `edgeport/sftp`) and `generateHostKey`
  (`src/crypto/hostkey.ts`, in `edgeport/crypto`). The SSH server runs in a Durable Object (one I/O
  context for the socket, the handler streams and the store); the server role of the transport is
  `SshTransport.serverHandshake`, and `SshConnection` takes `SshServerHooks` to serve session
  channels with the client's `SshChannel`. The
  client address is `flow.remoteAddress`; UDP replies stay at 1,200 bytes. Those that dial out
  (SOCKS5, FTP data) have `_xWith(opts, load)` seams like `_proxyWith`.
- The import invariant holds: nothing here imports `cloudflare:sockets`. The inbound socket is typed
  structurally (`InboundSocket`), and the one outbound socket (`proxyTo`) opens through
  `_openRuntimeSocket` in `src/core/socket.ts`, which imports the module lazily.
- Platform facts: a TCP `Socket` transfers over RPC (as an argument to an ordinary method; a stub's
  `connect` reads its argument as an address), a UDP `Socket` does not, there is no outbound UDP,
  one UDP chunk is one datagram (keep replies at 1,200 bytes or less; local workerd hands
  `Datagram` objects and writes only those, Spectrum hands `Uint8Array`, and `udpBridge` follows the
  first chunk's shape), and `startTls()` is refused
  on an inbound socket. workerd leaves an idle `pipeTo` pending when its abort signal fires, so
  `pipe` rejects at the first failure and callers close both sockets.

## SSH crypto notes (the high-risk code)

- ChaCha20-Poly1305 is absent from Workers WebCrypto; `chacha20-poly1305@openssh.com` is
  assembled from `@noble/ciphers` raw `chacha20orig` (8-byte nonce) + `poly1305` in
  `src/ssh/crypto/cipher.ts`. AES-GCM/CTR + HMAC use WebCrypto.
- Cipher framing differs per construction (the recurring trap): GCM aligns the encrypted
  portion EXCLUDING the 4-byte length (it's AAD); CTR includes it; the CTR MAC is over
  `seqnum || plaintext` with an implicit per-direction sequence number.
- Exchange hash H uses `string Q_C, string Q_S` (raw keys), `mpint K` - not classic-DH
  `mpint e/f`. Key derivation is RFC 4253 7.2 (`src/ssh/kex/exchange-hash.ts`).
- The decisive check for all of this is the live handshake, not the KATs.
- Server role: the exchange hash is the same function with Q_C read from `KEX_ECDH_INIT` and Q_S
  our own key; the server signs H, installs S2C for sending and C2S for reading, and negotiates in
  the client's preference order (`negotiateServer`). It offers `kex-strict-s-v00@openssh.com` (sequence
  numbers reset at NEWKEYS, first packet must be KEXINIT) and sends `server-sig-algs` to a client that
  offers `ext-info-c`; without that OpenSSH signs RSA logins with SHA-1. `test/kat/ssh-server-kex.spec.ts`
  pins H and the derived keys against a node:crypto computation.
- Strict kex (Terrapin, CVE-2023-48795) runs in both roles in `SshTransport`: the client adds
  `kex-strict-c-v00@openssh.com` to its first KEXINIT only (`buildKexInit(prefs, true)`) and strict is
  on when the peer lists the `-s-` marker. Then each side resets its sequence number to 0 right after
  sending and after receiving NEWKEYS (every exchange, rekeys included), the peer's KEXINIT must be
  packet 1, and during the first exchange any message but the expected kex message (IGNORE and DEBUG
  included) is a `ProtocolError`. `test/kat/ssh-strict-kex.spec.ts` checks both roles against a peer
  written with `node:crypto` alone; `test/stock/ssh-client.spec.ts` and `ssh-server.spec.ts` check
  OpenSSH 9.6 (`kex_choose_conf: will use strict KEX ordering` in its log and in `ssh -vvv`).
- Host keys come only from the caller (a secret binding) and are loaded with `loadUserKey`; load
  errors are replaced by a fixed message with no cause, and no password, key or blob reaches an event,
  a log or an error. workerd accepts an EC or RSA PKCS#8 key under the Ed25519 name and fails later,
  so `importPkcs8` reads the algorithm OID first.

## Commands

```sh
bun run typecheck                              # tsc --noEmit
bun run test                                   # gate: unit + KAT (hermetic, no docker)
sh docker/ldap-tls/gen.sh && docker compose -f docker/compose.yml up -d --wait
NODE_EXTRA_CA_CERTS=$PWD/docker/ldap-tls/certs/ca.crt INTEGRATION=1 bun run test  # integration under workerd vs real servers
bun run test:stock                             # stock clients (curl, nc, ssh-keyscan) vs the inbound worker
docker compose -f docker/compose.yml down -v
bun run build                                  # bundle + emit d.ts to dist/
bun run docs:build                             # TypeDoc -> ./typedoc
bun run prettier                               # format
```

## Testing layers

1. **Unit** (`test/unit/`) - mocked sockets, parsers, FSMs. Uses `test/mock-socket.ts`.
2. **KAT** (`test/kat/`) - byte-exact crypto vectors (RFC 7748/8032/4231/8439). No mocks.
3. **Integration** (`test/integration/`, gated by `INTEGRATION=1`) - real servers via
   `docker/compose.yml` (images pinned as `tag@sha256:digest` - readable version + reproducible
   digest; docker pulls by digest, the tag is for humans/Renovate), run under `workerd` via
   `@cloudflare/vitest-plugin`. Integration runs serially (shared servers).

4. **Inbound** (`test/inbound/`, driven by `test/integration/inbound.spec.ts` and `test/stock/`) -
   the `connect` handler cannot be called from inside a vitest worker, so the integration global
   setup (`test/inbound/global-setup.ts`, started when `INTEGRATION=1`) runs `wrangler dev` on
   `test/inbound/wrangler.jsonc` with `connect` triggers on loopback ports 18788-18798 (TCP) and
   19000-19001 (UDP) plus node upstreams on 18791-18793 (echo, slow sink, byte-count control).
   The integration spec dials them with `connectRaw` from inside workerd; `test/stock/` (plain
   node, `vitest.stock.config.mts`) uses `curl --socks5`, `ssh-keyscan` and `nc` against the same
   worker, which forwards through the Dropbear service. `test:stock` sets `EDGEPORT_FTP_GATEWAY`,
   which relays the FTP active-mode dial-back from the compose gateway (`172.28.0.1`, pinned in
   `docker/compose.yml`) to the loopback trigger, since the connect triggers bind loopback only
   (`wrangler dev --ip` does not move them). That relay is test-only; production gets the public
   port from Spectrum. The SSH server runs from the same worker on port 2210 (`SshdObject`, a host
   key made on first use, client keys authorized through `/ssh-authorize`; port 2211 is the same
   server with `rekeyThresholdBytes` at 64 KiB, for the server-initiated rekey check);
   `test/stock/ssh-server.spec.ts` drives it with `ssh`, `sftp`, `scp` and `ssh-keyscan` from the
   host and needs no container. `test/stock/ssh-client.spec.ts` runs the edgeport client (worker
   path `/ssh-client`) against OpenSSH 9.6 in the `docker/openssh96` image (Ubuntu 24.04, debug log
   read back with `docker logs`); `test:stock` builds that image beside `tools`. The `-R` stock check runs against the OpenSSH fixture (its init script edits
   `/config/sshd/sshd_config`, the file the daemon reads), never Dropbear, which acknowledges
   `tcpip-forward` without binding.
   UDP has no client inside workerd, so the UDP bridge is covered by hermetic unit specs and
   `test/inbound/bench-udp.ts` (run it against a live `wrangler dev`). The server halves
   (`test/stock/servers.spec.ts`) use ports 18080/18081 (SOCKS5), 18478 and 19478 (STUN), 18514
   and 19514 (syslog), 19053 (DNS, both transports), 19123 (NTP) and 2123 (FTP), against `logger`,
   busybox `ntpd`, `turnutils_stunclient`, `curl` and `dig`. The ones not on every machine run from
   the `tools` image (`docker/tools`, built by `test:stock`) with `--network host`; `sntp` and
   `ntpdig` take no port, which is why NTP uses `ntpd -p host:port`.

**Maximize coverage when writing tests (applies to the whole project).** Coverage is measured on
the gate run (unit + KAT, `istanbul` over `src/**`); integration does not count toward it. Take the
free wins: every wrapper/one-shot that just delegates should still be _called_ so its line is
covered, and every branch that throws on invalid input (`ProtocolError`/`AuthError`/...) should have
a test that trips it - a thin one-liner per branch. Still write the nitty-gritty edge cases and the
real between-methods flows in integration/e2e where they belong, but do not leave a delegating
wrapper, a niche codec type, or an error branch uncovered just because it looks trivial. When a
one-shot or session needs a live socket, add a small `@internal` `_xFromSocket` / `_xFromSession`
seam (the established pattern: `_sessionFromSocket`, `_imapSessionFromSocket`, `_connectOverSocket`,
`_msrpSessionFromSocket`, `_fetchRecentFromSession`) so the logic is drivable over a mock socket.

Docker test creds/ports: SSH/SFTP `tester`/`testpass` on 2222 (OpenSSH) + 2223 (Dropbear);
mail `tester`/`testpass` (`tester@localhost`) on greenmail 3025/3143/3110; ws-echo 8082;
NATS `tester`/`testpass` 4222; FTP `tester`/`testpass` 21 (passive 40000-40009); OpenLDAP
admin `cn=admin,dc=example,dc=org`/`admin` 389; OpenLDAP with a private-CA certificate
(`openldap-tls`, StartTLS 1389, LDAPS 1636) needs `sh docker/ldap-tls/gen.sh` before `up` and
`NODE_EXTRA_CA_CERTS=$PWD/docker/ldap-tls/certs/ca.crt` on the test run, because workerd trusts
a private CA only through that variable; MQTT mosquitto anon 1883; STOMP ActiveMQ
`admin`/`admin` 61613; syslog socat sink 5514; SMPP `ukarim/smscsim` (any system_id, no auth)
2775 + MO-inject HTTP 12775 (emits a `DELIVRD` receipt ~2s after a registered submit); SIP
Kamailio 5.6 (`docker/sip`, apt-at-runtime on pinned debian) 5060/tcp + MSRP relay 2855, realm
`edgeport.test`, `tester`/`testpass` (realm-static password, any username binds), routes MESSAGE
between registered AORs (MSRP relay needs an AUTH handshake edgeport's session skips - MSRP
session-mode is unit-tested, not E2E). DNS CoreDNS (distroless, digest-pinned) serving static
zone `edgeport.test` on 5354 (tcp+udp -> container 53): A/AAAA/MX/TXT/SRV/CNAME/CAA/NS/SOA plus
reverse zone `1.0.10.in-addr.arpa` (PTR for 10.0.1.x); no shell healthcheck (distroless is like
nats/mqtt/greenmail), readiness via the spec's beforeAll poll. XMPP ejabberd (`docker/xmpp`,
`ghcr.io/processone/ejabberd`) plaintext c2s 5222, VirtualHost/domain `localhost`, users
`tester`/`tester2` `testpass` (registered via `CTL_ON_CREATE`), pubsub component
`pubsub.localhost`; STARTTLS/implicit-TLS not E2E-testable under workerd (cert validation, the
LDAPS lesson), so XMPP integration uses tls:'off'. IRC ergo 2.18.0 (`docker/irc`, digest-pinned)
plaintext 6667, no accounts/SASL required to connect, channels creatable on join, `ip-limits`
disabled for many local clients (SASL is unit-tested only - ergo accounts need NickServ
registration, so integration is the plaintext NICK/USER + channel flow). Redis 8.12 alpine (digest-pinned) 6379,
`requirepass testpass` for the `default` user plus an ACL user `tester`/`testpass` (so both the
one-arg and two-arg `AUTH` forms are covered); `redis-cli` healthcheck, speaks RESP2 + RESP3. The
publickey test key
is `test/fixtures/ed25519_pkcs8.pem` (its pub is in compose); more key fixtures in
`test/fixtures/`.

## Conventions

- Inline comments: terse, lowercase, no trailing period, only for non-obvious WHY. ASCII only.
- Public API: thorough TSDoc (`@param`/`@returns`/`@throws`/`@since`/`@example`).
- Do NOT commit/push/branch without being asked; leave work uncommitted on `master`.
