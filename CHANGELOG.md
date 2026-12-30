# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

The releases below 0.2.0 predate the public repository. They are summarised
here because the behaviour they describe is still the behaviour you get.

---

## [Unreleased]

### Fixed

- **Two deploys to a FortiGate could ask for the same certificate name.**
  FortiOS cuts names at 35 characters without an error, and what it cut was
  the timestamp: a second deploy on the same day, or for longer names in the
  same month, collided with the first. Uploads are now named
  `acme-<name>-<timestamp>` and always fit, shortening `<name>` if needed.
  Certificates already on the appliance keep their names.

## [0.2.3] — 2026-12-30

### Security

- **Synology passwords were written to the log in clear.** Every DSM login sent
  the password, the trusted-device token and, when adding a NAS, the OTP code
  in the query string, and httpx logs request URLs at the default level. They
  now travel in the request body, and URLs are no longer logged. **After
  upgrading, change the password of the DSM account the app uses, revoke its
  trusted devices, and delete old container logs**, including any copy kept by
  a log collector, a reverse proxy or a backup.
- Webhook URLs, which usually contain a secret, no longer reach the log either,
  whether the call succeeds or fails.

### Fixed

- **A FortiGate whose certificate had expired could not receive the new one.**
  With TOFU pinning the deploy failed with `certificate has expired` even
  though the certificate was exactly the pinned one. The pin now identifies
  the appliance regardless of dates; any other certificate is still refused.
- **Replacing the FortiGate admin certificate left the pin behind**, so the
  next step (SSL-VPN) or the next renewal failed with `unable to get local
  issuer certificate`. The pin now follows the certificate being deployed.
- The connection test in system CA mode says when the certificate has expired,
  instead of calling it untrusted.
- Switching a FortiGate back to TOFU pinning starts from a fresh pin, rather
  than one left from an earlier period.

## [0.2.2] — 2026-09-10

### Fixed

- **The container user came from `PUID`/`PGID`, names deploy tools export for
  themselves.** Docker Compose interpolates `${…}` in `compose.yaml` from the
  environment of whatever runs it before reading `.env`, so a deploy tool
  exporting `PUID=1001` ran the container as uid 1001. It could not write its
  data folder, and the app refused to start in a restart loop. The variables
  are now `ACME_DEPLOYER_UID` and `ACME_DEPLOYER_GID`; if you set `PUID`/`PGID`
  after 0.2.1, rename them in `.env`.

## [0.2.1] — 2026-09-10

Everything below came out of a first install on a Synology NAS, and was
verified end to end the same way: an amd64 host, the legacy builder,
`docker compose` as the README says, a data folder owned by another uid, the
app opened over plain HTTP.

### Changed

- **The session cookie is called `acme_deployer_session`**, no longer
  Starlette's default `session`. Cookies are scoped by host, not by port, so on
  a NAS any other app at the same address using that name — Flask's default as
  well — overwrote it, and the next form failed its CSRF check.
- **The container user is configurable**: `PUID` and `PGID` in `.env`, default
  `1000` as before. The host `./data` folder must be writable by them; on a NAS
  it usually belongs to your own account, and setting its owner here replaces
  changing ownership or editing `compose.yaml`.
- **`.env.sample` keeps its comments on lines of their own** and ships
  `TRUSTED_HOSTS=localhost`. The keys are generated with `openssl`, which a NAS
  has; its Python usually lacks the `cryptography` module.

### Fixed

- **An empty or invalid `TRUSTED_HOSTS` answered every request with a 500.**
  Starlette checks the patterns only when it builds the middleware stack, on
  the first request — so the app started, failed its own startup with the same
  error, and returned 500 even on `/health`. The entries are now checked at
  startup and a bad one is named; a warning follows when `localhost`, which the
  healthcheck calls, is missing.
- **A data directory the container could not write failed with SQLite's
  "unable to open database file"**, in a restart loop. The app now stops
  naming the directory's owner and the `PUID`/`PGID` to set — or, when root
  owns it, the `chown` to run instead. The `Dockerfile`
  comment claiming uid 1000 matches the typical Synology admin was wrong and is
  gone.
- **A form that failed its CSRF check showed raw JSON.** A browser is sent back
  to the form with an explanation, keeping the form's own query such as the
  setup token. When no session cookie arrived at all while
  `SESSION_COOKIE_SECURE=true`, the explanation is the usual cause: the app is
  opened over plain `http://`. HTMX and API callers still get the JSON 403.
- **The image did not build on hosts using the legacy Docker builder.** The
  Dockerfile chose the lego binary from `TARGETARCH`, which only BuildKit
  injects; under the legacy builder — still what some hosts run, Synology
  among them — the variable was unset and the build stopped with
  *"TARGETARCH: parameter not set"*. The architecture now comes from
  `dpkg --print-architecture` inside the image, which every builder provides
  and which, under `--platform` emulation, reports the target rather than the
  build host. Verified under both builders on amd64 and arm64, and with
  BuildKit on arm/v7, arm/v5 and 386.

### Security

- **A `SESSION_SECRET_KEY` left empty started the app with a public signing
  key.** On a line such as `SESSION_SECRET_KEY=   # comment` — every empty line
  of the 0.2.0 `.env.sample` — Docker Compose passes the comment as the value,
  and the startup check, which refused only empty and known-default secrets,
  accepted it. The comment is public text, so session cookies could be forged.
  The app now refuses to start when `SESSION_SECRET_KEY`, `ACME_SECRET_KEY` or
  `TRUSTED_HOSTS` holds a comment; `MS365_TENANT_ID`,
  `MS365_BOOTSTRAP_CLIENT_ID` and `APP_BASE_URL` are treated as unset, with a
  warning, so an install without Microsoft 365 keeps starting.

### Upgrading from 0.2.0

- If your `.env` came from the 0.2.0 sample, check that `SESSION_SECRET_KEY`
  holds a real value. If the app now refuses to start, its log names the line
  to fix.
- Everyone is signed out once, as the session cookie changes name.
- A `.env` without `PUID`/`PGID` keeps running as `1000:1000`.

## [0.2.0] — 2026-08-12

First public release, under AGPL-3.0.

### Added

- **acme-dns account file upload** — the DNS-provider form accepts the
  `acmedns.json` an acme-dns portal hands out, instead of asking you to copy it
  into the data volume and transcribe `server_url` into `ACME_DNS_API_BASE` by
  hand. It is validated at upload — a `domain → account` map, every entry
  carrying `username`, `password`, `subdomain`, `fulldomain` and `server_url`,
  and a single `server_url` across the file, since lego takes one
  `ACME_DNS_API_BASE` per run — and refused with the reason on the page, rather
  than failing at 03:00 some weeks later. Stored encrypted in `config.yaml`, so
  it is already covered by the backup, and written to disk only as a `0600`
  temporary file removed in a `finally` that survives both exceptions and the
  300-second subprocess timeout. Pointing `ACME_DNS_STORAGE_PATH` at a file you
  maintain yourself still works: the upload is a second route, not a
  replacement.
- **ACME-DNS as a first-class provider**, with lego's `acmedns` code and its
  four variables. The storage path points *inside* the container and must be
  persistent, otherwise lego registers a fresh acme-dns account on every
  recreate and the `_acme-challenge` CNAMEs stop validating.
- **Verbose run console** — a terminal-style dock at the bottom of the UI
  streaming each phase of a run (lego renewal, then per-target login → import →
  verify), backed by a `run_steps` table. It follows the active run, can replay
  past runs from the logs page, and remembers its collapsed state server-side so
  the polling refresh does not reset it.
- **Documented lego environment passthrough** — any lego variable can be set
  once in `.env` instead of per-credential in the UI. A value entered in the UI
  wins.
- **A link to the source in the sidebar.** Section 13 of the AGPL says anyone
  offering this over a network owes its users a way to get the source; shipping
  the link means an operator is covered without having to think about it.

### Changed

- **BREAKING — the Microsoft 365 wizards need `MS365_BOOTSTRAP_CLIENT_ID`.**
  The Entra ID application the device-code flow signs in through used to be
  hardcoded. A public client's ID is not a secret, but a shipped one would mean
  every installation signing in through a single private app registration,
  showing up in strangers' tenants under its owner's name, and breaking the day
  it was deleted. Register your own — a public client with the device-code flow
  enabled — and set the variable. It is read when a wizard runs rather than at
  startup, so an installation that does not use the Microsoft 365 features is
  unaffected and needs no change.
- **The interface honours the language setting.** Every string an operator
  meets in normal use resolves through the locale files, English or Italian —
  the pages, the wizards, the text the page scripts build, and the messages the
  server returns. A handful of errors that only appear when the installation
  itself is inconsistent (a deploy target pointing at a device that no longer
  exists, a config value that will not decrypt) stay in English on purpose:
  they belong in a bug report, and translating them makes that harder.
- **Fonts are served by the application, not by Google.** DM Sans and JetBrains
  Mono now live in `app/static/fonts` as variable woff2 (latin subset, 92 KB for
  both) instead of being fetched from `fonts.googleapis.com` on every page load.
  The interface renders correctly on a network with no route to the internet —
  the common case for a NAS on a LAN — and no third party is told who is using
  it. Both remain under the SIL Open Font License, whose text ships beside them.
- **lego 4.35.2 → 5.3.1.** Note the v5 library changes: private keys are emitted
  as PKCS#8 rather than PKCS#1, and the Common Name is off by default
  (SAN-only). Both deploy targets accept the new form.
- The "Add DNS provider" form lists the most used providers first. The
  certificate-edit picker is unaffected — it still sorts configured-first, then
  alphabetically.

### Fixed

- **lego v5's CLI restructure broke renewals.** v5 folded `renew` into a unified
  `run` and moved every operational flag onto that subcommand, so the v4-shaped
  command failed with *"No help topic for 'renew'"*. Rebuilt as `lego run
  --accept-tos … --renew-force --ari-disable --no-random-sleep`: `--renew-force`
  replaces the old `--days` threshold, since the engine already gates on expiry;
  `--ari-disable` stops lego sending an ARI `replaces` field that Let's Encrypt
  rejects when the existing certificate was issued under a different ACME
  account; `--no-random-sleep` keeps lego's random pre-renewal delay from
  exceeding the 300-second timeout. Verified end to end against Let's Encrypt
  staging and production.
- **Synology deploys failed on a slow NAS even though the import had worked.**
  Importing a certificate makes DSM restart nginx, which drops the in-flight
  connection before replying; httpx raised an empty `ReadTimeout` that surfaced
  as the cryptic "Synology : ". The importer now catches the connection drop,
  re-lists the certificates, and treats the import as successful if ours is
  there. Deploy errors also name the resolved host and the exception type.
- **The Synology TLS pin went stale as soon as the tool did its job.** DSM
  connections pinned the NAS leaf certificate on first contact and verified
  against it alone — but the whole point is to replace that certificate, so
  after the first deploy verification failed with
  `CERTIFICATE_VERIFY_FAILED`. The context now trusts the system CA bundle
  *and* the pin, covering both the self-signed phase and the public-CA one.
- **lego's output was logged too short to contain the failure.** The log line
  truncated at 200 characters, which lego spends on its banner and solver line,
  cutting off every failed run exactly where the reason began. Raised to 500.
- **The DNS-provider form never showed its errors.** The router had always set
  the error and returned 422, but the template had nowhere to render it, so a
  rejected submission came back unchanged and unexplained.

### Known limitations

- No database migrations. Schema changes currently require wiping the
  development database.
- Restore replaces the in-app configuration but does not touch the certificate
  files under `data/lego/`; if names changed, force a renewal afterwards.
- Changing the SharePoint `library` does not migrate the backups already there.

[Unreleased]: https://github.com/driin0/acme-deployer/compare/v0.2.3...HEAD
[0.2.3]: https://github.com/driin0/acme-deployer/compare/v0.2.2...v0.2.3
[0.2.2]: https://github.com/driin0/acme-deployer/compare/v0.2.1...v0.2.2
[0.2.1]: https://github.com/driin0/acme-deployer/compare/v0.2.0...v0.2.1
[0.2.0]: https://github.com/driin0/acme-deployer/releases/tag/v0.2.0

## [0.1.2] — 2026-05-06

Adds FortiGate as a deploy target.

- `FortinetDeployer` publishes the renewed certificate through the FortiOS REST
  API, falling back from `POST` to `PUT` when the certificate name already
  exists, and using a fresh timestamped name each time so existing references
  are not broken. Bearer-token auth.
- Per-certificate toggles bind the result to the admin GUI
  (`admin-server-cert`) and the SSL-VPN portal (`servercert`).
- Device CRUD with name, host, port, encrypted API token, optional VDOM and TLS
  mode, plus an inline test that confirms reachability and auth in one
  round-trip and reports the FortiOS version.
- TOFU TLS pinning for FortiGate, mirroring the Synology one; `system` and `off`
  are the alternatives.
- A collapsible panel on the device form holds three ready-to-paste FortiGate
  CLI snippets for creating the API user.
- All user-facing strings stand on their own — no references to any external
  documentation the reader cannot open.

FortiOS has had native ACME since 7.0.2, and it is the better choice when you
have a public IP and can use HTTP-01. This target is for the case where you are
behind NAT, want a wildcard, or want one place that renews everything.

## [0.1.1] — 2026-05-06

- **Custom DNS providers** — "Other / Manual" became a real flow: a key/value
  table plus a field for the lego slug, which reaches all ~120 of lego's
  providers without editing `providers.json`.
- **Searchable selects** once a dropdown passes six options, and a
  "configured first" ordering in the DNS-provider picker.
- Continuous integration: the full pytest suite on every push and pull request.
- Documented that the backup uses a dedicated Fernet key rather than the runtime
  `ACME_SECRET_KEY` — true since 0.1.0, but not written down before.

## [0.1.0] — 2026-05-06

Initial release: scheduled and on-demand ACME renewal through lego and Azure
DNS, Synology DSM deploy with certificate-ID tracking and service reassignment,
encrypted SharePoint backup with a restore UI and an offline CLI.

### Added

- FastAPI + HTMX web UI, light/dark/auto, English and Italian.
- First-user setup wizard behind a one-time token, TOTP enrolment with an SVG QR
  code, encrypted-at-rest TOTP secret.
- DNS-provider system driven by `providers.json`, with a dedicated Azure DNS
  wizard: device-code sign-in, ARM token, and PFX generation using the legacy
  algorithms the Azure Go SDK requires.
- Synology NAS as a separate entity, with TOFU certificate pinning replacing
  `verify=False`, 2FA-aware login via trusted-device token, and DSM service
  assignment.
- Encrypted SharePoint backup under its own Fernet key, shown once as eight hex
  groups and downloadable as a printable emergency kit, with rotation from the
  UI and a restore path both in the browser and offline.
- Notifications over SMTP and Microsoft Graph, plus a generic webhook with an
  optional HMAC secret.
- Optional Microsoft 365 single sign-on alongside local accounts.

### Security

- CSRF middleware on every state-changing endpoint, double-submit pattern.
- Session cookies `https_only` and `same_site=strict`; `SESSION_SECRET_KEY` is
  required and known defaults are refused at startup.
- `TrustedHostMiddleware` enforces an allowlist, blocking the Host-header
  injection that could redirect an OAuth callback.
- Login limited to five attempts per minute per IP, every attempt audited with
  its IP and outcome. Twelve-character minimum passwords.
- Wizard state — which holds Graph access tokens scoped
  `Application.ReadWrite.All` — encrypted at rest, mode `0600`, 30-minute TTL.
- M365 wizards validate the `tid` claim against `MS365_TENANT_ID`, so a wizard
  cannot be completed against the wrong tenant by accident.
- DSM port discovery restricted to private addresses, rejecting loopback,
  link-local and public ones, in three phases so a typical install resolves in
  under a second.
- The renewal engine holds an `asyncio.Lock`, so concurrent lego invocations can
  no longer corrupt the same `--path`. Runs left `running` for over an hour are
  reaped at startup.
- Domain names validated against a strict regex before they become filesystem
  paths.
- Non-root container (uid 1000, matching the typical Synology admin), `cap_drop:
  ALL`, `no-new-privileges`. Multi-arch lego download.

### Operations

- Structured logging with a `LOG_LEVEL` variable, configurable timezone,
  mtime-invalidated config cache, and a `/health` endpoint.
