# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Security
- Pinned all GitHub Actions across `ci.yml`, `pages.yml`, and `release.yml` to full 40-character commit SHAs, and pinned `staticcheck@v0.8.2` and `govulncheck@v1.11.0` in CI, release, and `Makefile` (#26).
- Hardened `.github/workflows/release.yml` by passing tag/version inputs via `env:` instead of inline script interpolation, escaping regex metacharacters when extracting changelog notes, adding npm caching, and running full Go and webapp quality gates before bundling (#26).
- Replaced `time.Now().UnixNano()` auth codes and access tokens in `test/mock-authentik/main.go` with `crypto/rand` hex tokens and derived redirect targets from the validated `redirect_uri` (#26).
- Replaced broad substring matching for `/api/v4/users/logout` in the webapp logout interceptor with safe URL pathname matching (#25).

### Fixed
- Gated `enforce_sso`, `auto_redirect_sso`, and `enable_slo` in `/config` on `Enable && IsValid() == nil` and required `cfg.enable` in the webapp before hiding login forms or intercepting logout (#24).
- Added `withUsernameSuffix` so username collision retries truncate the base username before appending the random suffix instead of stripping the suffix on 22-character usernames, and handled `generateRandomKey` errors (#24).
- Added a 30-second retry cooldown to `fetchPluginConfig()` and guarded `enhanceProfileAndSecurityEmail()` re-entry so failed `/config` requests no longer trigger a tight infinite retry loop (#24).
- Fixed `handleDiagnoseConnection` to classify `404`/`5xx`/unexpected token endpoint responses as errors while keeping `200` and expected `400` OAuth grant errors (`unsupported_grant_type`, `invalid_grant`, `unauthorized_client`) passing (#24).
- Fixed `checkTLSCertificate` to use `u.Port() == ""` and `net.JoinHostPort` so bare IPv6 HTTPS URLs properly default to port `443` (#24).
- Converted SLO KV tracking and revocation (`trackUserSession`, `revokeUserSessions`, `removeSessionFromSID`, `revokeSessionBySID`) to bounded `KVSetWithOptions` / `KVCompareAndDelete` CAS retry loops, deferred eviction revocation and `KVSIDPrefix` cleanup until CAS succeeds, and tracked already-handled session IDs across retries (#25).
- Fixed webapp teardown and accessibility issues: canceled queued `requestAnimationFrame` callbacks in `uninitialize()`, always unmounted `this.reactRoot` (including empty-state card), avoided clobbering subsequent `window.fetch` wrappers, cleared `RedirectURIHelper`'s copy-feedback timeout on unmount, and added `htmlFor`/`aria-label`/`disabled`/`aria-hidden` attributes across `RedirectURIHelper`, `ScopeSelector`, and `AuthentikIcon` (#25).
- Included `LICENSE`, `README.md`, and `CHANGELOG.md` in Docker-built plugin bundles (#26).

### Changed
- Clarified Authentik scope mappings (`openid`, `email`, `profile` vs the plugin's `Scopes` setting), bumped documented Go requirement to `1.26.10+` (`1.27+` recommended), and aligned **Custom Root CA / Self-Signed Certificate** and **Test Connection** UI labels in `README.md` (#24).
- Added `server/plugin_test.go`, `webapp/src/utils/__tests__/redirect.test.js`, and `csrf.test.js`, and expanded SLO CAS, `LDAPAccountManager`, `AuthentikLoginButton`, `RedirectURIHelper`, `ScopeSelector`, and `index.test.js` coverage (Go coverage `75.0%` → `76.3%`, Jest `18` → `42` tests) (#25).
- Added `-race` to `make test`, weekly `docker` Dependabot updates, `timeout-minutes`/bounded wait loop/failure logs for `integration-mock`, `postgres` healthcheck and `service_healthy` dependencies in `test/docker-compose.real-authentik.yml`, `golang:1.27-alpine` in `test/mock-authentik/Dockerfile`, env-var URL overrides in E2E scripts, and `Set-Cookie` flag + invalid/replayed `state` checks in `test/test-login.py` (#26).

## [1.3.2] - 2026-12-23

### Security
- Reject malformed JSON and unknown fields in `/api/v1/admin/unlock-ldap` and `/api/v1/admin/deactivate-ldap` with HTTP `400` (and a 1 MiB body limit) so typos never silently target all LDAP users (#20).
- Only trust `X-Forwarded-For` / `X-Real-IP` in the `/oauth2/connect` rate limiter when `RemoteAddr` is a loopback or private address (#20).
- Replaced remaining `badgeColor` `innerHTML` and `style.cssText` interpolation in `webapp/src/index.js` with DOM APIs and removed the unused `escapeHtml` helper (#20).
- Capped diagnostic discovery, JWKS, and token endpoint response reads at 1 MiB and normalized `discoveryURL` origin validation with `sameOrigin` (#22).
- Stopped logging raw expected/actual nonce values on ID token nonce mismatch (#23).

### Fixed
- Preserved sibling Mattermost sessions sharing the same OIDC `sid` during Single Logout and matched `SessionLengthWebInHours` TTL (default 30 days) across both `removeSessionFromSID` and `revokeSessionBySID` (#22, #23).
- Redirected to `/oauth2/logout` before calling native `POST /api/v4/users/logout` when `EnableSLO` is active so Mattermost sends `Mattermost-User-Id` and all tracked devices are revoked (#22).
- Fixed `LDAPAccountManager` reporting `1` account on `0` unlocked/deactivated, surfaced `failed` counts with `warning`/`danger` alerts, and preserved status alerts across reloads (#23).
- Fixed the multi-stage `Dockerfile` build (`package-lock.json` + `npm ci`, standalone `Makefile` `package` target) and added `set -e` to the server cross-compilation loop (#20, #23).
- Split space-separated scopes into unique pills and removed dead quick-add UI in `ScopeSelector` (#23).
- Replaced `innerText` with `textContent` on `/login` and removed injected empty-state/style DOM nodes in `uninitialize()` (#23).

### Changed
- Deduplicated profile field locking in `webapp/src/index.js`, `sanitizeReturnTo` in `server/oauth2.go`, and session revocation helpers in `server/slo.go` (#23).
- Hardened Go, Jest, mock Authentik, and real Authentik E2E test suites (#21).

## [1.3.1] - 2026-12-23

### Security & Dependency Updates
- Upgraded `github.com/coreos/go-oidc/v3` to `v3.22.0` (adding ML-DSA signing algorithm support for Authentik 2026.11+).
- Upgraded `golang.org/x/net` to `v0.64.0` (along with `golang.org/x/crypto`, `golang.org/x/sys`, and `golang.org/x/text`) to clear `GO-2026-7051` and `GO-2026-7052` module findings.
- Replaced `innerHTML` with DOM APIs (`document.createElement`, `textContent`, `replaceChildren`) for the email managed badge in `webapp/src/index.js`, resolving CodeQL alert #23 (`js/html-constructed-from-input`).
- Configured `setup-go` in CI and release workflows with `go-version: '1.27.x'` and `check-latest: true` so builds pick up Go 1.27.x security patches (clearing `GO-2026-7052`, `GO-2026-7051`, and `GO-2026-7038` in `go1.27.5`).
- Updated webapp dev dependencies (`cross-spawn` `7.1.2`, `minimatch` `11.0.13`, `@babel/*`, `globals`, `webpack`, `webpack-cli`).

### Changed
- Validated end-to-end compatibility with **Authentik `2026.11.1`** and **Mattermost Team Edition `12.2.1`**.
- Updated the real Authentik E2E Compose stack to `2026.11.1` with required `AUTHENTIK_WEB__BASE_URL` configuration and bumped the default Mattermost test image to `12.2.1`.
- Configured Dependabot to ignore ESLint 10 major updates while `eslint-plugin-react` peer-depends on `eslint <=9.x`.

## [1.3.0] - 2026-11-27

### Added
- OIDC Single Logout (SLO): RP-initiated logout via discovered `end_session_endpoint` (`GET /oauth2/logout`) and OIDC Back-Channel Logout (`POST /oauth2/backchannel-logout`) session revocation (`EnableSLO` setting).
- Auto-Redirect SSO (`AutoRedirectSSO` setting) to automatically redirect browser users from `/login` to Authentik when `EnforceSSO` is active (bypassable via `?no_sso=1`).
- System Console **Authentik Integration URLs** helper (`RedirectURIHelper`) to copy the OAuth2 Callback and Back-Channel Logout URLs, plus `secret: true` masking on `ClientSecret`.
- Per-IP rate limiting on `/oauth2/connect` to protect the KV store from unauthenticated floods.
- Webapp ESLint + Jest unit test suite and automated Mock & Real Authentik E2E integration jobs in CI.

### Changed
- Default `EmailVerified` on newly provisioned accounts to `false` unless explicitly confirmed (`email_verified: true`) by Authentik.
- Tracked `webapp/package-lock.json` for reproducible `npm ci` builds and CI caching.

## [1.2.1] - 2026-11-21

### Security & Dependency Updates
- Upgraded `github.com/mattermost/mattermost/server/public` to `v0.6.1` and `github.com/russellhaering/goxmldsig` to `v1.6.1`, eliminating 74 upstream CVE alerts in dependencies (including CVE-2026-13426 / GHSA-72v2-v53v-4qmm and CVE-2026-33186) and removing the legacy `server/v8` indirect dependency.

### Fixed
- Decoupled GitHub Pages deployment workflow into separate `build` and `deploy` jobs to eliminate artifact indexing race conditions.

### Added
- Added repository security policy in `SECURITY.md` detailing GitHub Private Vulnerability Reporting procedures.
- Updated `support_url` in `plugin.json` to canonical issue tracker endpoint.

## [1.2.0] - 2026-11-19

### Added
- Verified email enforcement on account auto-linking (`RequireEmailVerified` setting, enabled by default) to ensure unverified third-party emails cannot claim existing accounts.
- Server-side SSO enforcement via `UserWillLogIn` plugin hook blocking standard password logins when `EnforceSSO` is active.
- Strict configuration validation in `IsValid()` rejecting non-loopback cleartext HTTP issuer URLs.
- Tested and verified compatibility with Mattermost v12.1.0 and Authentik 2026.8.4.

### Fixed
- Resolved CodeQL security alerts (`go/cookie-httponly-not-set`) by applying literal `HttpOnly: true` on `MMAUTHTOKEN` session cookies and outputting client-accessible non-sensitive cookies (`MMUSERID`, `MMCSRF`) via explicit headers without suppression comments.

## [1.1.1] - 2026-10-31

### Added
- Added 512x512 transparent icon assets (`assets/authentik-icon.svg` and `assets/authentik-icon.png`) featuring the Authentik orange logo per Mattermost Marketplace submission guidelines.
- Added curated screenshots in `assets/screenshots/` showcasing the SSO login experience, System Console configuration, real-time connection diagnostics with dynamic scopes, and plugin management.

### Fixed
- Fixed user login redirection failure by enforcing default team auto-join during OAuth callback for all authenticating users (both newly provisioned and existing users) whenever a default team is configured.
- Corrected session cookie attributes: removed `HttpOnly` from `MMUSERID` and `MMCSRF` so the Mattermost single-page application frontend can access CSRF tokens and active session user ID, and dynamically assigned `Secure` based on Site URL protocol (`https://` vs `http://`) to support local development environments without TLS.
- Removed duplicate icon asset `assets/icon.png` in favor of canonical `assets/authentik-icon.png` and `assets/authentik-icon.svg`.

## [1.1.0] - 2026-10-28

### Security
- Upgraded Go dependencies (`oauth2`, `grpc`, and `go-jose` patch for GHSA-78h2-9frx-2jm8).
- Hardened admin endpoint authorization to use canonical `PermissionManageSystem` checks and differentiated HTTP 401 (unauthenticated) vs. HTTP 403 (insufficient permissions).
- Remediated SSRF vulnerabilities (CWE-918) in the connection diagnostic endpoint by enforcing strict server-side configuration retrieval and host verification for discovery, JWKS, and token endpoints.
- Hardened webapp redirect handling against DOM XSS and unvalidated client-side redirection (CWE-79, CWE-601) via strict origin and protocol parsing.
- Prevented path traversal in custom certificate loading (CWE-22, CWE-73) with normalized path checks and certificate extension whitelisting.
- Removed disabled TLS certificate verification (CWE-295) in diagnostic connectivity checks.
- Eliminated clear-text credential file storage (CWE-312) in integration test tooling by using pre-configured static configuration assets.
- Enforced `Secure` attribute on session and state cookies (CWE-614).
- Validated redirect URIs against authorized callback endpoints in mock Authentik test server (CWE-601).

### Added
- Added project repository homepage, issue tracker, and changelog resource links to README.

### Fixed
- Fixed missing email address and edit locking in native Profile modal for Authentik users.
- Enhanced Security modal: added Authentik SSO details, themed badges with configured brand color, and removed hover effect on non-clickable sign-in row.
- Prevented password field text overflow by removing redundant badge.
- Corrected default scopes description to `openid profile email groups` and removed `offline_access`.
- Corrected installation and configuration instructions in `README.md` to direct users to locate **Authentik for Mattermost** in Plugin Management and the System Console sidebar navigation under **Plugins** > **Authentik for Mattermost**.
- Synchronized configuration settings table in `README.md` with exact display names from `plugin.json` and added entries for `Enforce Authentik SSO`, `Test Connection & Credentials`, and `Manage Legacy LDAP Accounts`.

## [1.0.0] - 2026-10-18

### Added
- **Native OIDC SSO:** Complete OpenID Connect Authorization Code Flow with PKCE (`S256`) and nonce verification, bringing SSO across Team and Enterprise editions.
- **Verified Platform Compatibility:** Empirically tested and verified end-to-end on Mattermost v10.5, v11.11, and v12.0+ with Authentik 2026.8+.
- **Role & Group Synchronization:** Automatic synchronization of Authentik groups (e.g. `authentik Admins`) to Mattermost System Administrator privileges upon sign-in.
- **User Provisioning & Account Linking:** Automatic account creation for new Authentik users and seamless email-based linking for existing local or GitLab accounts.
- **Desktop & Mobile Support:** Popup login support with cross-window `localStorage` synchronization for Mattermost Desktop (Electron) and custom URI callback support (`mmauth://callback`) for mobile.
- **Hardened Security Architecture:** HMAC-SHA256 signed state tokens stored in KV store with strict 10-minute expiry and atomic consumption (`KVCompareAndDelete`), combined with browser-bound state cookies.
- **Admin Tools & Diagnostics:** System Console connection diagnostics and administrative endpoints for unlocking or migrating legacy LDAP accounts.
- **Turnkey Integration Testing:** Multi-stage mock Authentik provider (`test-login.py`) and live Authentik production stack test suite (`test-real-authentik.py`) verified against Authentik 2026.8+.
- **Automated CI/CD:** GitHub Pages documentation pipeline and tag-triggered multi-architecture release workflow.
