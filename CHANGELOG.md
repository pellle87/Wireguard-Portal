# Changelog

## 0.23 – 2026-12-27

- Access profiles → Members always show both *Microsoft 365 (Entra) groups* and *OIDC groups*. Before, the Entra section was hidden when only OpenID Connect was configured. You can now control access to each network with Entra groups, OIDC groups or both. A provider that isn't configured yet shows a note and a link to Settings, and its groups take effect once it is configured.

## 0.22 – 2026-12-27

- Access profiles → Members: name suggestions while typing.
  - **Users:** matches on name, username and e-mail. Each suggestion shows the account type (local, Microsoft 365, Pocket ID …). Use the arrow keys and Enter, or click. The chosen user is added by id, so two accounts with the same username can't be mixed up.
  - **OIDC groups:** suggests group names the portal has seen at sign-in or in the background check.

## 0.21 – 2026-12-27

- Choosing *New server of its own* for a network shows a port field. Enter the UDP port for the new server, or leave it empty to get the next free one. Ports already in use are refused.
- The network form now shows the server an existing network runs on, even for networks created before 0.18.

## 0.20 – 2026-12-27

- Overview: the agent's address is now the real one when the portal sits behind a trusted reverse proxy (*Trusted proxies* in Settings), instead of the proxy's address.

## 0.19 – 2026-12-27

- Settings: *Save* and *Test the connection* sit side by side (OpenID Connect and Microsoft 365) instead of stacked against each other.

## 0.18 – 2026-12-27

**One WireGuard server per network**

- Every network belongs to a WireGuard server (interface `wg0`, `wg1` …) with its own key pair and UDP port. A new network gets its own server by default; several networks can still share one.
- The agent creates and keeps the private key of each server on the WireGuard host (`/etc/wireguard/wgN.key`), reports the public keys, and starts and stops interfaces as servers are added or removed. Firewall jumps are added per interface and removed when an interface goes away.
- New *WireGuard servers* section under Networks & firewall: port per server, a manual public key for servers not managed by the agent, and the endpoint and key of each. Port and manual key have moved there from Settings → WireGuard.
- Upgrades keep every existing network on `wg0` with the same key and port, so existing client configurations keep working. Moving a network to another server tells you how many devices must download their configuration again.
- Compatibility: the new agent still works with an older portal (one interface, as before), and an older agent keeps serving `wg0` against a new portal.
- Docker: the compose example maps UDP 51820–51829.

## 0.17 – 2026-12-14

- **SSO only:** new setting that turns off passkey sign-in for local accounts. It can only be enabled while an active administrator signs in through OpenID Connect or Microsoft 365. Together with *Turn off password sign-in*, the login page only offers SSO.
- An administrator who signs in through SSO now also counts when turning off password sign-in. A local admin passkey is no longer required.
- The last administrator who can still sign in is protected against deletion, disabling and demotion. If none is left anyway, the switched-off methods turn themselves back on.
- CLI: `php bin/wgportal.php passkey-login on|off`.

## 0.16 – 2026-12-14

- Spacing between a table and the form below it in a card. For example, *Add passkey* on My profile no longer sits against the passkey list.

## 0.15 – 2026-12-14

**OpenID Connect: Pocket ID, Authentik, Keycloak and others**

- Sign in with any standard OIDC provider, using discovery, the code flow with PKCE, state and nonce. Public clients without a secret are supported.
- The ID token signature is verified against the provider's JWKS (RS256/384/512, ES256/384, EdDSA). Issuer, audience, `azp` and expiry are checked.
- Access group, admin group and access profiles come from the provider's groups (`groups` claim, or userinfo as a fallback). Access profiles can be linked to OIDC group names.
- Background check through refresh tokens: users the provider rejects, or who left the access group, are disabled and their tunnels go off. They are enabled again when they sign in successfully. Without refresh tokens, accounts can instead be disabled after a number of days without sign-in.
- The overview shows the sync status per identity provider.

**Passkeys only**

- New setting that turns off password sign-in completely, including TOTP and `?local=1`, so only passkeys and SSO remain. It can only be enabled while an active administrator has a passkey.
- The last administrator with a passkey is protected against losing access. If none is left anyway, password sign-in turns itself back on.
- While passwords are off, local users are created without a password and get a one-time code to register their passkey.

**Recovery codes**

- Ten one-time codes per local user (My profile), stored as HMAC. They replace a lost passkey or authenticator app; afterwards the user must register a new passkey. They can also be used at the TOTP step.
- Administrators can issue a one-time code that is valid for 24 hours. Resetting MFA also removes the user's codes.
- New CLI `bin/wgportal.php`: `password-login on|off`, `recovery-code <user>` and `migrate`, for break-glass access from the server.

## 0.14 – 2026-12-14

**Safer in-app updates (manual installations)**

- A backup of the files and the database is taken before every update. If replacing the files or migrating the database fails, both are restored automatically.
- New *Backups* section on the Update page:
  - take a backup, or download, restore or delete one
  - choose the backup folder
  - the five latest automatic backups are kept
  - backups are stored outside the web root when possible, and their names are unguessable
- Requirement check before updating: the zip extension, a writable backup folder, and folders the web server can't write to. It shows who PHP runs as and the commands that fix the permissions. It warns about a world-readable `config.php`. The Install button is hidden until everything is in place.
- Files are replaced in maintenance mode (503 for other requests). Existing files keep their permissions, and new files and folders inherit the permissions of their folder, setgid included.
- Files that are no longer part of the release are removed, so old scripts don't stay reachable.
- README: recommended permissions are `root:www-data` with `2770`/`660`, and `640` for `config.php`, replacing `chown -R www-data`.

## 0.13 – 2026-12-14

**Not indexed, low profile**

- Every response carries `X-Robots-Tag: noindex, nofollow, noarchive, nosnippet, noimageindex`; pages also have a `robots` meta tag, and `robots.txt` disallows everything.
- `Referrer-Policy: no-referrer`, plus `Permissions-Policy`, `Cross-Origin-Opener-Policy`, `Cross-Origin-Resource-Policy` and `X-Permitted-Cross-Domain-Policies` headers.
- The session cookie is renamed to the neutral `sid` (everyone signs in again once), and the version number in the footer is only shown to administrators.

**Security review fixes**

- Docker image: directory listings, `mod_autoindex`, `mod_status` and the CGI alias are disabled. Nothing outside `public/` can be served, ETags and `TRACE` are off, and PHP errors are never displayed.
- Changing your password or turning off TOTP, and an admin resetting a password or MFA, now signs out the user's other sessions (new `auth_version`, migration 007).
- Sessions now also end 12 hours after sign-in (absolute limit), in addition to the 8-hour idle limit.
- Re-entering the current password on *My profile* is now covered by the brute-force limits.

## 0.12 – 2026-12-13

- **Own icon**: an original shield-and-tunnel icon is used as the favicon (SVG, 32 px PNG and `favicon.ico`), as the Apple touch icon and in the top bar instead of the "wg" text.
- README screenshots updated.

## 0.11 – 2026-12-13

- Fixed: password managers (e.g. Bitwarden) treated the sign-in protection fields as login fields. The fields are renamed, and admin settings fields are marked to be ignored by Bitwarden, 1Password and LastPass.
- Fixed: the *Time window (minutes)* field was misaligned next to labels that wrapped onto two lines. The labels are shorter now.

## 0.10 – 2026-12-13

- **Configurable brute-force protection**: max failed attempts per account, max per IP address and the time window are set under Admin → Settings → *Sign-in protection and proxy*. This applies to password, TOTP and passkey sign-in. Currently blocked accounts and IPs are listed with an *Unblock* button, and reaching a limit is logged as `login_blocked`.
- **Real client IP behind reverse proxies**: trusted proxies (IP or CIDR, IPv4/IPv6) can be set in the web UI, in addition to `WGPORTAL_TRUSTED_PROXIES`. `X-Forwarded-For` is read right to left, skipping trusted proxies, so a forged left-most value is ignored; `X-Real-IP` is used as a fallback. The settings page shows the IP the portal sees and warns when traffic comes through an untrusted proxy.
- Disabled or expired users: their devices are now clearly shown as *Off (account)* on the user page. Their tunnels were already removed from the server.

## 0.09 – 2026-12-13

- **Simpler access profiles**: each profile is now linked to exactly one network (a single choice instead of checkboxes). The separate *default network* setting is gone.
- **Members on the profile page**: under Admin → Access profiles → (profile) → *Members*, add and remove **users** (search by username) and **Entra groups** (several per profile, with the name read from Entra or entered manually). The list shows where each member's access comes from (manual or Entra group).
- The default profile still applies to everyone and has no member list.
- Migration 006 moves each profile's former single Entra group to the new group list. Profiles from earlier versions that pointed to several networks keep them until they are saved again.

## 0.08 – 2026-12-13

- **Edit firewall rules**: every rule has an *Edit* button, which opens the rule in a form with its current values. Changes reach the WireGuard server within about a second.
- **All tunnels on the overview**: a list of every device. Connected tunnels come first, then the rest by most recent connection. It shows user, device, profile/network, IP, when it last connected (relative time, timestamp and source address) and traffic. Devices that are turned off are marked, and the list has a quick search.
- **Update menu hidden in containers**: in Docker the Update page, menu item and update notice are hidden and no update checks are made, since a container is updated by pulling a new image.
- Fixed: radio buttons and checkboxes in some forms were stretched across the full width (regression in 0.07).

## 0.07 – 2026-12-13

- **Several profiles per user**: everyone has the default profile, plus all profiles whose Entra group they are in, plus profiles an admin assigns manually. Previously only one profile applied.
- **Choose profile when adding a device**: *My devices* lists the user's profiles (and networks when a profile has more than one) with used/max per profile. Full profiles are shown but cannot be chosen.
- The device limit now applies per profile, and each device remembers its profile. Losing a profile turns its devices off on the server; regaining it turns them back on.
- Admin → Users shows each profile's source (all users / Entra group / manual), and manual profiles are set with checkboxes.
- Fixed: long hint texts (e.g. the server public key under Settings) overflowed their card.
- Migration 005 moves existing profile assignments and links existing devices to their profile.

## 0.06 – 2026-12-13

- **Fixed:** fresh installations and upgrades from 0.01 failed with a MariaDB syntax error in migration 002 (`IF NOT EXISTS` was placed after `CONSTRAINT` instead of after `FOREIGN KEY`). Every page returned HTTP 500. Installations stuck in this state are repaired automatically when updating to 0.06.
- A failed database migration now shows a plain "database could not be updated" page (HTTP 503) and logs the migration name and error, instead of a PHP fatal error.
- **Automated tests against real MariaDB** (10.6, 10.11 and 11.4) on every push. They cover a fresh install, re-running all migrations, upgrading from 0.01 with data, recovering a half-applied migration 002, and the core logic (devices, profile/network rules, agent exports, long polling, expiry). A release is only built when all tests pass.

## 0.05 – 2026-12-13

- **Time-limited accounts**: an account can be valid for N hours or days, until a given date and time, or without a limit. This can be set on any user (local or Microsoft 365) and when creating a local user.
- When the time runs out, sign-in is blocked, open sessions end and the user's peers are removed within about a second. The long-polling agent is woken, and the event is logged as `user_expired`. Devices are kept, so extending the time restores access.
- Users see how long their account is valid on *My devices*. The admin user list shows *Expires in …* / *Expired* badges.
- One shared check (`account_block_reason`) now handles disabled and expired accounts for every sign-in method.

## 0.04 – 2026-12-13

- **Live updates via long polling**: the agent keeps a request open to the portal (`action=wait`), and the portal answers as soon as the configuration changes. Changes reach the WireGuard server within about a second instead of up to 30 seconds. The connection still only goes out from the WireGuard host.
- The agent falls back to polling every `INTERVAL` seconds if long polling is unavailable. It can be turned off with `LONG_POLL=0` (`WG_LONG_POLL=0` in Docker).
- Admin → Overview shows whether live updates are active.
- Changes that previously did not notify the agent now do: manual profile override per user, WireGuard settings (listen port), role/profile changes from the Microsoft 365 sync and at sign-in.
- The agent API no longer starts PHP sessions.
- README: how long polling works, how fast changes take effect, and a note on reverse-proxy timeouts.

## 0.03 – 2026-12-13

- **Dark mode**: light, dark or automatic (follows the operating system). Switch with the button in the top bar or under My profile. The choice is saved per user, and in a cookie on the sign-in page.
- QR codes are always shown black on white so phones can scan them in both themes.
- All colours are now CSS variables.

## 0.02 – 2026-12-12

- **Multiple tunnel networks** (e.g. Clients, Mobiles, Management). Each network has its own address pool, client routes (split/full tunnel), DNS, keepalive and NAT setting. All networks share one WireGuard interface and port.
- **Firewall per network**: ordered allow/block rules (destination, protocol, ports) and a default action. The agent enforces them with its own iptables chains (`WGPORTAL-FWD`, `WGPORTAL-IN`, `WGPORTAL-NAT`), loaded atomically, and fails closed.
- Access profiles now choose which networks a group may use, plus a default network for the first device. Users pick the network when creating a device. Devices in a network that is no longer allowed are switched off on the server.
- **Signed releases**: packages are signed with Ed25519 and ML-DSA-65. The GitHub workflow builds the zip, signs it, publishes the release and pushes the Docker image to GHCR.
- **In-app updates**: Admin → Update checks GitHub, verifies both signatures and installs the new version (manual installs). Docker installs are told to pull the new image.
- The agent manages interface addresses, firewall and NAT itself; `PostUp` rules are no longer used. A server key from 0.01 is reused.
- Security hardening: the setup page is locked permanently after first use, Graph paging links are restricted to graph.microsoft.com, email validation was added, and PHP errors are never displayed.
- Fixed menu highlighting and added a favicon placeholder.
- README with installation guide, compose examples and screenshots.

## 0.01 – 2026-12-12

Initial version.

- Self-service portal: users list their VPN devices, download the `.conf` file or scan a QR code, and add, rename or delete devices.
- The first VPN connection is created automatically on first login.
- Sign-in with Microsoft 365 / Entra ID (OIDC + PKCE, ID token signature verification). Access is limited to one access group, and an optional admin group grants the administrator role.
- Local accounts with password, TOTP and passkeys (WebAuthn, ES256/RS256). Admins can optionally require MFA. A break-glass admin login is available when local sign-in is disabled.
- Access profiles (split/full tunnel, networks, DNS, max devices, keepalive), mapped to Entra groups or set per user.
- Entra sync that removes users who are disabled, deleted or out of the access group, and refreshes roles and profiles. Includes a safety stop on empty group results.
- Admin pages: overview, users (disable, enable, delete, reset password/MFA, device control), profiles, settings and audit log.
- `wg-agent.sh` for same-host or remote WireGuard servers: pull-based peer sync via `wg syncconf`, strict peer validation and handshake/traffic reporting.
- Docker image with an optional built-in agent, plus compose examples.
- Swedish and English UI.
