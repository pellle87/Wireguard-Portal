# Wireguard-Portal

Self-service WireGuard VPN portal with Microsoft 365 (Entra ID) and OpenID Connect (Pocket ID, Authentik, Keycloak …) sign-in, local accounts, multiple tunnel networks and a per-network firewall.

Users sign in, and their first VPN connection is created automatically. They can then download the configuration file or scan a QR code with the WireGuard mobile app. Administrators manage tunnel networks, firewall rules and access profiles, and can disable users. Accounts that are disabled or deleted in Microsoft 365 are removed from the portal automatically.

![My devices](docs/screenshots/my-devices.png)

## Contents

- [Features](#features)
- [Screenshots](#screenshots)
- [How it works](#how-it-works)
- [Installation](#installation)
  - [Docker: all-in-one](#docker-all-in-one-portal--wireguard-on-the-same-host)
  - [Docker: portal only + separate WireGuard host](#docker-portal-only--separate-wireguard-host)
  - [Manual installation](#manual-installation-without-docker)
  - [Installing the agent](#installing-the-agent-on-a-wireguard-host)
- [First-time setup](#first-time-setup)
- [Microsoft 365 / Entra ID](#microsoft-365--entra-id)
- [OpenID Connect (Pocket ID and others)](#openid-connect-pocket-id-and-others)
- [Passkeys only, recovery codes](#passkeys-only-recovery-codes)
- [Networks, firewall and profiles](#networks-firewall-and-profiles)
- [Updates](#updates)
- [Security](#security)
- [License](#license)

## Features

- **Sign-in**
  - Microsoft 365 / Entra ID (OpenID Connect with PKCE and a verified ID token signature). Access is limited to one group, for example a group synced from on-prem Active Directory.
  - Any standard OpenID Connect provider: Pocket ID, Authentik, Keycloak, Authelia, Zitadel and others. Access, admin rights and profiles come from the provider's groups.
  - Local accounts with password, password + TOTP, or passkey (WebAuthn). The portal can also run with local accounts only.
  - Password sign-in can be turned off entirely (passkeys and SSO only), and passkeys too (SSO only). Recovery codes cover a lost passkey.
- **Self-service**: the first VPN connection is created at first sign-in. Users can add more devices up to their limit, pick the network when they have more than one, and rename or delete devices. Configurations are available as a `.conf` download or a QR code.
- **Multiple tunnel networks**: for example *Clients*, *Mobiles* and *Management*. Each network has its own address pool, client routes (split or full tunnel), DNS and NAT setting.
- **Firewall per network**: ordered allow/block rules (destination, protocol, ports) that can be added, edited and reordered, plus a default action. The agent enforces them with iptables on the WireGuard host.
- **Access profiles**: each profile is linked to one network and sets how many devices a user may have in it. Members are added on the profile itself, as individual users or as Entra groups (several groups per profile). Everyone has the default profile, and a user can hold several profiles and chooses one when adding a device. For example, only the IT group is a member of the Management profile.
- **Microsoft 365 sync**: users who are disabled, deleted or removed from the access group are removed together with their VPN peers. Roles and profiles are refreshed in the same run. When a user loses access to a network, the peers in that network are switched off.
- **Time-limited accounts**: make an account valid for a number of hours or days, or until a given date, for example for consultants or temporary staff. When the time is up, sign-in is blocked and the user's VPN connections are turned off within seconds. Devices are kept, so extending the time restores access.
- **Admin**: overview with all tunnels (connected first, last connection time and source address), users (disable, enable, delete, set validity, reset password/MFA), devices with last handshake and traffic, audit log, and all settings in the web UI. Secrets are stored encrypted.
- **WireGuard on the same host or a separate host**: the same agent script runs inside the Docker container or on any Linux server.
- **Live updates**: changes made in the portal reach the WireGuard server within about a second, through long polling. The WireGuard host needs no inbound management port.
- **Signed releases and in-app updates**: release packages are signed with **Ed25519 and ML-DSA-65** (post-quantum). The admin UI shows when a new version is available and installs it after verifying both signatures.
- Light and dark mode (automatic or chosen per user), Swedish and English UI.
- Everything is served locally: jQuery and all assets ship with the portal, and no CDNs are used. No OS cron jobs are needed.

## Screenshots

| | |
|---|---|
| ![Sign in](docs/screenshots/login.png) | ![QR code](docs/screenshots/device-qr.png) |
| Sign in with Microsoft 365, password or passkey | Configuration as QR code or `.conf` file |
| ![Admin overview](docs/screenshots/admin-overview.png) | ![Users](docs/screenshots/admin-users.png) |
| Admin overview | Users |
| ![Networks and firewall](docs/screenshots/admin-network-firewall.png) | ![Access profiles](docs/screenshots/admin-profiles.png) |
| Network with firewall rules | Access profile with users and Entra groups as members |
| ![Time-limited account](docs/screenshots/admin-user-expiry.png) | ![User with several profiles](docs/screenshots/admin-user-profiles.png) |
| Account valid for a limited time | User with several profiles |
| ![Dark mode – devices](docs/screenshots/dark-my-devices.png) | ![Dark mode – firewall](docs/screenshots/dark-admin-network-firewall.png) |
| Dark mode | Dark mode – networks & firewall |

## How it works

```
                        ┌──────────────────────────────┐
 Browser ──HTTPS──────> │ Wireguard-Portal (PHP)       │ ──> Microsoft Graph (sync)
                        │ MariaDB                      │
                        └──────────────▲───────────────┘
                                       │ HTTPS poll (token)
                        ┌──────────────┴───────────────┐
 WireGuard clients ───> │ wg-agent.sh → wg0, wg1 … +   │
  UDP 51820, 51821 …    │ iptables (same container or  │
                        │ own host)                    │
                        └──────────────────────────────┘
```

The **agent** runs on the WireGuard host and only makes outgoing HTTPS connections to the portal, so the WireGuard host needs no inbound management port.

The agent keeps a **long-polling** request open to the portal. The portal answers the moment something changes (a new device, a disabled user, a firewall rule), and the agent applies the change right away. Even when nothing changes, the agent runs at least every `INTERVAL` seconds (30 by default) to report handshakes and traffic. If long polling is unavailable, for example when a proxy cuts the connection, the agent falls back to plain polling every `INTERVAL` seconds.

Each run, the agent:

1. fetches the WireGuard servers (interfaces `wg0`, `wg1` …), each with its listen port and the addresses of its networks; servers the portal no longer lists are stopped
2. fetches the firewall rules and loads them atomically into its own chains (`WGPORTAL-FWD`, `WGPORTAL-IN`, `WGPORTAL-NAT`)
3. fetches the peer list of each server and applies it with `wg syncconf` (existing tunnels are not interrupted)
4. reports the servers' public keys, handshakes and traffic back to the portal

The agent checks everything it receives strictly before applying it. A compromised portal therefore cannot run commands on the WireGuard host or give a peer more than its own `/32`. The firewall fails closed: the tunnel is never brought up before the rules have been loaded.

### How fast changes take effect

| Change | Takes effect |
|---|---|
| Device added, deleted or disabled; user disabled or deleted | ~1 second |
| Firewall rules, default action, NAT | ~1 second |
| New network, listen port, profile/network assignment | ~1 second |
| Time-limited account expires | ~1 second after the expiry time |
| Account disabled/deleted in Microsoft 365 | at the next sync (every 5 minutes by default, configurable), then ~1 second |
| Client routes (split/full tunnel) or DNS of a network | when the user downloads the configuration again (these live in the client config) |

**Admin → Overview** shows whether live updates are active.

> **Reverse proxy:** a long-polling request stays open for up to `INTERVAL` seconds. Keep the proxy's read timeout above that; 60 seconds, the default in Nginx and Nginx Proxy Manager, works with the default `INTERVAL=30`.

## Installation

The Docker image is published for `linux/amd64` and `linux/arm64` on two registries, with the same tags (`latest` and every version):

| Registry | Image |
|---|---|
| Docker Hub | `pellle87/wireguard-portal` |
| GitHub Container Registry | `ghcr.io/pellle87/wireguard-portal` |

The examples below use Docker Hub; replace the image with the GHCR name if you prefer.

Requirements for the WireGuard host: Linux with the WireGuard kernel module (included in all current kernels), and the UDP port of every WireGuard server open from the internet (51820 for the first one, 51821, 51822 … for networks with a server of their own).

### Docker: all-in-one (portal + WireGuard on the same host)

1. Create a folder with these two files.

   `docker-compose.yml`:

   ```yaml
   services:
     wireguard-portal:
       image: pellle87/wireguard-portal:latest
       restart: unless-stopped
       depends_on:
         - db
       cap_add:
         - NET_ADMIN
       sysctls:
         - net.ipv4.ip_forward=1
         - net.ipv4.conf.all.src_valid_mark=1
       ports:
         - "8080:80"           # web UI – put a TLS reverse proxy in front
         - "51820-51829:51820-51829/udp"   # WireGuard: one port per server (wg0, wg1 …)
       environment:
         TZ: Europe/Stockholm
         WGPORTAL_DB_HOST: db
         WGPORTAL_DB_NAME: wgportal
         WGPORTAL_DB_USER: wgportal
         WGPORTAL_DB_PASS: ${DB_PASSWORD}
         WGPORTAL_APP_KEY: ${APP_KEY}
         WGPORTAL_BASE_URL: https://vpn.example.com
         WGPORTAL_TRUSTED_PROXIES: ""          # IP of your reverse proxy
         WGPORTAL_LOCAL_AGENT: "1"
         WGPORTAL_LOCAL_AGENT_TOKEN: ${LOCAL_AGENT_TOKEN}
       volumes:
         - wireguard:/etc/wireguard
         - agent-state:/var/lib/wgportal-agent

     db:
       image: mariadb:11
       restart: unless-stopped
       environment:
         MARIADB_DATABASE: wgportal
         MARIADB_USER: wgportal
         MARIADB_PASSWORD: ${DB_PASSWORD}
         MARIADB_RANDOM_ROOT_PASSWORD: "1"
       volumes:
         - db:/var/lib/mysql

   volumes:
     wireguard:
     agent-state:
     db:
   ```

   `.env`:

   ```bash
   DB_PASSWORD=<a long random password>
   APP_KEY=<output of the command below>
   LOCAL_AGENT_TOKEN=<random string, at least 20 characters>
   ```

   To generate values, run:

   ```bash
   echo "APP_KEY=base64:$(openssl rand -base64 32)"
   echo "LOCAL_AGENT_TOKEN=$(openssl rand -hex 24)"
   ```

2. Start the stack:

   ```bash
   docker compose up -d
   ```

3. Point your reverse proxy (e.g. Nginx Proxy Manager) at port 8080 with HTTPS, then open `WGPORTAL_BASE_URL`. Continue with [First-time setup](#first-time-setup).

> **Never change `APP_KEY` after installation.** It encrypts the client keys and other secrets.

### Docker: portal only + separate WireGuard host

Use this when WireGuard should run on its own server, for example in a DMZ.

```yaml
services:
  wireguard-portal:
    image: pellle87/wireguard-portal:latest
    restart: unless-stopped
    depends_on:
      - db
    ports:
      - "8080:80"
    environment:
      TZ: Europe/Stockholm
      WGPORTAL_DB_HOST: db
      WGPORTAL_DB_NAME: wgportal
      WGPORTAL_DB_USER: wgportal
      WGPORTAL_DB_PASS: ${DB_PASSWORD}
      WGPORTAL_APP_KEY: ${APP_KEY}
      WGPORTAL_BASE_URL: https://vpn.example.com

  db:
    image: mariadb:11
    restart: unless-stopped
    environment:
      MARIADB_DATABASE: wgportal
      MARIADB_USER: wgportal
      MARIADB_PASSWORD: ${DB_PASSWORD}
      MARIADB_RANDOM_ROOT_PASSWORD: "1"
    volumes:
      - db:/var/lib/mysql

volumes:
  db:
```

Then [install the agent](#installing-the-agent-on-a-wireguard-host) on the WireGuard server.

#### Environment variables

| Variable | Description |
|---|---|
| `WGPORTAL_DB_HOST`, `_PORT`, `_NAME`, `_USER`, `_PASS` | Database connection |
| `WGPORTAL_APP_KEY` | `base64:` + 32 random bytes. Encrypts secrets – never change it after installation. |
| `WGPORTAL_BASE_URL` | Public URL of the portal. Used for the Entra redirect URI and as the passkey origin. |
| `WGPORTAL_TRUSTED_PROXIES` | Comma-separated reverse-proxy IPs/CIDRs whose `X-Forwarded-For` header is trusted (can also be set in the web UI) |
| `WGPORTAL_LOCAL_AGENT` | `1` = run the WireGuard agent inside the container |
| `WGPORTAL_LOCAL_AGENT_TOKEN` | Token for the built-in agent (only accepted from 127.0.0.1) |
| `WG_ENABLE_NAT`, `WG_WAN_IF`, `WG_AGENT_INTERVAL`, `WG_LONG_POLL` | Options for the built-in agent (`WG_LONG_POLL=0` turns live updates off) |
| `TZ` | Time zone, e.g. `Europe/Stockholm` |

### Manual installation (without Docker)

Example for Debian 13 / Ubuntu 24.04 with Apache:

```bash
apt install apache2 libapache2-mod-php php-mysql php-curl php-mbstring php-zip \
    mariadb-server qrencode openssl unzip

# Database
mysql -e "CREATE DATABASE wgportal CHARACTER SET utf8mb4;
          CREATE USER 'wgportal'@'localhost' IDENTIFIED BY 'change-me';
          GRANT ALL ON wgportal.* TO 'wgportal'@'localhost';"

# Application (latest release)
cd /var/www
curl -LO https://github.com/pellle87/Wireguard-Portal/releases/latest/download/Wireguard-Portal-<version>.zip
unzip Wireguard-Portal-<version>.zip
cp Wireguard-Portal/config.sample.php Wireguard-Portal/config.php
nano Wireguard-Portal/config.php      # database, app_key, base_url
```

Point the virtual host's `DocumentRoot` to `/var/www/Wireguard-Portal/public`. A sub-folder install also works. In that case `.htaccess` files block `src/`, `sql/`, `keys/` and `config.php`, but only if `AllowOverride All` is set.

Set the file permissions. root owns the files; the web server's group may write them, which the in-app updater needs, and other users on the server get no access at all. `config.php` holds the database password and the app key, so it is readable by the web server only:

```bash
chown -R root:www-data /var/www/Wireguard-Portal
find /var/www/Wireguard-Portal -type d -exec chmod 2770 {} +
find /var/www/Wireguard-Portal -type f -exec chmod 660 {} +
chmod 640 /var/www/Wireguard-Portal/config.php

# Backups are kept next to the application, outside the web root
install -d -o www-data -g www-data -m 750 /var/www/wgportal-backups
```

The setgid bit (the `2` in `2770`) makes files the updater creates keep the `www-data` group. If you'd rather the web server can't change its own code at all, use `2750`/`640` instead and update by unpacking a new release by hand. The *Update* page then shows which folders aren't writable.

Then install the agent on the same server (next section). Use `PORTAL_URL` = your `base_url`.

### Installing the agent on a WireGuard host

```bash
apt install wireguard-tools iptables iproute2 curl

curl -L -o /usr/local/sbin/wg-agent.sh \
    https://raw.githubusercontent.com/pellle87/Wireguard-Portal/main/agent/wg-agent.sh
chmod 755 /usr/local/sbin/wg-agent.sh

cat > /etc/wgportal-agent.conf <<'EOF'
PORTAL_URL=https://vpn.example.com
AGENT_TOKEN=<token from Admin → Settings → Agent>
WG_IF=wg0
INTERVAL=30
LONG_POLL=1
ENABLE_NAT=1
WAN_IF=
EOF
chmod 600 /etc/wgportal-agent.conf

wg-agent.sh init      # creates the key of the first server (wg0) and prints the public key

curl -L -o /etc/systemd/system/wg-agent.service \
    https://raw.githubusercontent.com/pellle87/Wireguard-Portal/main/agent/wg-agent.service
systemctl daemon-reload
systemctl enable --now wg-agent
journalctl -u wg-agent -f
```

The agent creates a key pair for each WireGuard server and reports the public keys to the portal automatically; the private keys never leave the host (`/etc/wireguard/wg0.key`, `wg1.key` …). The agent only touches its own iptables chains, so your existing firewall rules stay as they are. With `ENABLE_NAT=0`, no NAT is done; in that case, route the tunnel networks to the WireGuard host on your LAN instead.

## First-time setup

1. Open the portal and create the first **local administrator**.
2. Under **Admin → Settings → WireGuard**, enter the public address (endpoint). Ports are set per server under **Admin → Networks & firewall → WireGuard servers**.
3. For a separate WireGuard host, create an agent token under **Admin → Settings → Agent** and put it in `/etc/wgportal-agent.conf`. The all-in-one container already uses `LOCAL_AGENT_TOKEN`.
4. Under **Admin → Networks & firewall**, adjust the default network or add more networks (e.g. *Clients*, *Mobiles*, *Management*), each with firewall rules.
5. Under **Admin → Access profiles**, create a profile per network you want to hand out, and add users or Entra groups as members.
6. Optionally, configure Microsoft 365 (next section).

When **Overview** shows the agent as *Online*, live updates as *Active* and a public key for every server, users can start downloading configurations.

## Microsoft 365 / Entra ID

1. In the Entra admin center, create an **App registration** (single tenant).
2. Add a **Web** redirect URI: `https://vpn.example.com/auth/entra_callback.php`. The exact value is shown under Settings.
3. Under **Certificates & secrets**, create a client secret.
4. Under **API permissions**, add the **Application** permissions `User.Read.All` and `GroupMember.Read.All`, then click **Grant admin consent**.
5. In the portal, go to **Admin → Settings → Microsoft 365** and enter:
   - Tenant ID, client ID and client secret
   - **Access group**: object ID of the group whose members may sign in. This can be a group synced from on-prem AD via Entra Connect / Cloud Sync.
   - **Admin group** (optional): members become portal administrators.
6. Click **Test Graph connection**.

The sync runs every 5 minutes by default (configurable down to 1 minute); it is triggered by the agent. A user is removed from the portal, together with their VPN peers, when the account:

- is disabled in Entra or on-prem AD,
- is deleted, or
- is no longer a member of the access group.

As a safety measure, the sync stops without removing anyone if the access group suddenly returns zero members.

## OpenID Connect (Pocket ID and others)

Any provider with OIDC discovery works. The examples use [Pocket ID](https://pocket-id.org), a small passkey-only identity provider.

1. In Pocket ID, go to **OIDC Clients → Add OIDC Client**.
   - **Callback URL**: `https://vpn.example.com/auth/oidc_callback.php`. The exact value is shown under Settings.
   - Optionally tick **Public client**. The portal then uses PKCE without a client secret.
   - Optionally limit the client to a user group under **Allowed user groups**.
2. In the portal, go to **Admin → Settings → OpenID Connect** and enter:
   - **Issuer URL**: the provider's base URL, e.g. `https://id.example.com`. For Authentik it is `https://auth.example.com/application/o/<slug>/`, and for Keycloak `https://kc.example.com/realms/<realm>`.
   - **Client ID**, and the **client secret** unless it is a public client.
   - **Access group** (optional): only members of this group may sign in. Empty means everyone the provider lets through.
   - **Admin group** (optional): members become portal administrators.
3. Click **Test the connection**. It fetches the discovery document and the signing keys.
4. Under **Admin → Access profiles → (profile) → Members**, link profiles to group names, for example `vpn-management`.

**Groups** are read from the `groups` claim of the ID token, or from the userinfo endpoint if the ID token doesn't have it. Request the `groups` scope (the default). Both the claim name and the username claim (`preferred_username` by default) can be changed.

**Keeping accounts in step with the provider:** when the provider issues a refresh token, the portal checks every user every hour (configurable).

- A user whose account was disabled or deleted, or whose sessions were revoked, is disabled, and their tunnels go off. The provider answers such a user with `invalid_grant`.
- A user who left the access group is disabled the same way.
- Roles and group-based profiles are updated.
- Network errors and provider outages never disable anyone.
- A user disabled by this check is enabled again automatically after signing in successfully. A user disabled by an administrator stays disabled.

Some providers only issue refresh tokens when the `offline_access` scope is requested (Authentik, Keycloak). Add it to **Scopes** if needed. For providers without refresh tokens, **Disable after days without sign-in** turns off accounts that haven't signed in for a set time.

Token validation:

- The ID token signature is verified against the provider's JWKS. RS256/384/512, ES256/384 and EdDSA are supported; `none` and HMAC are refused.
- Issuer, audience, `azp`, expiry and nonce are checked.
- PKCE (S256) and `state` protect the code flow.
- All provider URLs must be HTTPS.

## Passkeys only, recovery codes

**Turning off password sign-in:** under **Admin → Settings → General**, *Turn off password sign-in completely* removes these:

- the password form and the TOTP step
- the `?local=1` emergency sign-in

What remains is passkeys and SSO (Entra or OIDC). The option can only be turned on while at least one active administrator can sign in another way: a local administrator with a passkey, or an administrator who signs in through OIDC or Microsoft 365.

**SSO only:** *Turn off passkey sign-in for local accounts* also removes passkey sign-in. With both options on, the login page only shows the SSO buttons. It can only be turned on while at least one active administrator signs in through OIDC or Microsoft 365.

The portal refuses to remove the last administrator who can still sign in. It won't delete their last passkey, disable or demote them, or reset their MFA. If no such administrator is left anyway (for example, the account expired or the provider was turned off), the switched-off methods turn themselves back on, so nobody is locked out.

**Recovery codes:** local users create ten one-time codes under **My profile → Recovery codes**. A code replaces a lost passkey or authenticator app once. The user signs in at *Lost your passkey? Use a recovery code* with:

- their username
- the password, too, while password sign-in is on
- a code

Right after that they must register a new passkey before they can do anything else. A code can also be typed in at the TOTP step instead of the app's code. Codes are stored as HMAC-SHA256, never in clear text, and attempts count towards the brute-force limits.

**New users without a password:** while password sign-in is off, local users are created without a password. On the user's page, **Create one-time code** gives a code that is valid for 24 hours. The user signs in with it and registers a passkey. The same button helps someone who lost their passkey and has no recovery codes left.

**From the server** (break-glass), on a manual install:

```bash
php bin/wgportal.php password-login on          # turn password sign-in back on
php bin/wgportal.php passkey-login on           # turn passkey sign-in back on
php bin/wgportal.php recovery-code <username>   # one-time code, valid 24 hours
```

In Docker, run the same commands with `docker compose exec wgportal php /var/www/wgportal/bin/wgportal.php …`.

## Time-limited accounts

Under **Admin → Users → (user)**, set **Valid until**:

- **Valid for** N hours or days, counted from now, or
- **until a date and time**, or
- **Remove time limit**.

The validity can also be set when creating a local user, and it works for Microsoft 365 accounts too. The Entra sync never changes it.

When the time runs out:

- the user can no longer sign in, and any open session ends,
- the user's peers are removed from the WireGuard server within about a second (the waiting agent is woken),
- the event is written to the audit log as `user_expired`.

The account and its devices are kept, so setting a new time restores access with the same configurations. Users see the remaining time on their *My devices* page, and the user list shows *Expires in …* and *Expired* badges.

## Networks, firewall and profiles

**One WireGuard server per network:** every network belongs to a WireGuard server (interface), with its own key pair and UDP port. A new network gets a server of its own by default. You choose its UDP port, or leave the field empty for the next free one (51821, 51822 …). Several networks can also share one server. Choose the server in the network's form.

- Keys are separate per server, so a configuration for *Clients* can't be used against the *Management* server. Each server can also be blocked or forwarded on its own port in the outer firewall.
- Port and, for servers not managed by the agent, the public key are set under **Admin → Networks & firewall → WireGuard servers**.
- Moving a network to another server, or changing a server's port, changes its clients' configuration. Those devices must download it again; the portal says how many are affected.
- After an upgrade, all existing networks stay on `wg0` with the same key and port, so nothing changes for existing clients until you move a network.
- A separate WireGuard host needs agent 0.18 or newer for more than one server (download `wg-agent.sh` again). An older agent keeps serving `wg0` only, and the other servers show *Waiting for the agent*.
- Open each server's UDP port in the firewall and, in Docker, map a range (`51820-51829:51820-51829/udp`).

**Example layout:**

| Network | Pool | Tunnel | Firewall |
|---|---|---|---|
| Clients | 10.66.0.0/24 | split: 10.0.0.0/16 | allow DNS, intranet (443), RDP to terminal server, file servers; block the rest |
| Mobiles | 10.67.0.0/24 | full | allow DNS, block 10.0.0.0/8, allow internet |
| Management | 10.68.0.0/24 | split: 10.0.0.0/16, 10.10.0.0/16 | allow servers, SSH/HTTPS to network gear |

| Profile | Network | Members | Max devices |
|---|---|---|---|
| Standard (default) | Clients | everyone | 3 |
| Mobile | Mobiles | Entra group `Mobila användare` | 2 |
| Management | Management | Entra group `IT-drift`, plus individual users | 2 |

The model is: **network ← profile ← members**. A profile points to one network, and users or Entra groups are added under **Admin → Access profiles → (profile) → Members**. Users added manually can also be managed from the user's own page.

A member of `IT-drift` and `Mobila användare` holds all three profiles. On *My devices* they choose *Standard*, *Mobile* or *Management* when adding a device, and each profile has its own device limit. Other users only see the profiles they hold. The server enforces the choice, so a tampered request is refused.

- Rules are evaluated top to bottom, and the first match wins. If no rule matches, the network's **default action** applies. Reply traffic is always allowed.
- Destinations are IPv4 addresses or CIDRs. Ports apply to TCP or UDP, e.g. `443`, `80,443` or `8000-8100`.
- Rules apply both to traffic routed through the WireGuard host (FORWARD) and to traffic aimed at the host itself (INPUT).
- Each device belongs to the profile it was created under. When the user loses that profile (removed from the Entra group or the manual assignment), or the profile no longer includes the network, the device is turned off on the server. It comes back if access is restored.
- Changes to client routes or DNS only take effect when the user downloads the configuration again. Firewall changes take effect within about a second.

## Updates

New versions are published as GitHub releases. Each release has:

- `Wireguard-Portal-<version>.zip`
- `…zip.ed25519.sig` – Ed25519 signature
- `…zip.mldsa65.sig` – ML-DSA-65 (post-quantum) signature
- `SHA256SUMS`

Docker images `pellle87/wireguard-portal:<version>` (Docker Hub) and `ghcr.io/pellle87/wireguard-portal:<version>` (GHCR) are published as well.

**Docker:**

```bash
docker compose pull
docker compose up -d
```

Database migrations run automatically on start. In Docker the in-app *Update* page is hidden, because the image is the unit of update.

**Manual installation:** go to **Admin → Update** and click **Install update**. The portal checks for new versions every 6 hours, and a dot next to **Update** in the admin menu shows when one is available. An update runs in these steps:

1. The package is downloaded and its Ed25519 signature verified. The ML-DSA-65 signature is verified too when the server has OpenSSL 3.5 or newer, as Debian 13 does.
2. A backup of the files and the database is taken.
3. Other requests get a short *503 – being updated* while the files are replaced. Each file is written to a temporary name and renamed into place. Existing files keep their permissions, and new files and folders get the permissions of the folder they are created in. Files the new release no longer contains are removed, so an old script never stays reachable.
4. The database migrations run.

If step 3 or 4 fails, files and database are restored from the backup automatically. `config.php`, `.env` and the backup folder are never touched.

The *Update* page also checks the requirements before anything runs: the PHP zip extension, a writable backup folder, and which folders of the installation the web server can't write to. It shows the user and groups PHP runs as, and the commands that fix the permissions. It warns if `config.php` is readable by every user on the server.

**Backups:** the five latest automatic backups (taken before updates and restores) are kept. Manual backups stay until you delete them. Each backup can be downloaded or restored, which puts back both the files and the database of that version. Backups are stored in `wgportal-backups` next to the application folder, or in a folder you choose. If neither is writable, they go in `backups/` inside the application folder, protected by `.htaccess`. Backups contain the database, so their file names include a random part and downloads are for administrators only.

The public signing keys are in [`keys/`](keys/).

## Security

- Client private keys, preshared keys, TOTP secrets and the Entra client secret are encrypted at rest (libsodium `secretbox`).
- Only the device owner can view or download a configuration. Administrators can't.
- Disabling a user (or an account expiring) turns off all of the user's tunnels on the server within seconds. Enabling the user again restores the same configurations.
- Passwords are hashed with Argon2id, and the session is regenerated on login. Sessions end after 8 hours of inactivity or 12 hours in total. Changing or resetting a password, or resetting MFA, signs out the user's other sessions.
- **Brute-force protection**: failed password, TOTP and passkey attempts are counted per account and per IP address. The limits are set under **Admin → Settings → Sign-in protection and proxy** (default 5 per account / 20 per IP within 15 minutes). Blocked accounts and IPs are listed there and can be unblocked, and every block is written to the audit log.
- **Real client IP behind a reverse proxy**: add your proxy (e.g. Nginx Proxy Manager, as IP or CIDR) under the same settings. The portal then reads the client address from `X-Forwarded-For` (right to left, skipping trusted proxies, so a forged left-most entry is ignored) or `X-Real-IP`. The settings page shows which IP the portal sees and warns when a proxy is not trusted yet.
- Every form is protected by a CSRF token, and a strict Content-Security-Policy is set (no inline scripts).
- The agent validates every peer, firewall and interface line with strict patterns before applying it.
- Releases are signed with two independent algorithms: Ed25519 and ML-DSA-65.

**Staying out of sight.** The portal asks search engines and other crawlers not to index it, in four ways:

- an `X-Robots-Tag: noindex, nofollow, noarchive, nosnippet, noimageindex` header on every response (the Docker image adds it to static files too)
- a `robots` meta tag on every page
- a `robots.txt` that disallows everything
- `Referrer-Policy: no-referrer`, so other sites never learn the portal's URL from links

It also gives away as little as possible:

- the session cookie has a neutral name
- the version number is only shown to administrators
- the server signature and `X-Powered-By` are removed
- directory listings and Apache's status and CGI endpoints are disabled in the image

For extra privacy, consider not publishing the portal on a guessable hostname, and restricting it to known IP ranges in your reverse proxy.

Please report vulnerabilities privately via GitHub Security Advisories.

## License

[AGPL-3.0](LICENSE)
