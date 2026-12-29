# Self-host abrdesk with Docker

This runs abrdesk on one Linux machine: a web server with HTTPS, the gateway with a
simple panel, the orchestrator (Docker backend) and guacd. You download one file; the images
download themselves. You sign in as the one admin, or your people sign in with your organisation's
identity provider (OIDC, below). There is no billing, no wallet and no payment in this mode.

On Kubernetes: [the Helm chart](../helm/abrdesk/README.md).

Status: on 2026-12-28 each of the five files below was started in an empty Docker 29 from that file
and a `.env` alone, and a computer was created, opened in a browser and deleted. Caddy was run
with `localhost`, the others with a made-up domain and a certificate of our own. Not yet checked: a new
server with a real domain and its certificate, a server with AppArmor (Ubuntu, Debian), where the
sandbox of Chrome or Codex may need more, and Docker's own nftables mode
(`"firewall-backend": "nftables"`; the default, iptables, was checked).

## What you need

- A Linux server (x86-64) with Docker Engine 26 or newer (`docker version`) and Docker Compose 2.17
  or newer (`docker compose version`), started by systemd. Not Docker Desktop and not rootless
  Docker: the computers' firewall is set on the server itself.
- About 15 GB of free disk for the images (the download is about 2.2 GB), and disk for the files of
  your computers. Plan for at least 4 GB of RAM (an estimate, not measured).
- To reach it from other machines: a domain name whose A record points at the server, and ports
  80 and 443 open to the internet (Caddy and Traefik need them for the certificate).

## Start

1. Make a folder and download the file. Replace `<download address>` with the address of this
   folder in the public repository:
   `mkdir abrdesk && cd abrdesk && curl -fsSLo compose.yml <download address>/compose.yml`
2. Give your domain (without this step it runs at `https://localhost`, for a try on your own
   machine; the browser then warns about the certificate):
   `echo 'ABRDESK_DOMAIN=cloud.example.com' > .env && chmod 600 .env`
3. Start: `docker compose up -d`
   The first time it downloads the images. It also makes the secrets and the admin password.
4. See your address, e-mail and password: `docker compose logs setup`
   The password is shown only here, and only the first time. Keep it.
5. Open the address and sign in. In the panel, type a name, pick a size and press
   **Create computer**. Wait until it says **Running, ready**, then press **Open**.

If something does not start, `docker compose ps -a` shows which service, and
`docker compose logs <service>` says why. All settings are optional and are in
[.env.example](.env.example).

## Choose the web server

`compose.yml` brings Caddy, and is the one to take when nothing else uses ports 80 and 443. For
another web server, download one of these in step 1 in its place, and save it as `compose.yml` too.
Each one is complete. They need `ABRDESK_DOMAIN`. To change to another one later, replace the file and
run `docker compose up -d --remove-orphans` (without it the old web server keeps the ports).

| Your server | File | In `.env` |
|---|---|---|
| Nothing on ports 80 and 443 | `compose.yml` (Caddy, certificate by itself) | `ABRDESK_DOMAIN` |
| The same, and you prefer Traefik | `compose.traefik.yml` (certificate by itself) | `ABRDESK_DOMAIN` |
| You have a certificate of your own | `compose.nginx.yml` (Nginx) | `ABRDESK_DOMAIN`, `ABRDESK_CERT_DIR`: the folder with `fullchain.pem` and `privkey.pem` |
| Nginx, Caddy or another one runs on the server already | `compose.own-proxy.yml` | `ABRDESK_DOMAIN`, `ABRDESK_PORT` (3000 if not set) |
| Traefik, Nginx Proxy Manager or another one runs in Docker already | `compose.docker-proxy.yml` | `ABRDESK_DOMAIN`, `PROXY_NETWORK` |

### Your own certificate (`compose.nginx.yml`)

The folder needs the files themselves, owned by root. A Let's Encrypt `live` folder has only links, which
lead nowhere in the container. Copy them, at the first time and after each renewal (with certbot, as a
`--deploy-hook`):

```sh
mkdir -p /etc/abrdesk/certs
cp -L /etc/letsencrypt/live/cloud.example.com/fullchain.pem /etc/abrdesk/certs/
cp -L /etc/letsencrypt/live/cloud.example.com/privkey.pem /etc/abrdesk/certs/
# after a renewal, with the path of your compose.yml:
docker compose -f /root/abrdesk/compose.yml exec -T nginx nginx -s reload
```

### Your own web server on this machine

abrdesk listens on `127.0.0.1:3000` only. Your web server must do three things: HTTPS, WebSockets,
and **replace** `X-Forwarded-For` with the address it sees. The sign-in limit counts by that
address: with a header the client can choose, a person can guess passwords without the limit.

Caddy:

```
cloud.example.com {
    header Strict-Transport-Security "max-age=31536000"
    reverse_proxy 127.0.0.1:3000 {
        header_up X-Forwarded-For {remote_host}
    }
}
```

Nginx:

```nginx
map $http_upgrade $connection_upgrade { default upgrade; '' close; }
server {
    listen 443 ssl;
    server_name cloud.example.com;
    ssl_certificate     /etc/letsencrypt/live/cloud.example.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/cloud.example.com/privkey.pem;
    add_header Strict-Transport-Security "max-age=31536000" always;
    location / {
        proxy_pass http://127.0.0.1:3000;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $remote_addr;
        proxy_set_header X-Forwarded-Proto https;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection $connection_upgrade;
        proxy_read_timeout 1h;
        proxy_send_timeout 1h;
        proxy_buffering off;
    }
}
```

### Your own web server in Docker

abrdesk joins the network of your web server, which must exist (`docker network ls`). Put its name in
`PROXY_NETWORK` (`proxy` if not set). Every container on that network can reach abrdesk past your web
server, write an address of its choice in `X-Forwarded-For` and get around the sign-in limit per address
(the limit per account stays): keep only containers you trust there. On it abrdesk also has the name
`gateway`; no other container there may use that name.

- **Traefik** finds abrdesk by its labels. If yours has other names, set `TRAEFIK_ENTRYPOINT`
  (`websecure`) and `TRAEFIK_CERTRESOLVER` (`letsencrypt`).
- **Nginx Proxy Manager** (not tried yet): a proxy host for your domain, scheme `http`, forward to
  `abrdesk-gateway`, port `3000`, **Websockets Support** on, a certificate, **Force SSL** and
  **HSTS Enabled**. It adds to `X-Forwarded-For` in place of
  replacing it; the gateway reads only the last address, the one Nginx Proxy Manager added.
- **Another one**: send `https://<your domain>` to `http://abrdesk-gateway:3000`, with the three
  things above.

## Using the panel

- **Create computer**: a name and a size (Standard, Pro or Max). Linux only for now.
- **Start / Stop**: turns a computer on or off. The whole home folder is kept. The system outside it is new
  after a stop and start (the container is made again), so what was installed with `apt` is gone.
- **Open**: opens the computer in the browser.
- **Delete**: removes the computer and its files after a confirmation. This cannot be undone.
- **Sign out**: ends your session at once.

## What a computer can reach

- The internet (IPv4) and DNS.
- Not your server, not the other computers, not your local network (`10.0.0.0/8`,
  `172.16.0.0/12`, `192.168.0.0/16`, `100.64.0.0/10`), and not the address where clouds give out a
  server's own keys (`169.254.169.254`). Computers have no IPv6.
- To let every computer reach your local network, put `ABRDESK_ALLOW_LAN=on` in `.env` and run
  `docker compose up -d`. The server itself, the other computers and `169.254.0.0/16` stay closed.

The `firewall` service sets these rules on the server, in an nftables table of its own
(`inet abrdesk`), and puts them back within seconds if something removes them. No computer starts
while they are not set. After a reboot the computers that were on start again by themselves, a few
seconds after the rules.

To remove abrdesk, in this order (`docker compose down` leaves the computers running, and without
the table nothing keeps them away from your server; their files stay in the data folder):

```sh
docker ps -aq --filter label=udesk.managed=orchestrator | xargs -r docker rm -f
docker compose down
sudo nft delete table inet abrdesk
```

## Change the password

Put the new one in `.env`, in single quotes: `ADMIN_PASSWORD='at least 12 characters'`. Then run
`docker compose up -d`. Every session is signed out when the password changes. This is also the
way back in when the password is lost. `ADMIN_EMAIL` changes the address in the same way.

To keep only a hash in `.env`, make it with
`docker compose run --rm --no-deps gateway bun bin/hash-password.js` and set it as
`ADMIN_PASSWORD_HASH='...'` in place of `ADMIN_PASSWORD`.

## Many people: sign-in with your identity provider

With `AUTH_MODE=oidc` each person signs in with the organisation's account (Keycloak, Authentik,
Google Workspace, or another OpenID Connect provider) and has only their own computers.

1. At the provider, make a confidential web client (Authorization Code flow). Set its redirect
   address to `https://<your domain>/login/callback`. Allow the scopes `openid email profile`.
2. At the provider, choose who may use this client. **Everyone the provider lets through can sign
   in here and create computers.** With Google, use an "Internal" app.
3. Add these lines to `.env`:
   - `AUTH_MODE=oidc`
   - `OIDC_ISSUER`: the provider's issuer, exactly as it writes it (for Keycloak
     `https://id.example.com/realms/<realm>`). It must be https.
   - `OIDC_CLIENT_ID` and `OIDC_CLIENT_SECRET`: from step 1, the secret in single quotes.
   - `OIDC_ADMIN_EMAILS`: the administrators, separated by commas.
   - `OIDC_REVOKE_TOKEN` (optional): a new value from `openssl rand -hex 32`, if another system
     will end people's access (below).
4. Start: `docker compose up -d`
5. Check: open `https://<your domain>`. You reach the provider's page, and after it the panel.

The gateway does not start without the issuer, the client id and the client secret.

- **Who a person is**: the issuer and the provider's `sub`, not the e-mail. A new person who gets
  an old address does not get the old person's computers.
- **Administrators**: an address in `OIDC_ADMIN_EMAILS` counts only when the provider says it is
  verified (`email_verified: true`, not the text `"true"`). A provider that does not send this
  gives no administrators. An administrator uses the `/api/admin` routes (the list of
  all computers, their sizes, the events). The simple panel has no administrator page yet. An
  administrator does not see another person's screen or files.
- **Sign out** ends the session here, not at the provider.

### End a person's access

1. Switch the person off at the provider. If you do not, they can sign in again.
2. Run `docker compose exec gateway bun bin/revoke-user.js --email person@example.com`
   (or `--sub <the provider's id>`). It prints the accounts it ended.

Their sessions, open screens and other connections close at once. Their share links and the
browser access they gave to outside agents end too. Their computers and files stay. One thing
stays open: a colleague's share link that they joined without signing in. The colleague ends it.

Another system can do step 2 with
`POST /internal/oidc/revoke`, the header `Authorization: Bearer <OIDC_REVOKE_TOKEN>` and the JSON
body `{"sub": "..."}` or `{"email": "..."}`. It answers 200 with the accounts, or 404 when nobody
with this e-mail has signed in.

Without step 2, a person who is switched off at the provider keeps an open session until it runs
out (`SESSION_HOURS`, 12 hours by default), and a screen that is already open stays open.

### Move the local admin's computers to a person

Computers made with local sign-in belong to `local-admin`. In OIDC mode nobody has them in their
list until you move them. Share links made before still open them: close the ones you do not want
before you switch. All the computers go to one person.

1. Switch to OIDC (above). The new owner signs in once.
2. Stop the gateway: `docker compose stop gateway`
3. Copy the volume `abrdesk_gateway-data` to a safe place. This copy is the way back.
4. See what will move (nothing changes):
   `docker compose run --rm --no-deps gateway bun bin/move-local-computers.js --to person@example.com`
5. Run the same command with `--apply` at its end.
6. Start: `docker compose up -d gateway`. The person sees the computers in the panel.

A home computer is not moved: its new owner links it again.

## If the admin is locked out

After 5 wrong passwords from one address, or 10 wrong passwords in total, the sign-in
refuses for 15 minutes. This applies to the admin too, and to every address. Either wait
15 minutes, or restart the gateway: `docker compose restart gateway` clears the counters at
once. A restart does not change the password or the computers.

## Keep your data

These hold your data. Back them up before an update:

- The volume `abrdesk_gateway-data` (the computer records).
- The volume `abrdesk_secrets` (the secrets and the password hash made at the first start).
- The folder `/var/lib/abrdesk/desktops`, or your `DESKTOPS_HOST_DIR` (the files of each computer).
- The volume `abrdesk_caddy-data` or `abrdesk_traefik-data` (the certificates; losing it only means
  new certificates).

Update: download the same file again, then `docker compose up -d`. The new file names the new
version; your data and your `.env` stay. If `.env` has `ABRDESK_VERSION`, change it there.

If you started from a clone before 2026-12-28 with `COMPOSE_FILE=compose.yml:compose.oidc.yml` in
`.env`, replace that line with `AUTH_MODE=oidc`.

After an update from a version before 2026-12-27, press **Stop** and then **Start** once for each
computer that was made before. Until then it keeps its old rights and is outside the firewall.
What you installed with `apt` in it is gone after that (as after every change of a computer's
image). Its home folder stays: the first **Start** copies it from the old container to the server's disk, which can take
some minutes and needs as much free space as the home folder. Until that first **Start**, a backup of the folder
`desktops` does not have everything. To go back to the older version after it, use the backup from before the update: it has only `Downloads`,
`workspace` and the settings of Chrome and the code editor, as that version kept them.

Stop: `docker compose down` (the data stays). Do not add `-v`: that deletes the volumes.

## Security notes

- Only the web server listens on the internet. The Docker socket is mounted only into the
  orchestrator, which has root-equivalent power on the host: keep this server for abrdesk.
- The login has a rate limit: 5 wrong passwords from one address, and 10 for the admin
  account in 15 minutes. The account limit also stops an attacker who changes the address
  they come from. At most two password checks run at once.
- The web server replaces the client's `X-Forwarded-For` with the address it sees, and the gateway
  trusts only that one hop (`trust proxy` = 1 with local sign-in). A client cannot pick
  its own address for the limit.
- A change (POST, PUT, DELETE) sent from another site is refused, including from a sibling
  subdomain of your domain. The session cookie has no Domain attribute, so a sibling
  subdomain cannot read it.
- The gateway does not start with an empty, placeholder or short `GUAC_SECRET_KEY`,
  `ORCH_TOKEN`, `DESKTOP_SECRET` or `SESSION_SECRET`.
- The session cookie is HttpOnly, Secure and SameSite=Lax, and lasts 12 hours
  (`SESSION_HOURS` changes that, up to 168). Logout ends it at once on this server. A
  restart of the gateway forgets the logouts; a session logged out just before a restart
  may then work again until its time runs out (hours at most).
- Keep `.env` private: it can hold your password. Run `chmod 600 .env`, and do not put it in git
  or a chat.
- The person in a computer is an administrator there (`sudo`), with no more rights than Docker
  gives any container, and fewer: no raw network packets and no device files. One thing is wider
  than Docker's usual filter: five system calls that Chrome's and Codex's own sandboxes need
  (`clone`, `unshare`, `mount`, `umount2`, `pivot_root`). In the computer itself `mount` is still
  refused. A container shares the server's kernel, so keep the server's kernel up to date, and do
  not give a computer to someone you would not let run a program on the server.
- **Not limited: disk.** Docker sets no size for a computer's files. One computer can fill the
  server's disk and stop all of them. Watch the free space, or put `DESKTOPS_HOST_DIR` and
  Docker's folder on disks of their own. Memory, processor and the number of processes are limited.
- With a real domain the browser is told to use only HTTPS for it for a year (HSTS). Behind your own web
  server, that one must say it (the examples above do).
- Local sign-in has been reviewed by its author only. Get an independent review before you put
  this on the internet for other people.

## Change the code

Only for this you need a clone. In `deploy/selfhost`:
`docker compose -f compose.yml -f compose.build.yml up -d --build` builds the images from your
checkout (the desktop image takes about 10 minutes). The files for the other web servers are made
from `compose.yml`: after a change in it run `bun tools/selfhost-variants.js`.

## Not in this version

- Windows computers (the orchestrator has no Windows template yet).
- Custom sizes in the panel (the three sizes only).
- Two-factor sign-in with local sign-in (with OIDC it is the provider's), and an administrator
  page in the simple panel.
- Password reset by e-mail (set a new one, as above).
