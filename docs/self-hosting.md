# Self-hosting OpenKnow

This runs OpenKnow on one Linux server with Docker Compose: the server, Postgres, and
Caddy for automatic HTTPS. Postgres can also be hosted elsewhere. Traces are kept on a local volume unless you choose an
S3-compatible store. No other service is needed except an SMTP provider.

## You need

- A Linux server with Docker and the Compose plugin
- A domain name whose DNS points at the server
- SMTP credentials that support TLS. OpenKnow signs people in by email, so a public
  server won't start without them
- Ports 80 and 443 open to the internet, and SSH open to you. Nothing else has to be

## Install

```bash
git clone https://github.com/Status-Labs/openknow.git
cd openknow/deploy
cp .env.example .env && chmod 600 .env
"${EDITOR:-vi}" .env                    # domain, database password, SMTP
docker compose up -d --wait
docker compose exec app /openknow-server user add you@example.com --role admin
```

Open `https://YOUR_DOMAIN`, sign in with that address, and create an API token under
**API tokens**. On your laptop, run `openknow login https://YOUR_DOMAIN`.

To run a published image instead of building one, set `OPENKNOW_IMAGE` in `.env`.

**Set the Postgres password before the first start.** Postgres only reads it when it
creates the database, so changing it in `.env` later will lock the server out.

### Using your own reverse proxy

Remove `caddy` from `COMPOSE_PROFILES` and forward HTTPS traffic to `127.0.0.1:8484`. The proxy
must **append the client's address to `X-Forwarded-For`, or replace the header**. The
server uses the last address in it to limit sign-in attempts.

### Using a hosted Postgres

Any Postgres 17 or 18 works, such as one from a managed provider. In `.env`, remove
`postgres` from `COMPOSE_PROFILES` and set `DATABASE_URL`:

```bash
DATABASE_URL=postgres://USER:PASSWORD@HOST:5432/DATABASE?sslmode=verify-full&sslrootcert=system
```

- **Use the direct connection, not a pooled one.** One server only opens a few
  connections, so it gains nothing from a pooler.
- **Keep `sslmode=verify-full`.** `sslrootcert=system` trusts the usual public
  certificate authorities. Weaker modes don't check who you're connected to.
- **Give OpenKnow its own database and role, not the provider's admin role.** The role has to
  be able to create tables. As the admin, connected to that database, run
  `GRANT CREATE, USAGE ON SCHEMA public TO "ROLE";`. OpenKnow then owns the tables it
  creates, so keep using the same role.
- If the provider can restrict access by IP address, allow only your server's.
- Pick a region close to the server, since each page makes several queries.

### Using S3-compatible storage

In `.env`, remove `OPENKNOW_STORAGE_DIR` and set `OPENKNOW_BUCKET` and the `AWS_*`
values. Keep the bucket private, and use a key that only reaches that bucket. If the
store doesn't support bucket names as subdomains, set `OPENKNOW_S3_PATH_STYLE=1`.

Choose before you start sharing: changing the setting doesn't move existing traces.

## Update

```bash
git pull
docker compose up -d --build --wait     # published image: change OPENKNOW_IMAGE, then
                                        # docker compose pull && docker compose up -d --wait
```

Database migrations run at startup, so run only one copy of the server.

## Troubleshoot

```bash
docker compose ps
docker compose logs app caddy
curl https://YOUR_DOMAIN/readyz         # checks the database and trace storage
```
