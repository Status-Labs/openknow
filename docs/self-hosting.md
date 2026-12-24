# Self-hosting OpenKnow

This runs OpenKnow on one Linux server with Docker Compose: the server, Postgres, and
Caddy for automatic HTTPS. Traces are kept on a local volume unless you choose an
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

Set `COMPOSE_PROFILES=` (empty) and forward HTTPS traffic to `127.0.0.1:8484`. The proxy
must **append the client's address to `X-Forwarded-For`, or replace the header**. The
server uses the last address in it to limit sign-in attempts.

### Using S3-compatible storage

In `.env`, remove `OPENKNOW_STORAGE_DIR` and set `OPENKNOW_BUCKET` and the `AWS_*`
values. Keep the bucket private, and use a key that only reaches that bucket. If the
store doesn't support bucket names as subdomains, set `OPENKNOW_S3_PATH_STYLE=1`.

Choose before you start sharing: changing the setting doesn't move existing traces.

## Back up

```bash
./backup.sh                             # writes backups/openknow-<time>.tar.gz
```

To run it nightly and keep two weeks, add this with `crontab -e`:

```cron
15 3 * * * KEEP_DAYS=14 /path/to/openknow/deploy/backup.sh >> /var/log/openknow-backup.log 2>&1
```

The cron user must be able to run Docker and write to that log. **Copy the backups to
another machine**, since a backup on the same disk won't survive losing the server.

- Backups contain private trace content. Encrypt them wherever you send them.
- With S3 storage, the backup contains only the database. Protect the bucket separately.
- `.env` isn't included. Keep a copy in a password manager.

## Restore

```bash
./restore.sh backups/openknow-<time>.tar.gz
```

This replaces the whole database, so anything shared since the backup is lost. To move
to a new server, install there with the same `.env` and then restore. Try a restore on a
spare machine before you need one.

**Restoring can bring back removed content.** If you purged a trace after the backup was
made, purge it again. Traces unshared since then also become visible again. When you purge a
leaked secret, delete the older backups that contain it too.

## Update

```bash
./backup.sh
git pull
docker compose up -d --build --wait     # published image: change OPENKNOW_IMAGE, then
                                        # docker compose pull && docker compose up -d --wait
```

Database migrations run at startup, so run only one copy of the server. There are no
down migrations: to roll back, check out the older version (or set the older image) and
restore the backup you made before updating.

## Troubleshoot

```bash
docker compose ps
docker compose logs app caddy
curl https://YOUR_DOMAIN/readyz         # checks the database and trace storage
```
