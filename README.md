# Astra Reads

A combined frontend and backend for `www.mywebsite.com`. The browser UI and Node.js API are served from the same origin, while SQLite data is stored in a private Docker volume.

## Run locally

```sh
cp .env.example .env
node -e "const c=require('node:crypto');for(const k of ['DATABASE_ENCRYPTION_KEY','DATA_ENCRYPTION_KEY','BACKUP_ENCRYPTION_KEY'])console.log(k+'='+c.randomBytes(32).toString('hex'))"
# Copy all three generated values into .env.
npm start
```

The server refuses to start without the database and application keys. SQLite is encrypted as a whole with the sqleet cipher; the database key must remain stable. Existing plaintext databases are encrypted in place on first startup with this version. Back up the database before upgrading.

Open `http://localhost:3000`. Node 24 or newer is required.

## Deploy at the website address

1. Replace `www.mywebsite.com` in `Caddyfile`, `.env.example`, and `.env` with your real domain.
2. Point the domain's DNS `A/AAAA` records to the server.
3. Create `.env` from `.env.example`.
4. Set the encryption, email and optional M-Pesa values.
5. Start the site:

```sh
docker compose up -d --build
```

Caddy automatically serves HTTPS at the configured domain. Check `https://YOUR_DOMAIN/health`.

## Required production secrets

- `DATA_ENCRYPTION_KEY`: random 64-character hexadecimal key. Store it in a secret manager.
- `DATABASE_ENCRYPTION_KEY`: separate random 64-character hexadecimal key for whole-file SQLite encryption.
- `BACKUP_ENCRYPTION_KEY`: separate random 64-character hexadecimal key.
- `DEV_EMAIL`: account receiving payment and renewal notices.
- `RESEND_API_KEY` and `MAIL_FROM`: outbound email.
- `ANTHROPIC_API_KEY`: AI lesson tools.
- `PUBLIC_URL`: exact public HTTPS URL.

Never commit `.env` or the database volume. Keep all three keys separate and store them in a secret manager. Losing or changing `DATABASE_ENCRYPTION_KEY` makes the database unreadable.

## Optional M-Pesa

Set `MPESA_CONSUMER_KEY`, `MPESA_CONSUMER_SECRET`, `MPESA_BUSINESS_SHORTCODE`, `MPESA_PASSKEY`, `MPESA_CALLBACK_URL`, and `MPESA_CALLBACK_SECRET`.

Use the sandbox API until the production Daraja credentials and callback URL are approved. Manual M-Pesa confirmation remains available.

## Backups

Create an encrypted backup:

```sh
npm run backup
```

Restore it to a separate database:

```sh
DATABASE_ENCRYPTION_KEY=... BACKUP_ENCRYPTION_KEY=... node restore-backup.js /data/backups/BACKUP.enc /tmp/astra-restored.db
```

Set `BACKUP_OFFSITE_TARGET` to an `rclone` remote for off-site copies. Set `BACKUP_RETENTION_DAYS` and `DATA_RETENTION_DAYS`. Schedule backup and retention commands on the host.

## Features

- Administrators, teachers and parents.
- First-login password changes.
- School and class profiles.
- Protected marks entry with learner IDs, conflict handling and audit history.
- Fee structures and fee records.
- Private school messages and file downloads.
- 30-day monthly and 90-day termly subscriptions.
- Automatic expiry enforcement and renewal.
- Mobile-responsive interface.
- Whole-file SQLite encryption with the sqleet cipher, plus AES-256-GCM application data encryption.
- Encrypted learner names, admission numbers, marks, parent links, and teacher assignments. Parent records are returned only for learners linked by an administrator.
- Public aggregate counts for schools, administrators, teachers, and parents.
- HTTPS through Caddy and encrypted database backups.

Before real learner use: complete HTTPS/DNS setup, email delivery testing, M-Pesa credential verification, data-retention approval, restore testing, access testing, incident procedures, and a Kenyan privacy/compliance review. Private messages are application-access controlled, not end-to-end encrypted. The database and backup files are encrypted at rest; protect the database, application, and backup keys separately.
