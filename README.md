# Sentinel — bot

Discord moderation bot with a server-protection suite. This is one of two
deployables — the other is `sentinel-website` (dashboard + landing page).
They connect to the same Postgres database over the network; they don't
share a filesystem, so they can run on completely different hosts.

## Setup

1. `npm install`
2. Copy `.env.example` to `.env`, fill in:
   - `DISCORD_TOKEN`, `CLIENT_ID` — Discord Developer Portal > your application
   - `DATABASE_URL` — your Postgres connection string (see below)
3. `npm start`

The bot creates its tables automatically on first run — no separate
migration step.

`DISCORD_TOKEN`, `CLIENT_ID`, and `DATABASE_URL` are required — the bot
exits immediately on startup if any of them are missing. When deploying
to a hosting platform such as Railway, set these three as environment
variables in the service settings instead of committing a `.env` file.

## Getting a free Postgres database (Supabase)

1. Create a project at supabase.com (free tier, no card required).
2. Project Settings > Database > Connection string > URI.
3. Copy that into `DATABASE_URL` in `.env`. It looks like:
   `postgresql://postgres:[PASSWORD]@[HOST]:5432/postgres`
4. Use the **same** connection string in `sentinel-website/backend/.env` —
   both processes read and write the same tables.

## Required Discord permissions and intents

When generating the bot's invite URL in the Developer Portal:

**Permissions:** Kick Members, Ban Members, Moderate Members, Manage Roles,
Manage Channels, Manage Guild, Manage Emojis and Stickers, Manage Messages,
View Audit Log, View Channels, Send Messages, Embed Links.

**Privileged Gateway Intents** (Developer Portal > Bot settings — the bot
won't connect without these): Server Members Intent, Message Content Intent.

The website's landing page computes an invite link from these same
permissions — see `sentinel-website/frontend/index.html` if you add or
remove any and need to regenerate the permission integer.

## Commands

`/kick` `/ban` `/mute` `/unmute` `/warn` `/warnings` `/clearwarns` `/purge`
`/trust add|remove` `/config view|modlog|muterole|warnthreshold|toggle`

## Protection suite

Toggle individually via `/config toggle` or from the website dashboard —
both write to the same settings row, so either one takes effect immediately
without restarting the bot:

anti_mention, anti_vanity (detect-only), anti_server_rename,
anti_server_icon, anti_role_rename, anti_channel_rename, anti_emoji_delete
(detect-only), anti_emoji_rename, anti_invite_delete (detect-only),
anti_ghost_ping, anti_raid, spam_filter, link_filter, invite_block,
verification.

## Known limitations — read before assuming behavior

- **Audit log lag.** Discord doesn't push audit log entries in real time.
  This bot polls every 5 seconds (`AUDIT_POLL_INTERVAL_MS` in `index.js`).
  Revert features have a real window — typically under 10 seconds,
  sometimes more — where an unauthorized change is live before Sentinel
  reacts. No bot can offer a true-instant version of this; the delay is on
  Discord's side, not implementation quality.
- **Anti-vanity, anti-emoji-delete, and anti-invite-delete are
  detect-only.** Vanity URLs require Server Boost level 3 and a manual
  change. Deleted emoji image data isn't retrievable via the API. Deleted
  invites can't be recreated with the same code. All three log the event
  to your mod-log channel; none can silently undo it.
- **Anti-raid does not mute the server.** It flags rapid joins and relies
  on verification (if enabled) to slow unverified accounts. It does not
  restrict `@everyone` send permissions automatically — that's a
  significant, hard-to-reverse action left to a human decision in this
  build. Ask if you want a real auto-lockdown mode added.
- **Verification doesn't auto-assign a role yet.** It DMs the configured
  message on join. Auto-granting a role on verification needs a role ID,
  which isn't collected yet — a natural next `/config` subcommand.
- **Snapshots refresh every 60 seconds** (`SNAPSHOT_REFRESH_MS`). Two
  unauthorized renames of the same entity within that window can cause a
  revert to land on the first bad name instead of the true original. Real
  edge case on very active servers, not hypothetical.
- **No runtime verification against Discord's live API was possible while
  building this** — this environment has no outbound network access.
  Every file was syntax-checked (`node --check`), not executed against
  real Discord or Postgres endpoints. Test against your own credentials
  before relying on it.
