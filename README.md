# Wipey

A Slack app that lets you delete your own recent messages with a slash command:

```
/wipey 20
```

deletes your last 20 messages in the current conversation (max 200 per run).

## How it works

1. Open the app's **Home tab** in Slack and submit a **user token** (`xoxp-...`) with the scopes from the manifest shown there (`source/mainfests/wiped.json`): `channels:history`, `groups:history`, `im:history`, `mpim:history`, `chat:write`.
2. The token is encrypted and stored in the database.
3. `/wipey <number>` reads the channel history with your token, finds your messages, and deletes them newest-first. Only you can see the confirmation.

## Setup

`.env` in `source/` needs:

```
SLACK_APP_TOKEN=xapp-...        # app-level token, connections:write
SLACK_BOT_TOKEN=xoxb-...        # bot token for the Wipey app
SLACK_SIGNING_SECRET=...
DATABASE_URL=...                # SQLAlchemy URL, e.g. postgresql://user:pass@host/db
ENCRYPTION_KEY=...              # any long random string; encrypts stored user tokens
```

Keep `ENCRYPTION_KEY` stable — losing it makes stored tokens undecryptable.

Run from `source/`:

```
python main.py
```

The `/wipey` slash command must be created in the bot app's settings on api.slack.com (Socket Mode).
