# Wipey

A Slack app that deletes your messages with a slash command:

```
/wipey <thread_link | thread_ts | threaded_message_link | number | all | disconnect | help>
```

| Argument | Deletes |
| --- | --- |
| none or `help` | Nothing; shows usage. |
| a number N | Your last N messages in the current conversation. |
| `all` | Every message of yours in the current conversation, thread replies included. |
| a thread link, a link to any message in a thread, or a thread `ts` | Your messages in that thread. A bare `ts` means a thread in the current conversation. |
| `disconnect` | Your saved token, from Wipey. See [Disconnecting](#disconnecting). |

Every wipe asks you to confirm first. Once confirmed, the same message shows progress with **Stop** and **Refresh** buttons. Wipey deletes newest to oldest, about 50 messages a minute to stay under Slack's `chat.delete` rate limit. The Home tab always shows your last wipe's result, which matters for wipes longer than the 30 minutes Slack lets Wipey update the message.

Wipey deletes your messages, `/me` messages, and file shares. It leaves Slack's system lines, such as "joined the channel", and reports how many it left.

## How your token is kept

1. On the app's **Home tab**, or from `/wipey`, press **Set up Wipey**, choose a **passkey**, then press **Connect with Slack** and approve Wipey. If Connect with Slack is off or your workspace blocks it, submit a **user token** (`xoxp-...`) from an app made with the manifest shown there, plus a passkey, instead.
2. Wipey encrypts the token with your passkey (scrypt + Fernet) as soon as it gets it, and stores only the ciphertext. A pasted token is checked with `auth.test` first.
3. The passkey lives only in Wipey's memory. After Wipey restarts, the Home tab asks for your passkey again, never your token.

Anyone with a copy of Wipey's database can try passkeys against it offline, so a new passkey must be 12 to 256 characters, use no spaces other than the ordinary space and no line breaks or invisible characters (the joiners some scripts and emoji need are fine), not be made only of parts of your Slack ID or username, in any order, not be one of about 46,000 leaked passwords (see `source/data/README.md`), and get [zxcvbn](https://github.com/dwolfhub/zxcvbn-python)'s top score (4 of 4, at least 10^10 guesses), which catches common words and your names with padding, substitutions, or repeats. zxcvbn scores only the first 32 characters, and stops before a 13th distinct look-alike symbol such as `@` or `1`, so every check is fast. Four random words pass easily. Wipey checks this wherever you choose a passkey: setup, **Choose another passkey**, and the token forms. Passkeys chosen before these rules still unlock Wipey, which then suggests changing yours: if you pasted your token, submit it again with a new passkey under **Replace your token**; if you connected with Slack, **Disconnect** first, since setup is refused while you're set up, then set Wipey up again.

Wipey deletes the messages of whoever owns the token.

## Disconnecting

**Disconnect** on the Home tab, or `/wipey disconnect`, asks you to confirm, then deletes your saved token, forgets your passkey and any unused Connect with Slack link, and stops a running wipe after the message it is deleting. Each confirmation works once, and a newer one replaces it. When Wipey is unlocked, the confirmation's **Also revoke the token in Slack** box, ticked by default, also calls `auth.revoke`, which stops the token working in any app it came from. A token Slack already treats as revoked counts as revoked. If Slack doesn't confirm the revoke, Wipey still deletes the token and says how to revoke it yourself, as a locked Wipey's confirmation does instead of offering the box: under **Tools & settings > Manage apps** in Slack, or **OAuth & Permissions > Revoke Tokens** on api.slack.com/apps for your own app.

When a token Wipey got through Connect with Slack is revoked on Slack's side, Slack sends `tokens_revoked`. Wipey can't tell a pasted token from a connected one, so if your passkey is cached it first checks the stored token with `auth.test` and keeps it if it still works. If Wipey is locked it can't check, so it removes the token it held and says so; reconnect or paste a token again to keep using Wipey. Slack doesn't tell Wipey about pasted tokens being revoked, since they belong to your own app.

## Setup

`.env` in `source/` needs:

```
SLACK_APP_TOKEN=xapp-...        # app-level token, connections:write
SLACK_BOT_TOKEN=xoxb-...        # bot token for the Wipey app
SLACK_SIGNING_SECRET=...
DATABASE_URL=...                # SQLAlchemy URL, e.g. postgresql://user:pass@host/db
```

Run from `source/`:

```
python main.py
```

The `/wipey` slash command and interactivity must be enabled in the Wipey app's settings on api.slack.com (Socket Mode). Under **Event Subscriptions > Subscribe to bot events**, add `app_home_opened` and `tokens_revoked` (`settings.event_subscriptions.bot_events` in the manifest). Neither needs a scope, so the app needn't be reinstalled.

## Connect with Slack

Connect with Slack lets people authorize Wipey's own app instead of making their own. Socket Mode still carries every Slack event; the only web traffic is Slack's redirect back after someone approves Wipey. Add these to `.env`:

```
SLACK_CLIENT_ID=...             # Basic Information > App Credentials
SLACK_CLIENT_SECRET=...
SLACK_REDIRECT_URI=https://wipey.example.com/slack/oauth_redirect
OAUTH_PORT=3000                 # optional; 3000 by default
```

If any of the first three is missing, Connect with Slack is off and the Home tab offers token pasting only. Wipey removes the client ID and secret from its environment before starting Bolt, which would otherwise switch to its own installation flow and stop using the bot token.

In the Wipey app's settings on api.slack.com:

1. **OAuth & Permissions > Redirect URLs**: add exactly the `SLACK_REDIRECT_URI` value.
2. **OAuth & Permissions > User Token Scopes**: add `channels:history`, `groups:history`, `im:history`, `mpim:history`, and `chat:write`.

Wipey serves the redirect path, and nothing else, on `127.0.0.1:OAUTH_PORT`. Put a reverse proxy in front of it to terminate HTTPS, for example with Caddy:

```
wipey.example.com {
    reverse_proxy 127.0.0.1:3000
}
```

or nginx:

```
location /slack/oauth_redirect {
    access_log off;
    proxy_pass http://127.0.0.1:3000;
}
```

Turn off the proxy's access log for this path, or strip query strings from it, because Slack's redirect carries a one-time code. In Docker, run the container with `--network host` so the proxy can reach Wipey's localhost port.

Wipey asks Slack for a token in the workspace its bot token belongs to, and saves nothing if Slack returns a token for another person or workspace. If a connected token stops working, **Reconnect with Slack** on the Home tab replaces it, encrypted with the same passkey.

Members can connect without an admin unless the workspace requires app approval; they can still paste a token then. Everyone who connects shares Wipey's Slack rate limits in that workspace, so wipes running at the same time slow each other down.

## Development

```
pip install -r requirements-dev.txt
flake8
pytest
```
