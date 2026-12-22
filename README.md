# Wipey

A Slack app that deletes your messages with a slash command:

```
/wipey <thread_link | thread_ts | threaded_message_link | number | all | help>
```

| Argument | Deletes |
| --- | --- |
| none or `help` | Nothing; shows usage. |
| a number N | Your last N messages in the current conversation. |
| `all` | Every message of yours in the current conversation, thread replies included. |
| a thread link, a link to any message in a thread, or a thread `ts` | Your messages in that thread. A bare `ts` means a thread in the current conversation. |

Every wipe asks you to confirm first. Once confirmed, the same message shows progress with **Stop** and **Refresh** buttons. Wipey deletes newest to oldest, about 50 messages a minute to stay under Slack's `chat.delete` rate limit. The Home tab always shows your last wipe's result, which matters for wipes longer than the 30 minutes Slack lets Wipey update the message.

Wipey deletes your messages, `/me` messages, and file shares. It leaves Slack's system lines, such as "joined the channel", and reports how many it left.

## How your token is kept

1. On the app's **Home tab**, submit a **user token** (`xoxp-...`) from an app made with the manifest shown there, plus a **passkey** you choose.
2. Wipey checks the token with `auth.test`, encrypts it with your passkey (scrypt + Fernet), and stores only the ciphertext.
3. The passkey lives only in Wipey's memory. After Wipey restarts, the Home tab asks for your passkey again, never your token.

Wipey deletes the messages of whoever owns the token.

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

The `/wipey` slash command and interactivity must be enabled in the Wipey app's settings on api.slack.com (Socket Mode).

## Development

```
pip install -r requirements-dev.txt
flake8
pytest
```
