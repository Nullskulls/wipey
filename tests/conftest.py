import os
import tempfile
from pathlib import Path

from slack_sdk.errors import SlackApiError
from slack_sdk.web import SlackResponse
from sqlalchemy import event
from sqlalchemy.pool import Pool

# db.py and main.py read these when they are imported, so they are set
# here, before any test imports them. Nothing reaches a real database or
# Slack workspace.
_tmp = Path(tempfile.mkdtemp())
os.environ["DATABASE_URL"] = f"sqlite:///{(_tmp / 'main.db').as_posix()}"
os.environ["SLACK_BOT_TOKEN"] = "xoxb-test"
os.environ["SLACK_SIGNING_SECRET"] = "test-secret"
os.environ["SLACK_APP_TOKEN"] = "xapp-test"


@event.listens_for(Pool, "connect")
def _attach_wipey_schema(connection, record):
    # db.User lives in the "wipey" schema; SQLite needs it attached.
    connection.execute(
        f"ATTACH DATABASE '{(_tmp / 'wipey.db').as_posix()}' AS wipey")


def slack_error(error, status=200, headers=None):
    return SlackApiError(error, SlackResponse(
        client=None,
        http_verb="POST",
        api_url="https://slack.com/api/test",
        req_args={},
        data={"ok": False, "error": error},
        headers=headers or {},
        status_code=status))


def msg(ts, user, subtype=None, reply_count=0):
    message = {"ts": ts, "user": user}
    if subtype:
        message["subtype"] = subtype
    if reply_count:
        message["reply_count"] = reply_count
    return message


class FakeSlack:
    """A user token's WebClient: history newest first, threads oldest
    first, as Slack returns them, two messages per page."""

    def __init__(self, owner, history=(), threads=None, fail=()):
        self.owner = owner
        self.history = list(history)
        self.threads = threads or {}
        self.fail = set(fail)
        self.deleted = []
        self.on_delete = None

    def auth_test(self):
        return {"ok": True, "user_id": self.owner}

    def conversations_history(self, channel, cursor=None, limit=None):
        return self._page(self.history, cursor)

    def conversations_replies(self, channel, ts, cursor=None, limit=None):
        if ts not in self.threads:
            raise slack_error("thread_not_found")
        return self._page(self.threads[ts], cursor)

    def chat_delete(self, channel, ts):
        if ts in self.fail:
            raise slack_error("cant_delete_message")
        self.deleted.append(ts)
        if self.on_delete:
            self.on_delete(ts)
        return {"ok": True}

    def _page(self, messages, cursor):
        start = int(cursor or 0)
        end = start + 2
        return {
            "messages": messages[start:end],
            "response_metadata": {
                "next_cursor": str(end) if end < len(messages) else ""},
        }
