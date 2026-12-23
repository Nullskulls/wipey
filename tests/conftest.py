import os
import tempfile
import threading
import time
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

import pytest
from slack_sdk.errors import SlackApiError
from slack_sdk.web import SlackResponse
from sqlalchemy import event
from sqlalchemy.pool import Pool

import handlers
import jobs
from auth import Encrypter

# db.py and main.py read these when they are imported, so they are set
# here, before any test imports them. Nothing reaches a real database or
# Slack workspace.
_tmp = Path(tempfile.mkdtemp())
os.environ["DATABASE_URL"] = f"sqlite:///{(_tmp / 'main.db').as_posix()}"
os.environ["SLACK_BOT_TOKEN"] = "xoxb-test"
os.environ["SLACK_SIGNING_SECRET"] = "test-secret"
os.environ["SLACK_APP_TOKEN"] = "xapp-test"
os.environ["SLACK_CLIENT_ID"] = "111.222"
os.environ["SLACK_CLIENT_SECRET"] = "client-secret"
os.environ["SLACK_REDIRECT_URI"] = (
    "https://wipey.example.com/slack/oauth_redirect")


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


def auth_ok(user_id, scopes=(
        "channels:history,groups:history,im:history,mpim:history,"
        "chat:write,identify"), **data):
    return SlackResponse(
        client=None,
        http_verb="POST",
        api_url="https://slack.com/api/auth.test",
        req_args={},
        data={"ok": True, "user_id": user_id, **data},
        headers={"x-oauth-scopes": scopes},
        status_code=200)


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
        self.revokes = 0

    def auth_test(self):
        return auth_ok(self.owner)

    def auth_revoke(self):
        self.revokes += 1
        return {"ok": True, "revoked": True}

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


# Bolt's App calls auth.test when main.py is imported, and its
# authorization middleware reuses the response for every request.
BOT_AUTH = SlackResponse(
    client=None,
    http_verb="POST",
    api_url="https://slack.com/api/auth.test",
    req_args={},
    data={"ok": True, "user_id": "UBOT", "bot_id": "BBOT", "team_id": "T1"},
    headers={},
    status_code=200)

with mock.patch("slack_sdk.WebClient.auth_test", return_value=BOT_AUTH):
    import db
    import main

USER = "UCMD"
OWNER = "UOWNER"
TOKEN = "xoxp-secret-token"
PASSKEY = "correct horse battery staple"
CLICK = "https://hooks.slack.com/click"


class Recorder:
    def __init__(self):
        self.calls = []

    def __call__(self, text=None, **kwargs):
        self.calls.append({"text": text, **kwargs})

    @property
    def last(self):
        return self.calls[-1]


@pytest.fixture
def wipey(monkeypatch):
    slack = FakeSlack(OWNER, history=[
        msg("100.000005", OWNER),
        msg("100.000004", "USOMEONE"),
        msg("100.000003", OWNER),
        msg("100.000002", USER),
        msg("100.000001", OWNER),
    ])
    posts = []
    views = []
    # URL -> (HTTP status, body) Slack answers posts to it with.
    answers = {}
    # URL -> event a final (text-only) post to it waits for.
    gates = {}

    class Webhook:
        def __init__(self, url):
            self.url = url

        def send(self, **message):
            if self.url in gates and "blocks" not in message:
                assert gates[self.url].wait(5)
            posts.append((self.url, message))
            status, body = answers.get(self.url, (200, "ok"))
            return SimpleNamespace(status_code=status, body=body)

    monkeypatch.setattr(main, "encrypter", Encrypter(n=2**4))
    monkeypatch.setattr(main, "WebClient", lambda token: slack)
    monkeypatch.setattr(jobs, "WebClient", lambda token: slack)
    monkeypatch.setattr(jobs, "WebhookClient", Webhook)
    monkeypatch.setattr(handlers, "DELETE_INTERVAL", 0)
    monkeypatch.setattr(
        main.render_template.client, "views_publish",
        lambda user_id, view: views.append(view))
    real_run = main.wipes._run

    def run_and_record(job, *args):
        try:
            real_run(job, *args)
        finally:
            finished.add(job.id)

    monkeypatch.setattr(main.wipes, "_run", run_and_record)
    finished.clear()
    main.passkeys.clear()
    main.disconnects.clear()
    main.wipes._confirmations.clear()
    main.wipes._jobs.clear()
    main.wipes._last_results.clear()
    main.oauth._states.clear()
    if db.methods.get_user(USER):
        db.methods.delete_user(USER)

    yield SimpleNamespace(
        slack=slack, posts=posts, views=views, answers=answers,
        gates=gates)

    # Let a blocked worker finish before the next test resets state.
    for job in list(main.wipes._jobs.values()):
        job.stop.set()
        if job.id != "running":
            _finish(job)


# IDs of jobs whose worker thread has returned.
finished = set()


def _finish(job=None):
    job = job or main.wipes._jobs[USER]
    deadline = time.monotonic() + 5
    while job.id not in finished:
        assert time.monotonic() < deadline, "wipe didn't finish"
        time.sleep(0.01)
    return job.result


def _blocks(view):
    return {block.get("block_id") for block in view["blocks"]}


def _texts(view):
    return " ".join(
        block["text"]["text"] for block in view["blocks"]
        if block["type"] == "section")


def _sign_up(token=TOKEN, passkey=PASSKEY):
    main.handle_submit(ack=lambda: None, body={
        "user": {"id": USER},
        "view": {"state": {"values": {
            "token_input": {"plain_text_input-action": {"value": token}},
            "encryption_key_input": {
                "encryption-action": {"value": passkey}},
        }}},
    })


def _enter_passkey(passkey):
    main.handle_passkey(ack=lambda: None, body={
        "user": {"id": USER},
        "view": {"state": {"values": {
            "passkey_input": {"passkey-action": {"value": passkey}},
        }}},
    })


def _command(text):
    respond = Recorder()
    main.wipe_command(
        ack=lambda: None,
        command={"user_id": USER, "channel_id": "CHERE", "text": text},
        respond=respond)
    return respond


def _click(action, value, url=CLICK):
    body = {
        "user": {"id": USER},
        "response_url": url,
        "actions": [{"value": value}],
    }
    respond = Recorder()
    listener = {
        "confirm": main.confirm_wipe,
        "cancel": main.cancel_wipe,
        "stop": main.stop_wipe,
        "refresh": main.refresh_wipe,
    }[action]
    listener(ack=lambda: None, body=body, respond=respond)
    return respond


def _confirmation(respond):
    actions = respond.last["blocks"][1]["elements"]
    return next(
        a["value"] for a in actions if a["action_id"] == "wipe_confirm")


def _start(text="all"):
    _click("confirm", _confirmation(_command(text)))
    return main.wipes._jobs[USER]


def _block_deletes(slack):
    """Holds the worker inside its first delete until released."""
    started = threading.Event()
    release = threading.Event()
    real_delete = slack.chat_delete

    def blocking_delete(channel, ts):
        started.set()
        assert release.wait(5)
        return real_delete(channel=channel, ts=ts)

    slack.chat_delete = blocking_delete
    return started, release
