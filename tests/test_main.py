import logging
import threading
from types import SimpleNamespace
from unittest import mock

import pytest

import handlers
from auth import Encrypter
from conftest import FakeSlack
from conftest import msg

with mock.patch("slack_sdk.WebClient.auth_test", return_value={}):
    import db
    import main

USER = "UCMD"
OWNER = "UOWNER"
TOKEN = "xoxp-secret-token"
PASSKEY = "correct horse"


class Recorder:
    def __init__(self):
        self.calls = []

    def __call__(self, text=None, **kwargs):
        self.calls.append({"text": text, **kwargs})

    @property
    def last(self):
        return self.calls[-1]


class SyncThread:
    def __init__(self, target, args, daemon):
        self.target = target
        self.args = args

    def start(self):
        self.target(*self.args)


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

    class Webhook:
        def __init__(self, url):
            self.url = url

        def send(self, **message):
            posts.append((self.url, message))

    monkeypatch.setattr(main, "encrypter", Encrypter(n=2**4))
    monkeypatch.setattr(main, "WebClient", lambda token: slack)
    monkeypatch.setattr(main, "WebhookClient", Webhook)
    monkeypatch.setattr(main, "threading", SimpleNamespace(
        Thread=SyncThread, Event=threading.Event, Lock=threading.Lock))
    monkeypatch.setattr(handlers, "DELETE_INTERVAL", 0)
    monkeypatch.setattr(
        main.render_template.client, "views_publish",
        lambda user_id, view: views.append(view))
    main.passkeys.clear()
    main.jobs.clear()
    if db.methods.get_user(USER):
        db.methods.delete_user(USER)

    return SimpleNamespace(slack=slack, posts=posts, views=views)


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


def _click(action, value=None, url="https://hooks.slack.com/click"):
    body = {
        "user": {"id": USER},
        "response_url": url,
        "actions": [{"value": value}],
    }
    respond = Recorder()
    if action == "confirm":
        main.confirm_wipe(ack=lambda: None, body=body, respond=respond)
    elif action == "cancel":
        main.cancel_wipe(ack=lambda: None, respond=respond)
    elif action == "stop":
        main.stop_wipe(ack=lambda: None, body=body)
    else:
        main.refresh_wipe(ack=lambda: None, body=body)
    return respond


def _confirm_value(respond):
    actions = respond.last["blocks"][1]["elements"]
    return next(
        a["value"] for a in actions if a["action_id"] == "wipe_confirm")


def test_sign_up_stores_only_ciphertext_and_caches_passkey(wipey):
    _sign_up()

    stored = db.methods.get_user(USER).encrypted_token
    assert TOKEN not in stored
    assert Encrypter(n=2**4).decrypt_token(PASSKEY, stored) == TOKEN
    assert main.passkeys == {USER: PASSKEY}
    assert "token_input" in _blocks(wipey.views[-1])
    assert "Token saved." in _texts(wipey.views[-1])


def test_sign_up_rejects_a_dead_token(wipey, monkeypatch):
    def dead(token):
        client = mock.Mock()
        client.auth_test.side_effect = main.SlackApiError(
            "invalid_auth", {"ok": False, "error": "invalid_auth"})
        return client

    monkeypatch.setattr(main, "WebClient", dead)

    _sign_up()

    assert db.methods.get_user(USER) is None
    assert "Slack rejected that token" in _texts(wipey.views[-1])


def test_after_restart_only_the_passkey_is_asked_for(wipey):
    _sign_up()
    main.passkeys.clear()

    main.home_tab(event={"user": USER})
    respond = _command("5")

    assert _blocks(wipey.views[-1]) >= {"passkey_input"}
    assert "token_input" not in _blocks(wipey.views[-1])
    assert "Enter it on the Home tab" in respond.last["text"]
    assert "blocks" not in respond.last
    assert wipey.slack.deleted == []


def test_wrong_passkey_is_reported_and_not_cached(wipey):
    _sign_up()
    main.passkeys.clear()

    _enter_passkey("wrong horse")

    assert USER not in main.passkeys
    assert "Wrong passkey" in _texts(wipey.views[-1])
    assert "passkey_input" in _blocks(wipey.views[-1])


def test_right_passkey_unlocks_wiping(wipey):
    _sign_up()
    main.passkeys.clear()

    _enter_passkey(PASSKEY)
    respond = _command("2")

    assert main.passkeys == {USER: PASSKEY}
    assert "Unlocked." in _texts(wipey.views[-1])
    assert _confirm_value(respond)


@pytest.mark.parametrize("text", ["", "help", "https://example.com/x"])
def test_help_and_bad_input_delete_nothing(wipey, text):
    _sign_up()

    respond = _command(text)

    assert "*Usage:*" in respond.last["text"]
    assert "blocks" not in respond.last
    assert wipey.slack.deleted == []


def test_all_warns_and_cancel_deletes_nothing(wipey):
    _sign_up()

    respond = _command("all")
    cancelled = _click("cancel")

    assert "every message you have posted" in respond.last["text"]
    assert _confirm_value(respond)
    assert cancelled.last == {
        "text": "Cancelled. Nothing was deleted.", "replace_original": True}
    assert wipey.slack.deleted == []
    assert main.jobs == {}


def test_confirm_wipes_token_owners_messages_newest_first(wipey):
    _sign_up()

    value = _confirm_value(_command("all"))
    _click("confirm", value)

    assert wipey.slack.deleted == ["100.000005", "100.000003", "100.000001"]
    url, final = wipey.posts[-1]
    assert final == {
        "text": "Deleted 3 of 3 messages.", "replace_original": True}
    first = wipey.posts[0][1]
    assert any(
        a["action_id"] == "wipe_stop"
        for a in first["blocks"][-1]["elements"])


def test_stop_ends_the_wipe_after_the_message_in_flight(wipey):
    _sign_up()
    wipey.slack.on_delete = lambda ts: _click(
        "stop", url="https://hooks.slack.com/stop")

    _click("confirm", _confirm_value(_command("all")))

    assert wipey.slack.deleted == ["100.000005"]
    assert wipey.posts[-1] == ("https://hooks.slack.com/stop", {
        "text": "Deleted 1 of 3 messages. Stopped before the rest.",
        "replace_original": True})


def test_progress_stays_within_response_url_limit(wipey):
    _sign_up()
    wipey.slack.history = [
        msg(f"100.{n:06d}", OWNER) for n in range(60, 0, -1)]

    def refresh_at_40(ts):
        if len(wipey.slack.deleted) == 40:
            _click("refresh", url="https://hooks.slack.com/refresh")

    wipey.slack.on_delete = refresh_at_40

    _click("confirm", _confirm_value(_command("all")))

    for url in {url for url, _ in wipey.posts}:
        assert sum(1 for u, _ in wipey.posts if u == url) <= 5
    assert wipey.posts[-1] == ("https://hooks.slack.com/refresh", {
        "text": "Deleted 60 of 60 messages.", "replace_original": True})


def test_refresh_after_the_wipe_ends_shows_the_result(wipey):
    _sign_up()
    _click("confirm", _confirm_value(_command("3")))

    _click("refresh", url="https://hooks.slack.com/later")

    assert wipey.posts[-1] == ("https://hooks.slack.com/later", {
        "text": "Deleted 3 of 3 messages.", "replace_original": True})


def test_one_wipe_per_user(wipey):
    _sign_up()
    value = _confirm_value(_command("all"))
    main.jobs[USER] = main.WipeJob("https://hooks.slack.com/running")

    respond = _command("all")
    clicked = _click("confirm", value)

    assert respond.last["text"] == "You already have a wipe running."
    assert clicked.last["text"] == "You already have a wipe running."
    assert wipey.slack.deleted == []


def test_logs_carry_no_user_data(wipey, caplog):
    _sign_up()
    wipey.slack.fail = {"100.000003"}

    def broken_send(self, **message):
        raise OSError(f"cannot reach {self.url}")

    with mock.patch.object(main.WebhookClient, "send", broken_send):
        caplog.set_level(logging.DEBUG)
        _click("confirm", _confirm_value(_command("all")))

    assert wipey.slack.deleted == ["100.000005", "100.000001"]
    assert "Error purging message: cant_delete_message" in caplog.text
    for secret in (USER, OWNER, "CHERE", TOKEN, PASSKEY, "100.000003",
                   "hooks.slack.com"):
        assert secret not in caplog.text
