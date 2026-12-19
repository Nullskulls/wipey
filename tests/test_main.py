import threading
import time
from unittest import mock

import pytest
from slack_bolt.request import BoltRequest
from slack_sdk.errors import SlackApiError
from sqlalchemy.exc import OperationalError

from auth import Encrypter
from conftest import PASSKEY
from conftest import TOKEN
from conftest import USER
from conftest import _blocks
from conftest import _command
from conftest import _confirmation
from conftest import _enter_passkey
from conftest import _sign_up
from conftest import _texts
from conftest import db
from conftest import main
from conftest import slack_error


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
        client.auth_test.side_effect = slack_error("invalid_auth")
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
    assert _confirmation(respond)


def test_concurrent_token_saves_keep_cache_and_database_in_step(
        wipey, monkeypatch):
    _sign_up()
    first_wrote = threading.Event()
    second_done = threading.Event()
    real_update = db.methods.update_user_token

    def update(slack_user_id, new_encrypted_token):
        real_update(slack_user_id, new_encrypted_token)
        if threading.current_thread().name == "first":
            first_wrote.set()
            # Without a per-user lock the second save runs to the end
            # here, then the first caches its passkey over it.
            second_done.wait(1)

    monkeypatch.setattr(db.methods, "update_user_token", update)

    def save(passkey):
        _sign_up(passkey=passkey)
        if passkey == "second":
            second_done.set()

    first = threading.Thread(target=save, args=("first",), name="first")
    second = threading.Thread(target=save, args=("second",))
    first.start()
    assert first_wrote.wait(5)
    second.start()
    first.join(5)
    second.join(5)

    stored = db.methods.get_user(USER).encrypted_token
    assert main.encrypter.decrypt_token(main.passkeys[USER], stored) == TOKEN


@pytest.mark.parametrize("text", ["", "help", "https://example.com/x"])
def test_help_and_bad_input_delete_nothing(wipey, text):
    _sign_up()

    respond = _command(text)

    assert "*Usage:*" in respond.last["text"]
    assert "blocks" not in respond.last
    assert wipey.slack.deleted == []


def test_listener_errors_are_logged_without_user_data(
        wipey, monkeypatch, caplog):
    def database_down(slack_user_id):
        raise OperationalError(
            "SELECT * FROM users WHERE slack_user_id = ?",
            (slack_user_id,), Exception("database is down"))

    monkeypatch.setattr(db.methods, "get_user", database_down)
    replies = []
    monkeypatch.setattr(
        "slack_bolt.context.respond.respond.WebhookClient.send_dict",
        lambda self, message: replies.append(message))

    main.app.dispatch(BoltRequest(mode="socket_mode", body={
        "command": "/wipey", "text": "all", "user_id": USER,
        "channel_id": "CHERE", "team_id": "T1",
        "response_url": "https://hooks.slack.com/command",
    }))
    deadline = time.monotonic() + 5
    while not replies:
        assert time.monotonic() < deadline, "no error reply"
        time.sleep(0.01)

    assert "Error handling request: OperationalError" in caplog.text
    assert USER not in caplog.text
    assert replies[0]["text"] == "Something went wrong. Try again later."


def test_view_errors_are_logged_without_user_data(
        wipey, monkeypatch, caplog):
    def refused(user_id, view):
        raise SlackApiError(
            f"views.publish failed for {user_id}",
            slack_error("invalid_arguments").response)

    monkeypatch.setattr(
        main.render_template.client, "views_publish", refused)

    main.home_tab(event={"user": USER})

    assert "Error publishing view" in caplog.text
    assert USER not in caplog.text
