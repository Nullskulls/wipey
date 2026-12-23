import json
import threading
import time
from http.client import BadStatusLine
from http.client import IncompleteRead
from urllib.error import URLError

import pytest
from slack_bolt.request import BoltRequest
from slack_sdk.errors import SlackApiError
from sqlalchemy.exc import OperationalError

from auth import Encrypter
from conftest import OWNER
from conftest import PASSKEY
from conftest import TOKEN
from conftest import USER
from conftest import _blocks
from conftest import _command
from conftest import _confirmation
from conftest import _enter_passkey
from conftest import _sign_up
from conftest import _texts
from conftest import auth_ok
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
    assert _labels(wipey.views[-1])[0] == "User Token (xoxp-…)"


def _labels(view):
    return [block["label"]["text"] for block in view["blocks"]
            if block["type"] == "input"]


def _raise(error):
    def fail(*args, **kwargs):
        raise error
    return fail


DATABASE_DOWN = OperationalError(
    "SELECT 1", {}, Exception("database is down"))


@pytest.mark.parametrize("token, auth_test, status", [
    ("xoxp-dead", _raise(slack_error("invalid_auth")),
     "Slack rejected that token"),
    ("xapp-1-A1-2-abc", _raise(slack_error("not_allowed_token_type")),
     "That's a bot or app token"),
    ("xoxb-bot", lambda: auth_ok(OWNER, bot_id="B1"),
     "That's a bot or app token"),
    ("xoxp-narrow",
     lambda: auth_ok(OWNER, scopes="channels:history,chat:write"),
     "missing groups:history, im:history, mpim:history."),
    # A zero-width space pasted with the token. The real client raises
    # this while it writes the request header.
    ("xoxp-1\u200b2", _raise(UnicodeEncodeError(
        "latin-1", "\u200b", 0, 1, "ordinal not in range(256)")),
     "doesn't look like a Slack token"),
    ("xoxp-revoked", _raise(slack_error("token_revoked")),
     "Slack rejected that token"),
    ("xoxp-inactive", _raise(slack_error("account_inactive")),
     "Slack rejected that token"),
    ("xoxp-unauthed", _raise(slack_error("not_authed")),
     "Slack rejected that token"),
    *[(f"xoxp-{code}", _raise(slack_error(code)),
       "Slack rejected that token") for code in (
        "two_factor_setup_required", "no_permission",
        "team_access_not_granted", "access_denied", "accesslimited",
        "ekm_access_denied", "enterprise_is_restricted")],
    ("xoxp-org-login", _raise(slack_error("org_login_required")),
     "Slack couldn't be reached"),
    ("xoxp-offline", _raise(URLError("timed out")),
     "Slack couldn't be reached"),
    ("xoxp-limited", _raise(slack_error("ratelimited", status=429)),
     "Slack couldn't be reached"),
    ("xoxp-outage", _raise(slack_error("internal_error", status=503)),
     "Slack couldn't be reached"),
    # slack_sdk's error for a 200 reply that isn't JSON, such as a
    # proxy's HTML page.
    ("xoxp-html", _raise(slack_error(
        "Received a response in a non-JSON format: <html>")),
     "Slack couldn't be reached"),
    ("xoxp-cut", _raise(IncompleteRead(b'{"ok"')),
     "Slack couldn't be reached"),
    ("xoxp-garbled", _raise(BadStatusLine("")),
     "Slack couldn't be reached"),
    ("xoxp-partial", _raise(json.JSONDecodeError("Expecting", '{"ok', 4)),
     "Slack couldn't be reached"),
])
def test_sign_up_shows_why_a_token_is_rejected(
        wipey, monkeypatch, token, auth_test, status):
    monkeypatch.setattr(wipey.slack, "auth_test", auth_test)

    _sign_up(token)

    assert db.methods.get_user(USER) is None
    assert _labels(wipey.views[-1])[0] == "User Token (xoxp-…)"
    assert status in _texts(wipey.views[-1])
    assert token not in json.dumps(wipey.views, ensure_ascii=False)


def test_replace_token_keeps_the_old_token_if_the_new_one_is_rejected(
        wipey, monkeypatch):
    _sign_up()
    monkeypatch.setattr(
        wipey.slack, "auth_test", lambda: auth_ok(OWNER, bot_id="B1"))

    _sign_up("xoxb-bot", passkey="marble kettle river lamp")

    stored = db.methods.get_user(USER).encrypted_token
    assert main.encrypter.decrypt_token(PASSKEY, stored) == TOKEN
    assert main.passkeys == {USER: PASSKEY}
    assert "That's a bot or app token" in _texts(wipey.views[-1])


@pytest.mark.parametrize("token, status", [
    ("xoxp-dead", "Slack rejected that token"),
    (TOKEN, "Token saved."),
])
def test_every_press_changes_the_home_tab(
        wipey, monkeypatch, token, status):
    def auth_test():
        # The Home tab already says the press was received.
        assert "Checking your token" in _texts(wipey.views[-1])
        if token != TOKEN:
            raise slack_error("invalid_auth")
        return auth_ok(OWNER)

    monkeypatch.setattr(wipey.slack, "auth_test", auth_test)

    _sign_up(token)
    _sign_up(token)

    assert len(wipey.views) == 4
    assert [status in _texts(view) for view in wipey.views] == [
        False, True, False, True]


@pytest.mark.parametrize("signed_up, owner, method, error", [
    (False, "encrypter", "encrypt_token", MemoryError()),
    (False, "db", "add_user", DATABASE_DOWN),
    (True, "db", "update_user_token", DATABASE_DOWN),
    (False, "db", "get_user", DATABASE_DOWN),
])
def test_a_failed_save_is_shown_and_changes_nothing(
        wipey, monkeypatch, signed_up, owner, method, error):
    if signed_up:
        _sign_up()
    target = main.encrypter if owner == "encrypter" else db.methods
    monkeypatch.setattr(target, method, _raise(error))

    with pytest.raises(type(error)):
        _sign_up(passkey="marble kettle river lamp")

    assert "Couldn't save your token" in _texts(wipey.views[-1])
    # Back to the class's method, to read what was stored.
    monkeypatch.delattr(target, method)
    assert main.passkeys == ({USER: PASSKEY} if signed_up else {})
    if signed_up:
        stored = db.methods.get_user(USER).encrypted_token
        assert main.encrypter.decrypt_token(PASSKEY, stored) == TOKEN
    else:
        assert db.methods.get_user(USER) is None


def test_a_rejection_is_shown_with_the_database_down(wipey, monkeypatch):
    monkeypatch.setattr(
        wipey.slack, "auth_test", _raise(slack_error("invalid_auth")))
    monkeypatch.setattr(db.methods, "get_user", _raise(DATABASE_DOWN))

    _sign_up("xoxp-dead")

    assert "Slack rejected that token" in _texts(wipey.views[-1])


def test_opening_home_with_the_database_down_keeps_the_tab(
        wipey, monkeypatch):
    monkeypatch.setattr(
        main.wipes, "last_result", lambda user_id: "Deleted 3 messages.")
    monkeypatch.setattr(db.methods, "get_user", _raise(DATABASE_DOWN))

    # Raised to handle_errors, which logs it.
    with pytest.raises(OperationalError):
        main.home_tab(event={"user": USER})

    assert wipey.views == []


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
        if passkey == "second marble river lamp":
            second_done.set()

    first = threading.Thread(
        target=save, args=("first marble kettle lamp",), name="first")
    second = threading.Thread(target=save, args=("second marble river lamp",))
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
