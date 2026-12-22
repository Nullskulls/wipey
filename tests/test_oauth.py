import os
import time
import urllib.error
import urllib.request
from pathlib import Path
from types import SimpleNamespace
from urllib.parse import parse_qs
from urllib.parse import urlencode
from urllib.parse import urlparse

import pytest
from dotenv import dotenv_values
from slack_bolt.request import BoltRequest
from sqlalchemy.exc import OperationalError

import oauth
from auth import Encrypter
from conftest import PASSKEY
from conftest import TOKEN
from conftest import USER
from conftest import Recorder
from conftest import _blocks
from conftest import _command
from conftest import _sign_up
from conftest import _texts
from conftest import db
from conftest import main
from conftest import slack_error

REDIRECT = "/slack/oauth_redirect"
OTHER = "UOTHER"


@pytest.fixture
def exchange(monkeypatch):
    """Slack's oauth.v2.access, answering with authed_user."""
    fake = SimpleNamespace(
        calls=[], authed_user={"id": USER, "access_token": TOKEN},
        error=None)

    class Client:
        def oauth_v2_access(self, **kwargs):
            fake.calls.append(kwargs)
            if fake.error:
                raise fake.error
            return {"ok": True, "authed_user": fake.authed_user}

    monkeypatch.setattr(oauth, "WebClient", Client)
    return fake


def _setup(passkey=PASSKEY, user=USER):
    """Submits the setup modal; returns what Wipey acked."""
    acks = []
    main.handle_setup(ack=lambda **kwargs: acks.append(kwargs), body={
        "user": {"id": user},
        "view": {"state": {"values": {
            "setup_passkey_input": {
                "setup-passkey-action": {"value": passkey}},
        }}},
    })
    return acks[-1]


def _url(view):
    return next(
        element["url"] for block in view["blocks"]
        if block["type"] == "actions" for element in block["elements"]
        if element["action_id"] == "connect_slack")


def _state(url):
    return parse_qs(urlparse(url).query)["state"][0]


def _callback(state, code="code-1"):
    params = {"state": state, "code": code}
    return main.oauth.finish(f"{REDIRECT}?" + urlencode(
        {k: v for k, v in params.items() if v is not None}))


def _stored(user_id=USER):
    user = db.methods.get_user(user_id)
    return user.encrypted_token if user else None


@pytest.mark.parametrize("text", ["", "5"])
def test_command_leads_a_new_user_into_setup(wipey, text):
    respond = _command(text)

    actions = respond.last["blocks"][1]["elements"]
    assert [a["action_id"] for a in actions] == ["open_setup"]


def test_help_still_shows_help_to_a_new_user(wipey):
    assert "*Usage:*" in _command("help").last["text"]


def test_setup_button_opens_the_passkey_modal(wipey):
    opened = []
    client = SimpleNamespace(views_open=lambda **kwargs: opened.append(
        kwargs))

    main.open_setup(ack=lambda: None, client=client, body={
        "user": {"id": USER}, "trigger_id": "T123"})

    assert opened[0]["trigger_id"] == "T123"
    assert opened[0]["view"]["callback_id"] == "wipey_setup"


def test_choosing_a_passkey_leads_to_slack_with_user_scopes(wipey):
    ack = _setup()

    url = urlparse(_url(ack["view"]))
    params = parse_qs(url.query, keep_blank_values=True)
    assert ack["response_action"] == "update"
    assert url.netloc == "slack.com"
    assert url.path == "/oauth/v2/authorize"
    assert params["client_id"] == ["111.222"]
    assert params["scope"] == [""]
    assert params["user_scope"][0].split(",") == oauth.USER_SCOPES
    assert params["redirect_uri"] == [os.environ["SLACK_REDIRECT_URI"]]
    assert main.passkeys == {USER: PASSKEY}
    # The Home tab offers its own link, with the paste form below it.
    home = wipey.views[-1]
    assert _state(_url(home)) != params["state"][0]
    assert "token_input" in _blocks(home)


def test_callback_stores_only_ciphertext_and_unlocks(wipey, exchange):
    state = _state(_url(_setup()["view"]))

    assert _callback(state, code="the-code") == oauth.CONNECTED

    stored = _stored()
    assert TOKEN not in stored
    assert Encrypter(n=2**4).decrypt_token(PASSKEY, stored) == TOKEN
    assert exchange.calls == [{
        "client_id": "111.222",
        "client_secret": "client-secret",
        "code": "the-code",
        "redirect_uri": os.environ["SLACK_REDIRECT_URI"],
    }]
    assert "Connected to Slack." in _texts(wipey.views[-1])
    assert "Replace your token" in _texts(wipey.views[-1])
    assert _command("2").last["blocks"][1]["elements"][0][
        "action_id"] == "wipe_confirm"


@pytest.mark.parametrize("state", [None, "", "made-up"])
def test_missing_or_unknown_state_stores_nothing(wipey, exchange, state):
    _setup()

    assert _callback(state) == oauth.EXPIRED

    assert exchange.calls == []
    assert _stored() is None


def test_state_expires_after_ten_minutes(wipey, exchange, monkeypatch):
    now = [1000.0]
    monkeypatch.setattr(oauth, "time", SimpleNamespace(
        monotonic=lambda: now[0]))
    fresh = _state(_url(_setup()["view"]))
    stale = _state(main.oauth.start(USER))

    now[0] += 10 * 60 - 1
    assert _callback(fresh) == oauth.CONNECTED
    db.methods.delete_user(USER)
    now[0] += 2

    assert _callback(stale) == oauth.EXPIRED
    assert len(exchange.calls) == 1
    assert _stored() is None


def test_state_works_only_once(wipey, exchange):
    state = _state(_url(_setup()["view"]))
    assert _callback(state) == oauth.CONNECTED
    db.methods.delete_user(USER)

    assert _callback(state) == oauth.EXPIRED

    assert len(exchange.calls) == 1
    assert _stored() is None


@pytest.mark.parametrize("authed_user", [
    {"id": OTHER, "access_token": "xoxp-someone-else"},
    {},
])
def test_token_for_another_user_is_discarded(wipey, exchange, authed_user):
    # USER started setup; someone else, or no one, signed in at Slack.
    exchange.authed_user = authed_user
    state = _state(_url(_setup()["view"]))

    assert _callback(state) == oauth.WRONG_USER

    assert _stored() is None
    assert _stored(OTHER) is None


def test_state_started_by_another_user_stores_nothing(wipey, exchange):
    # OTHER sends USER their own link; USER signs in at Slack.
    state = _state(_url(_setup(passkey="their passkey", user=OTHER)[
        "view"]))
    _setup()

    assert _callback(state) == oauth.WRONG_USER

    assert _stored() is None
    assert _stored(OTHER) is None


def test_failed_exchange_stores_nothing(wipey, exchange, caplog):
    exchange.error = slack_error("invalid_code")
    state = _state(_url(_setup()["view"]))

    assert _callback(state) == oauth.FAILED

    assert _stored() is None
    assert "Error exchanging OAuth code: invalid_code" in caplog.text


def test_exchange_without_a_user_token_stores_nothing(wipey, exchange):
    exchange.authed_user = {"id": USER}
    state = _state(_url(_setup()["view"]))

    assert _callback(state) == oauth.FAILED

    assert _stored() is None


def test_expired_states_are_pruned(wipey, monkeypatch):
    now = [1000.0]
    monkeypatch.setattr(oauth, "time", SimpleNamespace(
        monotonic=lambda: now[0]))
    main.oauth.start(USER)
    main.oauth.start(OTHER)

    now[0] += oauth.STATE_LIFETIME + 1
    main.oauth.start(USER)

    assert len(main.oauth._states) == 1


def test_passkey_lost_before_callback_stores_nothing(wipey, exchange):
    state = _state(_url(_setup()["view"]))
    main.passkeys.clear()

    assert _callback(state) == oauth.NO_PASSKEY

    assert _stored() is None


def test_denied_on_slack_stores_nothing(wipey, exchange):
    state = _state(_url(_setup()["view"]))

    assert _callback(state, code=None) == oauth.DENIED

    assert exchange.calls == []
    assert _stored() is None


def test_setup_cannot_replace_a_registered_users_passkey(wipey):
    _sign_up()
    main.passkeys.clear()

    ack = _setup(passkey="new passkey")

    assert ack["response_action"] == "errors"
    assert USER not in main.passkeys


@pytest.mark.parametrize("missing", [
    "client_id", "client_secret", "redirect_uri"])
def test_oauth_is_off_when_a_setting_is_missing(wipey, monkeypatch,
                                                missing):
    settings = {
        "client_id": "111.222",
        "client_secret": "client-secret",
        "redirect_uri": os.environ["SLACK_REDIRECT_URI"],
        missing: None,
    }
    monkeypatch.setattr(main, "oauth", oauth.SlackOAuth(
        save_token=main._save_connected_token, **settings))
    opened = []

    main.home_tab(event={"user": USER})
    respond = _command("5")
    main.open_setup(ack=lambda: None, body={"trigger_id": "T123"},
                    client=SimpleNamespace(views_open=opened.append))

    assert "open_setup" not in str(wipey.views[-1])
    assert "token_input" in _blocks(wipey.views[-1])
    assert respond.last["text"] == "Set up Wipey on its Home tab first."
    assert opened == []


def test_example_env_leaves_oauth_off():
    settings = dotenv_values(Path(__file__).parents[1] / "example.env")

    assert not oauth.SlackOAuth(
        client_id=settings["SLACK_CLIENT_ID"],
        client_secret=settings["SLACK_CLIENT_SECRET"],
        redirect_uri=settings["SLACK_REDIRECT_URI"],
        save_token=None).enabled


def test_token_paste_still_works_with_oauth_on(wipey):
    main.home_tab(event={"user": USER})
    assert "open_setup" in str(wipey.views[-1])

    _sign_up()

    assert "Token saved." in _texts(wipey.views[-1])
    assert main.passkeys == {USER: PASSKEY}


def test_bolt_keeps_the_bot_token_with_oauth_settings(wipey, monkeypatch):
    replies = Recorder()
    monkeypatch.setattr(
        "slack_bolt.context.respond.respond.WebhookClient.send_dict",
        lambda self, message: replies(**message))

    main.app.dispatch(BoltRequest(mode="socket_mode", body={
        "command": "/wipey", "text": "help", "user_id": USER,
        "channel_id": "CHERE", "team_id": "T1",
        "response_url": "https://hooks.slack.com/command",
    }))
    deadline = time.monotonic() + 5
    while not replies.calls:
        assert time.monotonic() < deadline, "no reply"
        time.sleep(0.01)

    assert "*Usage:*" in replies.last["text"]
    assert "SLACK_CLIENT_ID" not in os.environ
    assert "SLACK_CLIENT_SECRET" not in os.environ


def test_unexpected_error_shows_a_page_without_user_ids(
        wipey, exchange, monkeypatch, capfd, caplog):
    def database_down(user_id, token):
        raise OperationalError(
            "UPDATE users WHERE slack_user_id = ?", (user_id,),
            Exception("database is down"))

    monkeypatch.setattr(main.oauth, "_save_token", database_down)
    state = _state(_url(_setup()["view"]))
    server = main.oauth.serve(0)
    host, port = server.server_address
    try:
        with urllib.request.urlopen(
                f"http://{host}:{port}{REDIRECT}?state={state}"
                "&code=c") as page:
            body = page.read().decode("utf-8")
    finally:
        server.shutdown()
        server.server_close()

    assert oauth.BROKEN in body
    assert "Error finishing OAuth: OperationalError" in caplog.text
    output = capfd.readouterr()
    assert USER not in output.out + output.err + caplog.text


def test_redirect_page_is_served_on_localhost_and_logs_nothing(
        wipey, exchange, capfd, caplog):
    state = _state(_url(_setup()["view"]))
    server = main.oauth.serve(0)
    host, port = server.server_address
    try:
        with urllib.request.urlopen(
                f"http://{host}:{port}{REDIRECT}?state={state}"
                "&code=secret-code") as page:
            body = page.read().decode("utf-8")
            headers = page.headers
        with pytest.raises(urllib.error.HTTPError) as other:
            urllib.request.urlopen(
                f"http://{host}:{port}/elsewhere?state={state}")
    finally:
        server.shutdown()
        server.server_close()

    assert host == "127.0.0.1"
    assert "Wipey is connected." in body
    assert headers["Cache-Control"] == "no-store"
    assert headers["Referrer-Policy"] == "no-referrer"
    assert other.value.code == 404
    output = capfd.readouterr()
    logged = output.out + output.err + caplog.text
    assert "secret-code" not in logged
    assert state not in logged
    assert USER not in logged
