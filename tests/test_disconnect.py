import threading
import time
from types import SimpleNamespace

import pytest
from slack_bolt.request import BoltRequest
from sqlalchemy.exc import OperationalError

import oauth
from conftest import CLICK
from conftest import PASSKEY
from conftest import TOKEN
from conftest import USER
from conftest import Recorder
from conftest import _block_deletes
from conftest import _click
from conftest import _command
from conftest import _confirmation
from conftest import _finish
from conftest import _sign_up
from conftest import _start
from conftest import _texts
from conftest import db
from conftest import main
from conftest import slack_error

DISCONNECTED = "Disconnected. Wipey deleted your token and passkey."
REVOKED = "Your token was also revoked in Slack."
NOT_REVOKED = "Wipey couldn't revoke your token in Slack"


@pytest.fixture
def revoked(wipey, monkeypatch):
    """Tokens Wipey called auth.revoke with."""
    tokens = []
    real_revoke = wipey.slack.auth_revoke

    def client(token):
        def auth_revoke():
            tokens.append(token)
            return real_revoke()
        return SimpleNamespace(
            auth_revoke=auth_revoke, auth_test=wipey.slack.auth_test)

    monkeypatch.setattr(main, "WebClient", client)
    return tokens


def _state(revoke=True):
    options = [{"value": "revoke"}] if revoke else []
    return {"values": {"disconnect_revoke_input": {
        "disconnect-revoke-action": {
            "type": "checkboxes", "selected_options": options}}}}


def _confirm(revoke=True):
    """Presses Disconnect on /wipey disconnect's message."""
    respond = Recorder()
    main.confirm_disconnect(ack=lambda: None, respond=respond, body={
        "user": {"id": USER}, "response_url": CLICK,
        "state": _state(revoke)})
    return respond


def _submit(revoke=True):
    """Submits the Home tab's Disconnect modal."""
    main.handle_disconnect(ack=lambda: None, body={
        "user": {"id": USER}, "view": {"state": _state(revoke)}})


def _actions(view):
    actions = []
    for block in view["blocks"]:
        if block["type"] == "actions":
            actions += [e["action_id"] for e in block["elements"]]
        if "accessory" in block:
            actions.append(block["accessory"].get("action_id"))
    return actions


def _is_gone():
    return db.methods.get_user(USER) is None and USER not in main.passkeys


def test_command_asks_first_and_cancel_keeps_everything(wipey, revoked):
    _sign_up()

    respond = _command("disconnect")
    cancelled = Recorder()
    main.cancel_disconnect(ack=lambda: None, respond=cancelled)

    confirm = respond.last
    checkbox = confirm["blocks"][1]["element"]
    assert checkbox["initial_options"] == checkbox["options"]
    assert "any app you copied it from" in confirm["blocks"][0]["text"][
        "text"]
    assert _actions(confirm) == ["disconnect_confirm", "disconnect_cancel"]
    assert cancelled.last == {"text": "Cancelled. Wipey is still set up.",
                              "replace_original": True}
    assert main.passkeys == {USER: PASSKEY}
    assert db.methods.get_user(USER) is not None
    assert revoked == []


def test_help_lists_disconnect(wipey):
    assert "`/wipey disconnect`" in _command("help").last["text"]


@pytest.mark.parametrize("revoke, outcome", [
    (True, REVOKED), (False, None)])
def test_command_disconnects_and_revokes_only_when_ticked(
        wipey, revoked, revoke, outcome):
    _sign_up()

    respond = _confirm(revoke)

    assert _is_gone()
    assert revoked == ([TOKEN] if revoke else [])
    reply = respond.last["text"]
    assert respond.last["replace_original"] is True
    assert reply.startswith(DISCONNECTED)
    assert (REVOKED in reply) is revoke
    assert NOT_REVOKED not in reply
    # The Home tab is the setup screen again, with the same status.
    assert "open_setup" in _actions(wipey.views[-1])
    assert reply in _texts(wipey.views[-1])


@pytest.mark.parametrize("unlocked", [True, False])
def test_home_tab_disconnect_opens_a_confirmation(wipey, unlocked):
    _sign_up()
    if not unlocked:
        main.passkeys.clear()
    main.home_tab(event={"user": USER})
    opened = []

    assert "open_disconnect" in _actions(wipey.views[-1])
    main.open_disconnect(
        ack=lambda: None,
        client=SimpleNamespace(views_open=lambda **kw: opened.append(kw)),
        body={"user": {"id": USER}, "trigger_id": "T123"})

    modal = opened[0]["view"]
    assert opened[0]["trigger_id"] == "T123"
    assert modal["callback_id"] == "wipey_disconnect"
    checkbox = modal["blocks"][1]["element"]
    assert checkbox["initial_options"] == checkbox["options"]
    assert db.methods.get_user(USER) is not None


def test_home_tab_modal_disconnects_and_revokes(wipey, revoked):
    _sign_up()

    _submit()

    assert _is_gone()
    assert revoked == [TOKEN]
    assert DISCONNECTED in _texts(wipey.views[-1])
    assert REVOKED in _texts(wipey.views[-1])


def test_an_untouched_checkbox_left_out_by_slack_still_revokes(
        wipey, revoked):
    _sign_up()

    main.handle_disconnect(ack=lambda: None, body={
        "user": {"id": USER}, "view": {"state": {"values": {}}}})

    assert revoked == [TOKEN]


@pytest.mark.parametrize("cached", [None, "wrong horse"])
def test_without_the_passkey_the_token_is_deleted_but_not_revoked(
        wipey, revoked, cached):
    _sign_up()
    main.passkeys.pop(USER)
    if cached:
        main.passkeys[USER] = cached

    _submit()

    assert _is_gone()
    assert revoked == []
    assert DISCONNECTED in _texts(wipey.views[-1])
    assert NOT_REVOKED in _texts(wipey.views[-1])


@pytest.mark.parametrize("answer", [
    slack_error("invalid_auth"), slack_error("ratelimited", status=429),
    ConnectionError("offline"), {"ok": True, "revoked": False}])
def test_a_failed_revoke_still_deletes_the_token(
        wipey, monkeypatch, caplog, answer):
    _sign_up()

    def auth_revoke():
        if isinstance(answer, Exception):
            raise answer
        return answer

    monkeypatch.setattr(wipey.slack, "auth_revoke", auth_revoke)

    respond = _confirm()

    assert _is_gone()
    assert DISCONNECTED in respond.last["text"]
    assert NOT_REVOKED in respond.last["text"]
    assert NOT_REVOKED in _texts(wipey.views[-1])
    assert TOKEN not in caplog.text


def test_a_failed_delete_is_shown_and_changes_nothing(
        wipey, monkeypatch, revoked):
    _sign_up()

    def database_down(slack_user_id):
        raise OperationalError("DELETE", (), Exception("database is down"))

    monkeypatch.setattr(db.methods, "delete_user", database_down)

    with pytest.raises(OperationalError):
        _submit()

    assert "Couldn't disconnect Wipey" in _texts(wipey.views[-1])
    assert main.passkeys == {USER: PASSKEY}
    monkeypatch.delattr(db.methods, "delete_user")
    assert db.methods.get_user(USER) is not None
    assert revoked == []


def test_disconnecting_an_unknown_user_changes_nothing(wipey, revoked):
    # Halfway through Connect with Slack: a passkey and a link, no token.
    main.passkeys[USER] = PASSKEY
    main.oauth.start(USER)
    states = dict(main.oauth._states)

    command = _command("disconnect")
    respond = _confirm()

    assert command.last == {"text": main.NOT_CONNECTED}
    assert respond.last["text"] == main.NOT_CONNECTED
    assert main.NOT_CONNECTED in _texts(wipey.views[-1])
    assert main.passkeys == {USER: PASSKEY}
    # The Home tab adds a fresh link; the first one still works.
    assert main.oauth._states.items() >= states.items()
    assert revoked == []


def test_disconnect_drops_the_users_connect_links(wipey, monkeypatch):
    _sign_up()
    url = main.oauth.start(USER)
    main.oauth.start("UOTHER")

    _submit(revoke=False)

    state = url.split("state=")[1].split("&")[0]
    assert main.oauth.finish(
        f"/slack/oauth_redirect?state={state}&code=c") == oauth.EXPIRED
    assert [entry[0] for entry in main.oauth._states.values()] == [
        "UOTHER"]
    assert db.methods.get_user(USER) is None


def test_disconnect_during_a_reconnect_saves_nothing(wipey, monkeypatch):
    _sign_up()
    url = main.oauth.start(USER)

    class Client:
        def oauth_v2_access(self, **kwargs):
            # The user disconnects while Slack hands over the code.
            _submit(revoke=False)
            return {"ok": True, "team": {"id": "T1"},
                    "authed_user": {"id": USER, "access_token": TOKEN}}

    monkeypatch.setattr(oauth, "WebClient", Client)
    state = url.split("state=")[1].split("&")[0]

    page = main.oauth.finish(f"/slack/oauth_redirect?state={state}&code=c")

    assert page == oauth.DISCONNECTED
    assert _is_gone()


def test_disconnect_stops_a_running_wipe_after_its_current_message(
        wipey):
    _sign_up()
    # The wipe's own message can't be updated, so its result goes to
    # the Home tab and mustn't hide the disconnect.
    wipey.answers[CLICK] = (404, "expired_url")
    deletes_at_revoke = []
    real_revoke = wipey.slack.auth_revoke

    def auth_revoke():
        deletes_at_revoke.append(list(wipey.slack.deleted))
        return real_revoke()

    wipey.slack.auth_revoke = auth_revoke
    started, release = _block_deletes(wipey.slack)
    job = _start("all")
    assert started.wait(5)
    replies = []
    disconnect = threading.Thread(target=lambda: replies.append(_confirm()))

    disconnect.start()
    assert job.stop.wait(5)
    release.set()
    disconnect.join(5)

    assert _finish(job).startswith("Deleted 1 of 3 messages")
    assert "Stopped before the rest" in job.result
    assert wipey.slack.deleted == ["100.000005"]
    assert deletes_at_revoke == [["100.000005"]]
    reply = replies[0].last["text"]
    assert DISCONNECTED in reply
    assert "Your running wipe was stopped." in reply
    assert REVOKED in reply
    assert reply in _texts(wipey.views[-1])
    assert _is_gone()


def test_a_pending_wipe_confirmation_dies_with_the_disconnect(wipey):
    _sign_up()
    confirmation = _confirmation(_command("all"))

    _submit(revoke=False)
    clicked = _click("confirm", confirmation)

    assert clicked.last["text"] == main.USED
    assert main.wipes._jobs == {}
    assert wipey.slack.deleted == []


def test_a_wipe_starting_during_a_disconnect_reports_it_stopped(
        wipey, monkeypatch):
    _sign_up()
    real_get_token = main.wipes._get_token

    def get_token(user_id):
        # The worker reads the token only after the disconnect began.
        assert main.wipes._jobs[user_id].stop.wait(5)
        return real_get_token(user_id)

    monkeypatch.setattr(main.wipes, "_get_token", get_token)
    job = _start("all")

    _submit(revoke=False)

    assert _finish(job) == "Stopped. Nothing was deleted."
    assert wipey.slack.deleted == []


def test_disconnect_waits_for_a_token_save(wipey, monkeypatch):
    _sign_up()
    saving = threading.Event()
    disconnect_done = threading.Event()
    real_update = db.methods.update_user_token

    def update(slack_user_id, new_encrypted_token):
        real_update(slack_user_id, new_encrypted_token)
        saving.set()
        # Without the user's lock the disconnect runs to the end here,
        # then the save caches its passkey for a deleted token.
        disconnect_done.wait(1)

    monkeypatch.setattr(db.methods, "update_user_token", update)
    save = threading.Thread(target=_sign_up, kwargs={"passkey": "new"})
    save.start()
    assert saving.wait(5)

    def disconnect():
        _submit(revoke=False)
        disconnect_done.set()

    other = threading.Thread(target=disconnect)
    other.start()
    save.join(5)
    other.join(5)

    assert _is_gone()
    assert DISCONNECTED in _texts(wipey.views[-1])


def _revoke_event(oauth_users, bot_users=()):
    return BoltRequest(mode="socket_mode", body={
        "type": "event_callback", "team_id": "T1", "api_app_id": "A1",
        "event_id": "Ev1", "event_time": 1,
        "event": {"type": "tokens_revoked", "tokens": {
            "oauth": list(oauth_users), "bot": list(bot_users)}},
    })


def _wait_for(condition):
    deadline = time.monotonic() + 5
    while not condition():
        assert time.monotonic() < deadline, "event wasn't handled"
        time.sleep(0.01)


def test_a_token_revoked_in_slack_is_deleted(wipey, revoked):
    _sign_up()

    main.app.dispatch(_revoke_event([USER], bot_users=["UBOT"]))
    _wait_for(lambda: wipey.views and main.REVOKED in _texts(
        wipey.views[-1]))

    assert _is_gone()
    assert "open_setup" in _actions(wipey.views[-1])
    assert revoked == []


def test_the_revoke_event_after_a_disconnect_keeps_its_status(
        wipey, revoked):
    _sign_up()
    _submit()
    views = len(wipey.views)

    main.tokens_revoked(event={"type": "tokens_revoked", "tokens": {
        "oauth": [USER]}})

    assert len(wipey.views) == views
    assert REVOKED in _texts(wipey.views[-1])
