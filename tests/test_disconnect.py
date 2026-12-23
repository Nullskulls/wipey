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
UNCONFIRMED = "Wipey couldn't confirm that Slack revoked your token."
NOT_REVOKED = "Wipey couldn't revoke your token in Slack."
BY_HAND = "revoke your authorization"
STOPPED = "Your running wipe was stopped."
OTHER = "UOTHER"


@pytest.fixture
def revoked(wipey, monkeypatch):
    """Tokens Wipey called auth.revoke with."""
    tokens = []

    def client(token):
        def auth_revoke():
            tokens.append(token)
            return wipey.slack.auth_revoke()
        return SimpleNamespace(
            auth_revoke=auth_revoke,
            auth_test=lambda: wipey.slack.auth_test())

    monkeypatch.setattr(main, "WebClient", client)
    return tokens


def _state(revoke=True):
    options = [{"value": "revoke"}] if revoke else []
    return {"values": {"disconnect_revoke_input": {
        "disconnect-revoke-action": {
            "type": "checkboxes", "selected_options": options}}}}


def _ask():
    """Runs /wipey disconnect; returns its confirmation message."""
    return _command("disconnect").last


def _button(message, action_id):
    return next(
        e["value"] for block in message["blocks"]
        if block["type"] == "actions" for e in block["elements"]
        if e["action_id"] == action_id)


def _confirm(confirm_id, revoke=True, state=None):
    """Presses Disconnect on /wipey disconnect's message."""
    respond = Recorder()
    main.confirm_disconnect(ack=lambda: None, respond=respond, body={
        "user": {"id": USER}, "response_url": CLICK,
        "actions": [{"value": confirm_id}],
        "state": state or _state(revoke)})
    return respond


def _cancel(confirm_id):
    respond = Recorder()
    main.cancel_disconnect(ack=lambda: None, respond=respond, body={
        "user": {"id": USER}, "actions": [{"value": confirm_id}]})
    return respond


def _disconnect(revoke=True):
    """Confirms /wipey disconnect; returns what Wipey replied."""
    return _confirm(_button(_ask(), "disconnect_confirm"), revoke)


def _open():
    """Presses Disconnect on the Home tab; returns the modal."""
    opened = []
    main.open_disconnect(
        ack=lambda: None,
        client=SimpleNamespace(views_open=lambda **kw: opened.append(kw)),
        body={"user": {"id": USER}, "trigger_id": "T123"})
    assert opened[0]["trigger_id"] == "T123"
    return opened[0]["view"]


def _submit(modal, revoke=True, state=None):
    main.handle_disconnect(ack=lambda: None, body={
        "user": {"id": USER}, "view": {
            "private_metadata": modal["private_metadata"],
            "state": state or _state(revoke)}})


def _actions(view):
    actions = []
    for block in view["blocks"]:
        if block["type"] == "actions":
            actions += [e["action_id"] for e in block["elements"]]
        if "accessory" in block:
            actions.append(block["accessory"].get("action_id"))
    return actions


def _all_text(view):
    return " ".join(
        block["text"]["text"] for block in view["blocks"]
        if block.get("text"))


def _status(view):
    """The status line render_home_tab puts under the first block."""
    return view["blocks"][1]["text"]["text"]


def _is_gone(user_id=USER):
    return (db.methods.get_user(user_id) is None
            and user_id not in main.passkeys)


def _raise(error):
    def fail(*args, **kwargs):
        raise error
    return fail


def _wait_for(condition):
    deadline = time.monotonic() + 5
    while not condition():
        assert time.monotonic() < deadline, "timed out"
        time.sleep(0.01)


def test_command_asks_first_and_cancel_is_single_use(wipey, revoked):
    _sign_up()

    confirm = _ask()
    confirm_id = _button(confirm, "disconnect_confirm")
    cancelled = _cancel(confirm_id)
    again = _cancel(confirm_id)
    late = _confirm(confirm_id)

    checkbox = confirm["blocks"][1]["element"]
    assert checkbox["initial_options"] == checkbox["options"]
    assert "any app you copied it from" in _all_text(confirm)
    assert _actions(confirm) == ["disconnect_confirm", "disconnect_cancel"]
    assert cancelled.last == {"text": "Cancelled. Nothing changed.",
                              "replace_original": True}
    for reply in (again, late):
        assert reply.last == {"text": main.STALE_DISCONNECT,
                              "replace_original": False}
    assert main.passkeys == {USER: PASSKEY}
    assert db.methods.get_user(USER) is not None
    assert revoked == []


def test_help_lists_disconnect(wipey):
    assert "`/wipey disconnect`" in _command("help").last["text"]


@pytest.mark.parametrize("revoke", [True, False])
def test_command_disconnects_and_revokes_only_when_ticked(
        wipey, revoked, revoke):
    _sign_up()

    respond = _disconnect(revoke)

    assert _is_gone()
    assert revoked == ([TOKEN] if revoke else [])
    reply = respond.last["text"]
    assert respond.last["replace_original"] is True
    assert reply == DISCONNECTED + (f" {REVOKED}" if revoke else "")
    # The Home tab is the setup screen again, with the same status.
    assert "open_setup" in _actions(wipey.views[-1])
    assert reply in _texts(wipey.views[-1])


def test_home_tab_shows_disconnecting_while_it_runs(wipey, monkeypatch):
    _sign_up()
    seen = []
    real_revoke = wipey.slack.auth_revoke

    def auth_revoke():
        seen.append(_status(wipey.views[-1]))
        return real_revoke()

    monkeypatch.setattr(wipey.slack, "auth_revoke", auth_revoke)

    _submit(_open())

    assert seen == ["Disconnecting…"]
    assert _is_gone()
    assert DISCONNECTED in _texts(wipey.views[-1])
    assert REVOKED in _texts(wipey.views[-1])


@pytest.mark.parametrize("unlocked", [True, False])
def test_home_tab_offers_to_revoke_only_when_unlocked(
        wipey, revoked, unlocked):
    _sign_up()
    if not unlocked:
        main.passkeys.clear()
    main.home_tab(event={"user": USER})

    assert "open_disconnect" in _actions(wipey.views[-1])
    modal = _open()
    command = _ask()

    for confirm in (modal, command):
        if unlocked:
            checkbox = confirm["blocks"][1]["element"]
            assert checkbox["initial_options"] == checkbox["options"]
        else:
            assert "disconnect_revoke_input" not in [
                block.get("block_id") for block in confirm["blocks"]]
            assert "Wipey is locked" in _all_text(confirm)
            assert BY_HAND in _all_text(confirm)
    assert modal["callback_id"] == "wipey_disconnect"
    assert db.methods.get_user(USER) is not None

    # The command's confirmation replaced the modal's.
    _submit(modal, state={"values": {}})
    assert db.methods.get_user(USER) is not None
    assert main.STALE_DISCONNECT in _texts(wipey.views[-1])

    _confirm(_button(command, "disconnect_confirm"), state={"values": {}})
    assert _is_gone()
    assert revoked == ([TOKEN] if unlocked else [])
    status = _status(wipey.views[-1])
    assert NOT_REVOKED not in status
    if unlocked:
        assert status == f"{DISCONNECTED} {REVOKED}"
    else:
        assert status.startswith(f"{DISCONNECTED} Your token may still work")
        assert BY_HAND in status


@pytest.mark.parametrize("cached", [None, "wrong horse"])
def test_without_the_passkey_the_token_is_deleted_but_not_revoked(
        wipey, revoked, cached):
    _sign_up()
    confirm_id = _button(_ask(), "disconnect_confirm")
    main.passkeys.pop(USER)
    if cached:
        main.passkeys[USER] = cached

    respond = _confirm(confirm_id)

    assert _is_gone()
    assert revoked == []
    assert respond.last["text"].startswith(f"{DISCONNECTED} {NOT_REVOKED}")
    assert BY_HAND in respond.last["text"]


@pytest.mark.parametrize("error", ["token_revoked", "invalid_auth"])
def test_an_already_dead_token_counts_as_revoked(
        wipey, monkeypatch, error):
    _sign_up()
    monkeypatch.setattr(
        wipey.slack, "auth_revoke", _raise(slack_error(error)))

    respond = _disconnect()

    assert _is_gone()
    assert respond.last["text"] == f"{DISCONNECTED} {REVOKED}"


@pytest.mark.parametrize("answer, logged", [
    (slack_error("ratelimited", status=429), "ratelimited"),
    (slack_error("internal_error", status=503), "internal_error"),
    (TimeoutError("timed out"), "TimeoutError"),
    ({"ok": True, "revoked": False}, "not revoked")])
def test_an_unconfirmed_revoke_says_how_to_revoke_by_hand(
        wipey, monkeypatch, caplog, answer, logged):
    _sign_up()
    monkeypatch.setattr(
        wipey.slack, "auth_revoke",
        _raise(answer) if isinstance(answer, Exception)
        else lambda: answer)

    respond = _disconnect()

    assert _is_gone()
    reply = respond.last["text"]
    assert reply.startswith(f"{DISCONNECTED} {UNCONFIRMED}")
    assert BY_HAND in reply
    assert "still works" not in reply
    assert reply in _texts(wipey.views[-1])
    assert f"Error revoking token: {logged}" in caplog.text
    assert TOKEN not in caplog.text
    assert USER not in caplog.text


def test_a_failed_delete_is_shown_and_the_button_works_again(
        wipey, monkeypatch, revoked):
    _sign_up()
    modal = _open()
    monkeypatch.setattr(db.methods, "delete_user", _raise(
        OperationalError("DELETE", (), Exception("database is down"))))

    with pytest.raises(OperationalError):
        _submit(modal)

    assert "Couldn't disconnect Wipey" in _texts(wipey.views[-1])
    assert main.passkeys == {USER: PASSKEY}
    monkeypatch.delattr(db.methods, "delete_user")
    assert db.methods.get_user(USER) is not None
    assert revoked == []

    _submit(modal)
    assert _is_gone()


def test_disconnecting_an_unknown_user_changes_nothing(wipey, revoked):
    # Halfway through Connect with Slack: a passkey and a link, no token.
    main.passkeys[USER] = PASSKEY
    main.oauth.start(USER)
    states = dict(main.oauth._states)

    command = _command("disconnect")
    modal = _open()
    _submit(modal)
    shown = _status(wipey.views[-1])
    _submit(modal)

    assert command.last == {"text": main.NOT_CONNECTED}
    assert shown == main.NOT_CONNECTED
    assert _status(wipey.views[-1]) == main.STALE_DISCONNECT
    assert main.passkeys == {USER: PASSKEY}
    # The Home tab adds a fresh link; the first one still works.
    assert main.oauth._states.items() >= states.items()
    assert revoked == []


def test_an_old_confirmation_cannot_delete_a_newer_setup(wipey):
    _sign_up()
    old = _button(_ask(), "disconnect_confirm")
    _submit(_open(), revoke=False)
    _sign_up()

    respond = _confirm(old, revoke=False)

    assert respond.last == {"text": main.STALE_DISCONNECT,
                            "replace_original": False}
    assert main.passkeys == {USER: PASSKEY}
    assert db.methods.get_user(USER) is not None


def test_a_double_click_keeps_the_first_result(wipey, monkeypatch):
    _sign_up()
    confirm_id = _button(_ask(), "disconnect_confirm")
    revoking = threading.Event()
    release = threading.Event()
    real_revoke = wipey.slack.auth_revoke

    def slow_revoke():
        revoking.set()
        assert release.wait(5)
        return real_revoke()

    monkeypatch.setattr(wipey.slack, "auth_revoke", slow_revoke)
    first = []
    clicking = threading.Thread(
        target=lambda: first.append(_confirm(confirm_id)))
    clicking.start()
    assert revoking.wait(5)

    second = _confirm(confirm_id)
    release.set()
    clicking.join(5)

    assert second.last == {"text": main.STALE_DISCONNECT,
                           "replace_original": False}
    assert first[0].last == {"text": f"{DISCONNECTED} {REVOKED}",
                             "replace_original": True}
    assert _status(wipey.views[-1]) == f"{DISCONNECTED} {REVOKED}"
    assert wipey.slack.revokes == 1


def test_disconnect_drops_the_users_connect_links(wipey):
    _sign_up()
    url = main.oauth.start(USER)
    main.oauth.start(OTHER)

    _submit(_open(), revoke=False)

    state = url.split("state=")[1].split("&")[0]
    assert main.oauth.finish(
        f"/slack/oauth_redirect?state={state}&code=c") == oauth.EXPIRED
    assert [entry[0] for entry in main.oauth._states.values()] == [OTHER]
    assert db.methods.get_user(USER) is None


def _reconnect(monkeypatch, during_exchange=None):
    """Runs Reconnect with Slack's callback; returns its page."""
    url = main.oauth.start(USER)

    class Client:
        def oauth_v2_access(self, **kwargs):
            if during_exchange:
                during_exchange()
            return {"ok": True, "team": {"id": "T1"},
                    "authed_user": {"id": USER, "access_token": TOKEN}}

    monkeypatch.setattr(oauth, "WebClient", Client)
    state = url.split("state=")[1].split("&")[0]
    return main.oauth.finish(f"/slack/oauth_redirect?state={state}&code=c")


@pytest.mark.parametrize("disconnect", ["button", "revoke event"])
def test_a_disconnect_during_a_reconnect_saves_nothing(
        wipey, monkeypatch, disconnect):
    _sign_up()
    monkeypatch.setattr(
        wipey.slack, "auth_test", _raise(slack_error("token_revoked")))

    def run():
        if disconnect == "button":
            _submit(_open(), revoke=False)
        else:
            main.tokens_revoked(event={"tokens": {"oauth": [USER]}})

    page = _reconnect(monkeypatch, during_exchange=run)

    assert page == oauth.DISCONNECTED
    assert "You disconnected" not in page
    assert _is_gone()


def test_connected_is_not_shown_after_a_disconnect_beats_it(
        wipey, monkeypatch):
    _sign_up()
    real_save = main.oauth._save_token

    def save_then_disconnect(user_id, token):
        saved = real_save(user_id, token)
        _submit(_open(), revoke=False)
        return saved

    monkeypatch.setattr(main.oauth, "_save_token", save_then_disconnect)

    _reconnect(monkeypatch)

    assert _is_gone()
    assert DISCONNECTED in _texts(wipey.views[-1])
    assert oauth.CONNECTED_HOME not in _texts(wipey.views[-1])


def test_disconnect_waits_for_an_in_flight_connect_save(
        wipey, monkeypatch):
    _sign_up()
    saving = threading.Event()
    disconnect_done = threading.Event()
    real_update = db.methods.update_user_token

    def update(slack_user_id, new_encrypted_token):
        saving.set()
        # Without the save's lock the disconnect deletes the row here,
        # and this update then finds no user.
        disconnect_done.wait(1)
        real_update(slack_user_id, new_encrypted_token)

    monkeypatch.setattr(db.methods, "update_user_token", update)
    modal = _open()
    results = []

    def save():
        try:
            results.append(main._save_connected_token(USER, TOKEN))
        except Exception as e:
            results.append(e)

    saver = threading.Thread(target=save)
    saver.start()
    assert saving.wait(5)

    def disconnect():
        _submit(modal, revoke=False)
        disconnect_done.set()

    other = threading.Thread(target=disconnect)
    other.start()
    saver.join(5)
    other.join(5)

    assert results == [True]
    assert _is_gone()
    assert DISCONNECTED in _texts(wipey.views[-1])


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
    disconnect = threading.Thread(target=lambda: replies.append(
        _disconnect()))

    disconnect.start()
    assert job.stop.wait(5)
    release.set()
    disconnect.join(5)

    assert _finish(job).startswith("Deleted 1 of 3 messages")
    assert "Stopped before the rest" in job.result
    assert wipey.slack.deleted == ["100.000005"]
    assert deletes_at_revoke == [["100.000005"]]
    reply = replies[0].last["text"]
    assert reply == f"{DISCONNECTED} {STOPPED} {REVOKED}"
    assert reply in _texts(wipey.views[-1])
    assert _is_gone()


def test_a_wipe_that_already_deleted_everything_is_waited_for_not_stopped(
        wipey):
    _sign_up()
    # Holds the wipe in its final report, after its last delete.
    wipey.gates[CLICK] = threading.Event()
    job = _start("all")
    _wait_for(lambda: job.result is not None)
    replies = []
    disconnect = threading.Thread(target=lambda: replies.append(
        _disconnect(revoke=False)))

    disconnect.start()
    disconnect.join(0.3)
    # Still waiting for the wipe to report its result.
    assert disconnect.is_alive()
    wipey.gates[CLICK].set()
    disconnect.join(5)

    assert job.result.startswith("Deleted 3 of 3 messages")
    assert replies[0].last["text"] == DISCONNECTED


def test_a_wipe_that_doesnt_stop_in_time_is_reported_stopping(
        wipey, monkeypatch):
    _sign_up()
    monkeypatch.setattr(main, "WIPE_STOP_TIMEOUT", 0.05)
    started, release = _block_deletes(wipey.slack)
    job = _start("all")
    assert started.wait(5)

    respond = _disconnect()
    release.set()

    reply = respond.last["text"]
    assert "Your running wipe is stopping" in reply
    assert STOPPED not in reply
    assert REVOKED in reply
    assert _is_gone()
    assert "Stopped before the rest" in _finish(job)


def test_a_pending_wipe_confirmation_dies_with_the_disconnect(wipey):
    _sign_up()
    confirmation = _confirmation(_command("all"))

    _submit(_open(), revoke=False)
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

    respond = _disconnect(revoke=False)

    assert _finish(job) == "Stopped. Nothing was deleted."
    assert respond.last["text"] == f"{DISCONNECTED} {STOPPED}"
    assert wipey.slack.deleted == []


@pytest.mark.parametrize("disconnect", ["button", "revoke event"])
def test_disconnect_waits_for_a_token_save(wipey, monkeypatch, disconnect):
    _sign_up()
    modal = _open()
    if disconnect == "revoke event":
        # Locked, so the event can't check the token and deletes it.
        main.passkeys.clear()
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
    save = threading.Thread(
        target=_sign_up, kwargs={"passkey": "marble kettle river lamp"})
    save.start()
    assert saving.wait(5)

    def run():
        if disconnect == "button":
            _submit(modal, revoke=False)
        else:
            main.tokens_revoked(event={"tokens": {"oauth": [USER]}})
        disconnect_done.set()

    other = threading.Thread(target=run)
    other.start()
    save.join(5)
    other.join(5)

    if disconnect == "button":
        assert _is_gone()
        assert DISCONNECTED in _texts(wipey.views[-1])
    else:
        # The event ran after the save, and kept the working token.
        stored = db.methods.get_user(USER).encrypted_token
        assert main.encrypter.decrypt_token(
            "marble kettle river lamp", stored) == TOKEN
        assert main.passkeys == {USER: "marble kettle river lamp"}


def _revoke_event(oauth_users, bot_users=()):
    return BoltRequest(mode="socket_mode", body={
        "type": "event_callback", "team_id": "T1", "api_app_id": "A1",
        "event_id": "Ev1", "event_time": 1,
        "event": {"type": "tokens_revoked", "tokens": {
            "oauth": list(oauth_users), "bot": list(bot_users)}},
    })


@pytest.mark.parametrize("error", [
    "token_revoked", "invalid_auth", "account_inactive", "token_expired"])
def test_a_dead_token_slack_reports_revoked_is_deleted(
        wipey, monkeypatch, revoked, error):
    _sign_up()
    monkeypatch.setattr(wipey.slack, "auth_test", _raise(slack_error(error)))

    main.app.dispatch(_revoke_event([USER], bot_users=["UBOT"]))
    _wait_for(lambda: main.REVOKED in _texts(wipey.views[-1]))

    assert _is_gone()
    assert "open_setup" in _actions(wipey.views[-1])
    assert revoked == []


@pytest.mark.parametrize("auth_test, logged", [
    (None, None), (_raise(TimeoutError("timed out")), "TimeoutError"),
    *[(_raise(slack_error(error)), error) for error in (
        "ekm_access_denied", "two_factor_setup_required", "accesslimited")]])
def test_a_token_that_still_works_or_cant_be_checked_is_kept(
        wipey, monkeypatch, caplog, revoked, auth_test, logged):
    # A pasted token from the user's own app, whose Connect with Slack
    # token was revoked.
    _sign_up()
    if auth_test:
        monkeypatch.setattr(wipey.slack, "auth_test", auth_test)
    views = len(wipey.views)

    main.tokens_revoked(event={"tokens": {"oauth": [USER]}})

    assert main.passkeys == {USER: PASSKEY}
    stored = db.methods.get_user(USER).encrypted_token
    assert main.encrypter.decrypt_token(PASSKEY, stored) == TOKEN
    assert len(wipey.views) == views
    assert revoked == []
    if logged:
        assert f"Error checking token: {logged}" in caplog.text


def test_a_locked_users_token_is_removed_with_a_truthful_message(
        wipey, revoked):
    _sign_up()
    main.passkeys.clear()

    main.tokens_revoked(event={"tokens": {"oauth": [USER]}})

    assert _is_gone()
    status = _status(wipey.views[-1])
    assert status == main.REVOKED_UNCHECKED
    assert "Wipey removed the token it held" in status
    assert revoked == []


def test_a_revoke_event_during_a_wipe_stops_it(wipey, monkeypatch):
    _sign_up()
    started, release = _block_deletes(wipey.slack)
    job = _start("all")
    assert started.wait(5)
    monkeypatch.setattr(
        wipey.slack, "auth_test", _raise(slack_error("token_revoked")))
    handled = threading.Thread(target=main.tokens_revoked, kwargs={
        "event": {"tokens": {"oauth": [USER]}}})

    handled.start()
    assert job.stop.wait(5)
    release.set()
    handled.join(5)

    assert "Stopped before the rest" in _finish(job)
    assert wipey.slack.deleted == ["100.000005"]
    assert _is_gone()
    assert _status(wipey.views[-1]) == f"{main.REVOKED} {STOPPED}"


def test_one_users_error_doesnt_skip_the_rest(wipey, monkeypatch, caplog):
    _sign_up()
    main.passkeys.clear()
    real_get_user = db.methods.get_user

    def get_user(slack_user_id):
        if slack_user_id == OTHER:
            raise OperationalError(
                "SELECT", (slack_user_id,), Exception("database is down"))
        return real_get_user(slack_user_id)

    monkeypatch.setattr(db.methods, "get_user", get_user)

    main.tokens_revoked(event={"tokens": {"oauth": [OTHER, USER]}})

    assert _is_gone()
    assert main.REVOKED_UNCHECKED in _texts(wipey.views[-1])
    assert "Error handling a revoked token: OperationalError" in caplog.text
    assert OTHER not in caplog.text


def test_the_revoke_event_after_a_disconnect_keeps_its_status(
        wipey, revoked):
    _sign_up()
    _disconnect()
    views = len(wipey.views)

    main.tokens_revoked(event={"tokens": {"oauth": [USER]}})

    assert len(wipey.views) == views
    assert REVOKED in _texts(wipey.views[-1])


def test_a_locked_confirmation_needs_no_state_and_never_revokes(
        wipey, revoked):
    _sign_up()
    main.passkeys.clear()
    confirm_id = _button(_ask(), "disconnect_confirm")
    # Unlocked after the confirmation went out without the box.
    main.passkeys[USER] = PASSKEY

    respond = Recorder()
    main.confirm_disconnect(ack=lambda: None, respond=respond, body={
        "user": {"id": USER}, "response_url": CLICK,
        "actions": [{"value": confirm_id}]})

    assert _is_gone()
    assert revoked == []
    assert BY_HAND in respond.last["text"]


def test_the_modal_opens_while_the_user_lock_is_held(wipey):
    _sign_up()
    modals = []
    opening = threading.Thread(target=lambda: modals.append(_open()))

    with main._user_lock(USER):
        opening.start()
        opening.join(1)
        assert modals, "views_open waited for the user's lock"


def test_cancel_with_an_old_id_keeps_the_newer_confirmation(
        wipey, revoked):
    _sign_up()
    old = _button(_ask(), "disconnect_confirm")
    new = _button(_ask(), "disconnect_confirm")

    cancelled = _cancel(old)
    respond = _confirm(new)

    assert cancelled.last == {"text": main.STALE_DISCONNECT,
                              "replace_original": False}
    assert respond.last["text"] == f"{DISCONNECTED} {REVOKED}"
    assert _is_gone()


def test_a_revoke_event_uses_up_open_confirmations(wipey):
    _sign_up()
    main.passkeys.clear()
    old = _button(_ask(), "disconnect_confirm")
    main.tokens_revoked(event={"tokens": {"oauth": [USER]}})
    _sign_up()

    respond = _confirm(old, revoke=False)

    assert respond.last == {"text": main.STALE_DISCONNECT,
                            "replace_original": False}
    assert main.passkeys == {USER: PASSKEY}
    assert db.methods.get_user(USER) is not None


def test_a_wipe_stopped_while_finding_messages_counts_as_stopped(
        wipey, monkeypatch):
    _sign_up()
    fetching = threading.Event()
    real_history = wipey.slack.conversations_history

    def history(**kwargs):
        fetching.set()
        assert main.wipes._jobs[USER].stop.wait(5)
        return real_history(**kwargs)

    monkeypatch.setattr(wipey.slack, "conversations_history", history)
    job = _start("all")
    assert fetching.wait(5)

    respond = _disconnect(revoke=False)

    assert _finish(job) == "Stopped. Nothing was deleted."
    assert respond.last["text"] == f"{DISCONNECTED} {STOPPED}"
    assert wipey.slack.deleted == []


def _publish_hook(monkeypatch, wipey, marker, during):
    """Runs during() in a thread when a view holding marker is first
    published, and publishes it once during() ends or a second passes.
    Returns a list that then holds the thread.
    """
    hooked = []

    def publish(user_id, view):
        if not hooked and marker in _texts(view):
            other = threading.Thread(target=during)
            hooked.append(other)
            other.start()
            other.join(1)
        wipey.views.append(view)

    monkeypatch.setattr(
        main.render_template.client, "views_publish", publish)
    return hooked


def test_connected_cant_land_between_its_check_and_a_disconnect(
        wipey, monkeypatch):
    _sign_up()
    modal = _open()
    # Without the lock the whole disconnect fits between the check that
    # the user is still set up and the Connected publish.
    hooked = _publish_hook(
        monkeypatch, wipey, oauth.CONNECTED_HOME,
        lambda: _submit(modal, revoke=False))

    _reconnect(monkeypatch)
    hooked[0].join(5)

    assert _is_gone()
    assert _status(wipey.views[-1]) == DISCONNECTED


def test_a_first_connect_lands_after_nothing_to_disconnect(
        wipey, monkeypatch):
    # Halfway through Connect with Slack, with an old Disconnect modal.
    main.passkeys[USER] = PASSKEY
    modal = _open()
    url = main.oauth.start(USER)
    state = url.split("state=")[1].split("&")[0]

    class Client:
        def oauth_v2_access(self, **kwargs):
            return {"ok": True, "team": {"id": "T1"},
                    "authed_user": {"id": USER, "access_token": TOKEN}}

    monkeypatch.setattr(oauth, "WebClient", Client)
    # Without the lock the connect finishes between the check and the
    # publish, and "nothing to disconnect" covers "Connected".
    hooked = _publish_hook(
        monkeypatch, wipey, main.NOT_CONNECTED,
        lambda: main.oauth.finish(
            f"/slack/oauth_redirect?state={state}&code=c"))

    _submit(modal)
    hooked[0].join(5)

    assert db.methods.get_user(USER) is not None
    assert _status(wipey.views[-1]) == oauth.CONNECTED_HOME


def test_a_token_checked_during_a_disconnect_isnt_saved(
        wipey, monkeypatch):
    _sign_up()
    modal = _open()
    checking = threading.Event()
    disconnected = threading.Event()
    real_auth_test = wipey.slack.auth_test

    def auth_test():
        checking.set()
        assert disconnected.wait(5)
        return real_auth_test()

    monkeypatch.setattr(wipey.slack, "auth_test", auth_test)
    replacing = threading.Thread(
        target=_sign_up, kwargs={"passkey": "marble kettle river lamp"})
    replacing.start()
    assert checking.wait(5)

    _submit(modal, revoke=False)
    disconnected.set()
    replacing.join(5)

    assert _is_gone()
    assert _status(wipey.views[-1]) == main.DISCONNECTED_DURING_SAVE


def test_a_disconnect_while_checking_is_shown_isnt_missed(
        wipey, monkeypatch):
    _sign_up()
    modal = _open()
    hooked = _publish_hook(
        monkeypatch, wipey, "Checking your token",
        lambda: _submit(modal, revoke=False))

    _sign_up(passkey="marble kettle river lamp")
    hooked[0].join(5)

    assert _is_gone()
    assert _status(wipey.views[-1]) == main.DISCONNECTED_DURING_SAVE
