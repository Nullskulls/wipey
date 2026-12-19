import logging
import threading
import time
from types import SimpleNamespace
from unittest import mock

import pytest
from slack_bolt.request import BoltRequest
from slack_sdk.errors import SlackApiError
from slack_sdk.web import SlackResponse
from sqlalchemy.exc import OperationalError

import handlers
from auth import Encrypter
from conftest import FakeSlack
from conftest import msg
from conftest import slack_error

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
PASSKEY = "correct horse"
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
    monkeypatch.setattr(main, "WebhookClient", Webhook)
    monkeypatch.setattr(handlers, "DELETE_INTERVAL", 0)
    monkeypatch.setattr(
        main.render_template.client, "views_publish",
        lambda user_id, view: views.append(view))
    real_run = main._run_wipe

    def run_and_record(job, *args):
        try:
            real_run(job, *args)
        finally:
            finished.add(job.id)

    monkeypatch.setattr(main, "_run_wipe", run_and_record)
    finished.clear()
    main.passkeys.clear()
    main.confirmations.clear()
    main.jobs.clear()
    main.last_results.clear()
    if db.methods.get_user(USER):
        db.methods.delete_user(USER)

    yield SimpleNamespace(
        slack=slack, posts=posts, views=views, answers=answers,
        gates=gates)

    # Let a blocked worker finish before the next test resets state.
    for job in list(main.jobs.values()):
        job.stop.set()
        if job.id != "running":
            _finish(job)


# IDs of jobs whose worker thread has returned.
finished = set()


def _finish(job=None):
    job = job or main.jobs[USER]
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
    return main.jobs[USER]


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


def test_all_warns_and_cancel_deletes_nothing(wipey):
    _sign_up()

    respond = _command("all")
    cancelled = _click("cancel", _confirmation(respond))

    assert "every message you have posted" in respond.last["text"]
    assert cancelled.last == {
        "text": "Cancelled. Nothing was deleted.", "replace_original": True}
    assert wipey.slack.deleted == []
    assert main.jobs == {}


def test_a_cancelled_confirmation_cannot_start_a_wipe(wipey):
    _sign_up()
    confirmation = _confirmation(_command("all"))
    _click("cancel", confirmation)

    clicked = _click("confirm", confirmation)

    assert clicked.last["text"] == main.USED
    assert clicked.last["replace_original"] is False
    assert main.jobs == {}
    assert wipey.slack.deleted == []


def test_a_used_confirmation_cannot_start_another_wipe(wipey):
    _sign_up()
    confirmation = _confirmation(_command("all"))
    _click("confirm", confirmation)
    _finish()
    wipey.slack.history.append(msg("100.000000", OWNER))

    clicked = _click("confirm", confirmation)

    assert clicked.last["text"] == main.USED
    assert wipey.slack.deleted == ["100.000005", "100.000003", "100.000001"]


def test_clicks_during_a_wipe_leave_its_message_alone(wipey):
    _sign_up()
    started, release = _block_deletes(wipey.slack)
    confirmation = _confirmation(_command("all"))
    _click("confirm", confirmation)
    assert started.wait(5)

    again = _click("confirm", confirmation)
    cancel = _click("cancel", confirmation)
    release.set()
    _finish()

    for reply in (again, cancel):
        assert reply.last["replace_original"] is False
        assert "Nothing was deleted" not in reply.last["text"]
    assert wipey.slack.deleted == ["100.000005", "100.000003", "100.000001"]
    assert all(url == CLICK for url, _ in wipey.posts)


def test_old_stop_and_refresh_leave_the_current_wipe_alone(wipey):
    _sign_up()
    old = _start("1")
    _finish(old)
    started, release = _block_deletes(wipey.slack)
    current = _start("1")
    assert started.wait(5)

    stopped = _click("stop", old.id, url="https://hooks.slack.com/old")
    refreshed = _click("refresh", old.id, url="https://hooks.slack.com/old")
    release.set()

    assert _finish(current) == "Deleted 1 of 1 messages."
    assert not current.stop.is_set()
    assert current.response_url == CLICK
    assert stopped.last["text"] == "That wipe already ended."
    assert refreshed.last["replace_original"] is False


def test_confirm_wipes_token_owners_messages_newest_first(wipey):
    _sign_up()

    _start()

    assert _finish() == "Deleted 3 of 3 messages."
    assert wipey.slack.deleted == ["100.000005", "100.000003", "100.000001"]
    assert wipey.posts[-1] == (CLICK, {
        "text": "Deleted 3 of 3 messages.", "replace_original": True})
    first = wipey.posts[0][1]
    stop = next(
        a for a in first["blocks"][-1]["elements"]
        if a["action_id"] == "wipe_stop")
    assert stop["value"] == main.jobs[USER].id


def test_system_messages_are_counted_as_skipped(wipey):
    _sign_up()
    wipey.slack.history.insert(
        0, msg("100.000006", OWNER, subtype="channel_join"))

    _start()

    assert _finish() == (
        "Deleted 3 of 3 messages. Left 1 Slack system messages, such as "
        "joins, which Wipey doesn't delete.")
    assert "100.000006" not in wipey.slack.deleted


def test_stop_ends_the_wipe_after_the_message_in_flight(wipey):
    _sign_up()
    wipey.slack.on_delete = lambda ts: _click(
        "stop", main.jobs[USER].id, url="https://hooks.slack.com/stop")

    _start()

    assert _finish() == "Deleted 1 of 3 messages. Stopped before the rest."
    assert wipey.slack.deleted == ["100.000005"]
    assert wipey.posts[-1][0] == "https://hooks.slack.com/stop"


def test_progress_stays_within_response_url_limit(wipey):
    _sign_up()
    wipey.slack.history = [
        msg(f"100.{n:06d}", OWNER) for n in range(60, 0, -1)]

    def refresh_at_40(ts):
        if len(wipey.slack.deleted) == 40:
            _click("refresh", main.jobs[USER].id,
                   url="https://hooks.slack.com/refresh")

    wipey.slack.on_delete = refresh_at_40

    _start()
    _finish()

    for url in {url for url, _ in wipey.posts}:
        assert sum(1 for u, _ in wipey.posts if u == url) <= 5
    assert wipey.posts[-1] == ("https://hooks.slack.com/refresh", {
        "text": "Deleted 60 of 60 messages.", "replace_original": True})


def test_a_refused_result_goes_to_the_home_tab(wipey, caplog):
    _sign_up()
    wipey.answers[CLICK] = (404, "expired_url")

    _start()
    _finish()

    assert "*Last wipe:* Deleted 3 of 3 messages." in _texts(
        wipey.views[-1])
    assert "Error updating wipe message: 404" in caplog.text
    main.home_tab(event={"user": USER})
    assert "*Last wipe:*" in _texts(wipey.views[-1])


def test_webhook_errors_log_only_the_status(wipey, caplog):
    _sign_up()
    wipey.answers[CLICK] = (502, f"upstream failed for {USER}")

    _start()
    _finish()

    assert "Error updating wipe message: 502" in caplog.text
    assert USER not in caplog.text


def test_a_new_wipe_does_not_hide_an_undelivered_result(wipey):
    _sign_up()
    old_url = "https://hooks.slack.com/old"
    wipey.answers[old_url] = (502, "bad gateway")
    wipey.gates[old_url] = threading.Event()
    _click("confirm", _confirmation(_command("1")), url=old_url)
    old = main.jobs[USER]
    deadline = time.monotonic() + 5
    while old.result is None:
        assert time.monotonic() < deadline, "old wipe didn't end"
        time.sleep(0.01)
    started, release = _block_deletes(wipey.slack)
    current = _start("1")
    assert started.wait(5)

    wipey.gates[old_url].set()
    _finish(old)

    assert "*Last wipe:* Deleted 1 of 1 messages." in _texts(
        wipey.views[-1])
    release.set()
    _finish(current)


def test_a_wipe_that_cannot_start_is_finished_and_reported(
        wipey, monkeypatch):
    _sign_up()

    class Unstartable:
        def __init__(self, **kwargs):
            pass

        def start(self):
            raise RuntimeError("can't start new thread")

    monkeypatch.setattr(main, "threading", SimpleNamespace(
        Thread=Unstartable, Event=threading.Event, Lock=threading.Lock))

    _start()

    job = main.jobs[USER]
    assert job.result.startswith("Wipey couldn't start the wipe")
    assert wipey.posts[-1][1]["text"] == job.result
    assert not main._running(USER)
    assert wipey.slack.deleted == []
    finished.add(job.id)  # No worker ran, so teardown has none to wait for.


def test_an_expired_url_is_not_used(wipey, monkeypatch):
    _sign_up()
    monkeypatch.setattr(main, "RESPONSE_URL_LIFETIME", 0)

    _start()
    _finish()

    assert wipey.posts == []
    assert "*Last wipe:* Deleted 3 of 3 messages." in _texts(
        wipey.views[-1])


def test_a_transport_error_keeps_the_counts(wipey):
    _sign_up()
    real_delete = wipey.slack.chat_delete

    def drop_after_one(channel, ts):
        if wipey.slack.deleted:
            raise ConnectionError("network down")
        return real_delete(channel=channel, ts=ts)

    wipey.slack.chat_delete = drop_after_one

    _start()

    assert _finish() == (
        "Deleted 1 of 3 messages. Stopped before the rest. Something "
        "went wrong, so Wipey stopped.")


def test_one_wipe_per_user(wipey):
    _sign_up()
    confirmation = _confirmation(_command("all"))
    main.jobs[USER] = main.WipeJob("running", USER, CLICK)

    respond = _command("all")
    clicked = _click("confirm", confirmation)

    assert respond.last["text"] == "You already have a wipe running."
    assert clicked.last["text"] == "You already have a wipe running."
    assert wipey.slack.deleted == []
    main.jobs.clear()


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


def test_wipe_logs_carry_no_user_data(wipey, caplog):
    _sign_up()
    wipey.slack.fail = {"100.000003"}

    def broken_send(self, **message):
        raise OSError(f"cannot reach {self.url}")

    with mock.patch.object(main.WebhookClient, "send", broken_send):
        caplog.set_level(logging.DEBUG)
        _start()
        _finish()

    assert wipey.slack.deleted == ["100.000005", "100.000001"]
    assert "Error purging message: cant_delete_message" in caplog.text
    for secret in (USER, OWNER, "CHERE", TOKEN, PASSKEY, "100.000003",
                   "hooks.slack.com"):
        assert secret not in caplog.text
