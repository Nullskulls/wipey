import logging
import threading
import time
from types import SimpleNamespace
from unittest import mock

import jobs
from conftest import CLICK
from conftest import OWNER
from conftest import PASSKEY
from conftest import TOKEN
from conftest import USER
from conftest import _block_deletes
from conftest import _click
from conftest import _command
from conftest import _confirmation
from conftest import _finish
from conftest import _sign_up
from conftest import _start
from conftest import _texts
from conftest import finished
from conftest import main
from conftest import msg


def test_all_warns_and_cancel_deletes_nothing(wipey):
    _sign_up()

    respond = _command("all")
    cancelled = _click("cancel", _confirmation(respond))

    assert "every message you have posted" in respond.last["text"]
    assert cancelled.last == {
        "text": "Cancelled. Nothing was deleted.", "replace_original": True}
    assert wipey.slack.deleted == []
    assert main.wipes._jobs == {}


def test_a_cancelled_confirmation_cannot_start_a_wipe(wipey):
    _sign_up()
    confirmation = _confirmation(_command("all"))
    _click("cancel", confirmation)

    clicked = _click("confirm", confirmation)

    assert clicked.last["text"] == main.USED
    assert clicked.last["replace_original"] is False
    assert main.wipes._jobs == {}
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
    assert stop["value"] == main.wipes._jobs[USER].id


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
        "stop", main.wipes._jobs[USER].id, url="https://hooks.slack.com/stop")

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
            _click("refresh", main.wipes._jobs[USER].id,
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
    old = main.wipes._jobs[USER]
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

    monkeypatch.setattr(jobs, "threading", SimpleNamespace(
        Thread=Unstartable, Event=threading.Event, Lock=threading.Lock))

    _start()

    job = main.wipes._jobs[USER]
    assert job.result.startswith("Wipey couldn't start the wipe")
    assert wipey.posts[-1][1]["text"] == job.result
    assert not main.wipes.running(USER)
    assert wipey.slack.deleted == []
    finished.add(job.id)  # No worker ran, so teardown has none to wait for.


def test_an_expired_url_is_not_used(wipey, monkeypatch):
    _sign_up()
    monkeypatch.setattr(jobs, "RESPONSE_URL_LIFETIME", 0)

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
    main.wipes._jobs[USER] = jobs._WipeJob("running", USER, CLICK)

    respond = _command("all")
    clicked = _click("confirm", confirmation)

    assert respond.last["text"] == "You already have a wipe running."
    assert clicked.last["text"] == "You already have a wipe running."
    assert wipey.slack.deleted == []
    main.wipes._jobs.clear()


def test_wipe_logs_carry_no_user_data(wipey, caplog):
    _sign_up()
    wipey.slack.fail = {"100.000003"}

    def broken_send(self, **message):
        raise OSError(f"cannot reach {self.url}")

    with mock.patch.object(jobs.WebhookClient, "send", broken_send):
        caplog.set_level(logging.DEBUG)
        _start()
        _finish()

    assert wipey.slack.deleted == ["100.000005", "100.000001"]
    assert "Error purging message: cant_delete_message" in caplog.text
    for secret in (USER, OWNER, "CHERE", TOKEN, PASSKEY, "100.000003",
                   "hooks.slack.com"):
        assert secret not in caplog.text
