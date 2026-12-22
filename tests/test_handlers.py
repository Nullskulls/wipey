import threading

import pytest

import handlers
from conftest import FakeSlack
from conftest import msg
from conftest import slack_error
from handlers import MessageHandler
from handlers import parse_target

LINK = "https://acme.slack.com/archives/C0OTHER/p1712345678123456"


@pytest.mark.parametrize("text, expected", [
    ("", None),
    ("  help ", None),
    ("HELP", None),
    ("all", {"mode": "all", "channel": "CHERE"}),
    ("25", {"mode": "count", "channel": "CHERE", "count": 25}),
    ("1712345678.123456",
     {"mode": "thread", "channel": "CHERE", "thread_ts": "1712345678.123456"}),
    # A thread's own link: the message ts is the thread ts.
    (LINK,
     {"mode": "thread", "channel": "C0OTHER",
      "thread_ts": "1712345678.123456"}),
    # A reply's link names its thread in the query.
    ("https://acme.slack.com/archives/C0OTHER/p1712349999000100"
     "?thread_ts=1712345678.123456&cid=C0OTHER",
     {"mode": "thread", "channel": "C0OTHER",
      "thread_ts": "1712345678.123456"}),
    # Slack wraps links in <> when the command escapes them.
    (f"<{LINK}>",
     {"mode": "thread", "channel": "C0OTHER",
      "thread_ts": "1712345678.123456"}),
])
def test_parse_target_reads_every_form(text, expected):
    assert parse_target(text, "CHERE") == expected


@pytest.mark.parametrize("text", [
    "0",
    "-3",
    "1.5",
    "everything",
    "http://acme.slack.com/archives/C0OTHER/p1712345678123456",
    "https://slack.com.evil.io/archives/C0OTHER/p1712345678123456",
    "https://acme.slack.com/archives/C0OTHER/",
    "https://acme.slack.com/archives/C0OTHER/p1712345678",
    "https://acme.slack.com/archives/C0OTHER/p1712349999000100"
    "?thread_ts=oops",
])
def test_parse_target_rejects_bad_input(text):
    with pytest.raises(ValueError):
        parse_target(text, "CHERE")


def _fetch(slack, target, stop=None, owner="UOWNER"):
    return MessageHandler().fetch_messages(
        slack, target, owner, stop or threading.Event())


def test_thread_keeps_owners_messages_newest_first():
    slack = FakeSlack("UOWNER", threads={"100.000001": [
        msg("100.000001", "UOWNER"),
        msg("100.000002", "UOTHER"),
        msg("100.000003", "UOWNER", subtype="me_message"),
        msg("100.000004", "UOWNER", subtype="channel_join"),
        msg("100.000005", "UOWNER", subtype="file_share"),
        msg("100.000006", "UOWNER"),
    ]})

    found = _fetch(slack, {
        "mode": "thread", "channel": "C1", "thread_ts": "100.000001"})

    assert found == (
        ["100.000006", "100.000005", "100.000003", "100.000001"], 1)


def test_count_takes_owners_newest_top_level_messages():
    slack = FakeSlack("UOWNER", history=[
        msg("100.000009", "UOTHER"),
        msg("100.000008", "UOWNER"),
        msg("100.000007", "UOTHER"),
        msg("100.000006", "UOWNER"),
        msg("100.000005", "UOWNER"),
    ])

    found = _fetch(slack, {"mode": "count", "channel": "C1", "count": 2})

    assert found == (["100.000008", "100.000006"], 0)


def test_count_reached_at_a_page_end_fetches_no_more_pages():
    slack = FakeSlack("UOWNER", history=[
        msg("100.000004", "UOWNER"),
        msg("100.000003", "UOWNER"),
        msg("100.000002", "UOWNER"),
    ])
    calls = []
    first_page = slack.conversations_history

    def history(channel, cursor=None, limit=None):
        calls.append(cursor)
        if cursor:
            raise ConnectionError("second page")
        return first_page(channel=channel, cursor=cursor, limit=limit)

    slack.conversations_history = history

    found = _fetch(slack, {"mode": "count", "channel": "C1", "count": 2})

    assert found == (["100.000004", "100.000003"], 0)
    assert calls == [None]


def test_all_adds_thread_replies_once_in_time_order():
    slack = FakeSlack(
        "UOWNER",
        history=[
            msg("100.000009", "UOWNER", subtype="thread_broadcast"),
            msg("100.000003", "UOTHER", reply_count=3),
            msg("100.000002", "UOWNER"),
        ],
        threads={"100.000003": [
            msg("100.000003", "UOTHER"),
            msg("100.000004", "UOWNER"),
            msg("100.000009", "UOWNER", subtype="thread_broadcast"),
            msg("100.000010", "UOTHER"),
        ]})

    found = _fetch(slack, {"mode": "all", "channel": "C1"})

    assert found == (["100.000009", "100.000004", "100.000002"], 0)


@pytest.mark.parametrize("method", [
    "conversations_history", "conversations_replies"])
def test_stop_ends_paging_at_the_next_page(method):
    owned = [msg(f"100.00000{n}", "UOWNER") for n in range(1, 6)]
    slack = FakeSlack(
        "UOWNER",
        history=[msg("100.000001", "UOWNER", reply_count=4)] + owned[1:],
        threads={"100.000001": owned})
    stop = threading.Event()
    calls = []
    real = getattr(slack, method)

    def page_then_stop(**kwargs):
        calls.append(kwargs.get("cursor"))
        stop.set()
        return real(**kwargs)

    setattr(slack, method, page_then_stop)

    found = _fetch(slack, {
        "mode": "thread" if method == "conversations_replies" else "all",
        "channel": "C1", "thread_ts": "100.000001"}, stop)

    assert found == ([], 0)
    assert calls == [None]


class RecordingStop:
    def __init__(self):
        self.waits = []

    def is_set(self):
        return False

    def wait(self, timeout):
        self.waits.append(timeout)
        return False


def test_wipe_paces_deletions_under_chat_delete_tier():
    slack = FakeSlack("UOWNER")
    stop = RecordingStop()

    MessageHandler().wipe(
        slack, "C1", ["3.000000", "2.000000", "1.000000"], stop,
        lambda deleted, failed: None)

    assert slack.deleted == ["3.000000", "2.000000", "1.000000"]
    assert stop.waits == [handlers.DELETE_INTERVAL] * 3
    # Tier 3 allows 50 calls a minute.
    assert 60 / handlers.DELETE_INTERVAL <= 50


def test_wipe_retries_after_429():
    slack = FakeSlack("UOWNER")
    calls = []
    real_delete = slack.chat_delete

    def rate_limited_once(channel, ts):
        calls.append(ts)
        if len(calls) == 1:
            raise slack_error(
                "ratelimited", status=429, headers={"Retry-After": "7"})
        return real_delete(channel=channel, ts=ts)

    slack.chat_delete = rate_limited_once
    stop = RecordingStop()

    result = MessageHandler().wipe(
        slack, "C1", ["1.000000"], stop, lambda deleted, failed: None)

    assert result == (1, 0)
    assert stop.waits == [7, handlers.DELETE_INTERVAL]
    assert slack.deleted == ["1.000000"]


def test_stop_interrupts_a_429_wait():
    slack = FakeSlack("UOWNER")
    attempts = []
    limited = threading.Event()

    def always_limited(channel, ts):
        attempts.append(ts)
        limited.set()
        raise slack_error(
            "ratelimited", status=429, headers={"Retry-After": "30"})

    slack.chat_delete = always_limited
    stop = threading.Event()
    result = []
    worker = threading.Thread(target=lambda: result.append(
        MessageHandler().wipe(
            slack, "C1", ["2.000000", "1.000000"], stop,
            lambda deleted, failed: None)), daemon=True)

    worker.start()
    assert limited.wait(2)
    stop.set()
    worker.join(2)

    assert not worker.is_alive()
    assert attempts == ["2.000000"]
    assert result == [(0, 0)]


def test_wipe_counts_failures_and_keeps_going():
    slack = FakeSlack("UOWNER", fail={"2.000000"})
    progress = []

    result = MessageHandler().wipe(
        slack, "C1", ["3.000000", "2.000000", "1.000000"], RecordingStop(),
        lambda deleted, failed: progress.append((deleted, failed)))

    assert result == (2, 1)
    assert slack.deleted == ["3.000000", "1.000000"]
    assert progress == [(1, 0), (1, 1), (2, 1)]
