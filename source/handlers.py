import logging
import re
from urllib.parse import parse_qs
from urllib.parse import urlparse
from slack_sdk.errors import SlackApiError

# chat.delete is rate limited to Tier 3 (50+ calls a minute), so one call
# every 1.2 seconds stays under it. 429 retries are the backstop.
DELETE_INTERVAL = 1.2
HISTORY_PAGE_SIZE = 200
# Subtypes of a user's own content, which their token can delete; None
# covers normal messages. Their other messages, such as joins and topic
# changes, are Slack's system lines, so Wipey leaves and counts them.
DELETABLE_SUBTYPES = {None, "thread_broadcast", "me_message", "file_share"}

TS_PATTERN = re.compile(r"\d{10}\.\d{6}")
PERMALINK_PATH = re.compile(r"/archives/([A-Z0-9]+)/p(\d{10})(\d{6})")

logger = logging.getLogger(__name__)


def parse_target(text, channel):
    """Turns /wipey's argument into what to wipe; None means help.

    Raises ValueError for anything it can't read.
    """
    text = text.strip().strip("<>").split("|")[0]
    if text.lower() in ("", "help"):
        return None
    if text.lower() == "all":
        return {"mode": "all", "channel": channel}
    if text.isdigit() and int(text) > 0:
        return {"mode": "count", "channel": channel, "count": int(text)}
    if TS_PATTERN.fullmatch(text):
        return {"mode": "thread", "channel": channel, "thread_ts": text}

    link = urlparse(text)
    path = PERMALINK_PATH.fullmatch(link.path)
    if (link.scheme != "https" or not link.hostname
            or not link.hostname.endswith(".slack.com") or not path):
        raise ValueError(text)

    # A reply's link carries its thread's ts; a parent's link is the ts.
    thread_ts = parse_qs(link.query).get("thread_ts", [None])[0]
    if thread_ts is None:
        thread_ts = f"{path[2]}.{path[3]}"
    elif not TS_PATTERN.fullmatch(thread_ts):
        raise ValueError(text)
    return {"mode": "thread", "channel": path[1], "thread_ts": thread_ts}


class Stopped(Exception):
    """The user pressed Stop while Wipey was waiting on Slack."""


class MessageHandler:

    def purge_message(self, user_app, message_ts, channel, stop):
        try:
            self._call_with_retry(
                stop,
                user_app.chat_delete,
                channel=channel,
                ts=message_ts
            )
            return True
        except SlackApiError as e:
            logger.error(f"Error purging message: {e.response['error']}")
            return False

    def fetch_messages(self, user_app, target, user_id, stop):
        """Returns user_id's deletable messages in target, newest first,
        and how many other messages of theirs it skipped, such as joins.
        """
        channel = target["channel"]
        found = set()
        skipped = set()
        try:
            if target["mode"] == "thread":
                self._fetch_thread(
                    user_app, channel, target["thread_ts"], user_id, stop,
                    found, skipped)
            else:
                self._fetch_history(
                    user_app, target, user_id, stop, found, skipped)
        except Stopped:
            return [], 0

        return sorted(found, key=float, reverse=True), len(skipped)

    def wipe(self, user_app, channel, timestamps, stop, on_progress):
        deleted = 0
        failed = 0
        for ts in timestamps:
            if stop.is_set():
                break
            try:
                if self.purge_message(user_app, ts, channel, stop):
                    deleted += 1
                else:
                    failed += 1
            except Stopped:
                break
            on_progress(deleted, failed)
            # Paces calls under chat.delete's rate limit; returns early
            # when the user presses Stop.
            stop.wait(DELETE_INTERVAL)

        return deleted, failed

    def _fetch_history(self, user_app, target, user_id, stop, found,
                       skipped):
        limit = target.get("count")
        for message in self._pages(
                stop, user_app.conversations_history,
                channel=target["channel"]):
            self._sort_own(message, user_id, found, skipped)
            if limit and len(found) == limit:
                return
            if target["mode"] == "all" and message.get("reply_count"):
                self._fetch_thread(
                    user_app, target["channel"], message["ts"], user_id,
                    stop, found, skipped)

    def _fetch_thread(self, user_app, channel, thread_ts, user_id, stop,
                      found, skipped):
        for message in self._pages(
                stop, user_app.conversations_replies,
                channel=channel,
                ts=thread_ts):
            self._sort_own(message, user_id, found, skipped)

    def _sort_own(self, message, user_id, found, skipped):
        if message.get("user") != user_id:
            return
        if message.get("subtype") in DELETABLE_SUBTYPES:
            found.add(message["ts"])
        else:
            skipped.add(message["ts"])

    def _pages(self, stop, api_call, **kwargs):
        cursor = None
        while True:
            if stop.is_set():
                raise Stopped
            resp = self._call_with_retry(
                stop, api_call, cursor=cursor, limit=HISTORY_PAGE_SIZE,
                **kwargs)
            yield from resp["messages"]
            if not (cursor := resp.get("response_metadata", {})
                    .get("next_cursor")):
                return

    def _call_with_retry(self, stop, api_call, **kwargs):
        while True:
            try:
                return api_call(**kwargs)
            except SlackApiError as e:
                if e.response.status_code != 429:
                    raise
                if stop.wait(int(e.response.headers.get("Retry-After", 1))):
                    raise Stopped
