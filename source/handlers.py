import logging
import re
import time
from urllib.parse import parse_qs
from urllib.parse import urlparse
from slack_sdk.errors import SlackApiError

# chat.delete is rate limited to Tier 3 (50+ calls a minute), so one call
# every 1.2 seconds stays under it. 429 retries are the backstop.
DELETE_INTERVAL = 1.2
HISTORY_PAGE_SIZE = 200
# Subtypes chat.delete accepts for a user's own messages; None covers
# normal messages.
DELETABLE_SUBTYPES = {None, "thread_broadcast"}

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


class MessageHandler:

    def purge_message(self, user_app, message_ts, channel):
        try:
            self._call_with_retry(
                user_app.chat_delete,
                channel=channel,
                ts=message_ts
            )
            return True
        except SlackApiError as e:
            logger.error(f"Error purging message: {e.response['error']}")
            return False

    def fetch_messages(self, user_app, target, user_id, stop):
        """Timestamps of user_id's messages in target, newest first."""
        channel = target["channel"]
        if target["mode"] == "thread":
            found = self._fetch_thread(
                user_app, channel, target["thread_ts"], user_id)
        else:
            found = set()
            limit = target.get("count")
            for message in self._pages(
                    user_app.conversations_history, channel=channel):
                if stop.is_set() or (limit and len(found) == limit):
                    break
                if self._is_own(message, user_id):
                    found.add(message["ts"])
                if target["mode"] == "all" and message.get("reply_count"):
                    found |= self._fetch_thread(
                        user_app, channel, message["ts"], user_id)

        return sorted(found, key=float, reverse=True)

    def wipe(self, user_app, channel, timestamps, stop, on_progress):
        deleted = 0
        failed = 0
        for ts in timestamps:
            if stop.is_set():
                break
            if self.purge_message(user_app, ts, channel):
                deleted += 1
            else:
                failed += 1
            on_progress(deleted, failed)
            # Paces calls under chat.delete's rate limit; returns early
            # when the user presses Stop.
            stop.wait(DELETE_INTERVAL)

        return deleted, failed

    def _fetch_thread(self, user_app, channel, thread_ts, user_id):
        return {
            message["ts"]
            for message in self._pages(
                user_app.conversations_replies,
                channel=channel,
                ts=thread_ts)
            if self._is_own(message, user_id)
        }

    def _is_own(self, message, user_id):
        return (message.get("user") == user_id
                and message.get("subtype") in DELETABLE_SUBTYPES)

    def _pages(self, api_call, **kwargs):
        cursor = None
        while True:
            resp = self._call_with_retry(
                api_call, cursor=cursor, limit=HISTORY_PAGE_SIZE, **kwargs)
            yield from resp["messages"]
            if not (cursor := resp.get("response_metadata", {})
                    .get("next_cursor")):
                return

    def _call_with_retry(self, api_call, **kwargs):
        while True:
            try:
                return api_call(**kwargs)
            except SlackApiError as e:
                if e.response.status_code != 429:
                    raise
                time.sleep(int(e.response.headers.get("Retry-After", 1)))
