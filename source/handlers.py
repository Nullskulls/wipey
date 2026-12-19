import time

from slack_sdk.errors import SlackApiError

# Subtypes chat.delete accepts for a user's own messages; None covers normal messages.
DELETABLE_SUBTYPES = {None, "thread_broadcast"}
HISTORY_PAGE_SIZE = 200


class MessageHandler:

    def _call_with_retry(self, api_call, **kwargs):
        while True:
            try:
                return api_call(**kwargs)
            except SlackApiError as e:
                if e.response.status_code == 429:
                    time.sleep(int(e.response.headers.get("Retry-After", 1)))
                else:
                    raise

    def fetch_user_messages(self, client, channel, user_id, limit):
        found = []
        cursor = None

        while len(found) < limit:
            kwargs = {"channel": channel, "limit": HISTORY_PAGE_SIZE}
            if cursor:
                kwargs["cursor"] = cursor

            resp = self._call_with_retry(client.conversations_history, **kwargs)

            for message in resp["messages"]:
                if message.get("user") == user_id and message.get("subtype") in DELETABLE_SUBTYPES:
                    found.append(message["ts"])
                    if len(found) == limit:
                        break

            cursor = resp.get("response_metadata", {}).get("next_cursor")
            if not cursor:
                break

        return found

    def delete_messages(self, client, channel, timestamps):
        deleted = 0
        failed = 0

        for ts in timestamps:
            try:
                self._call_with_retry(client.chat_delete, channel=channel, ts=ts)
                deleted += 1
            except SlackApiError as e:
                print(f"Error deleting message {ts}: {e.response['error']}")
                failed += 1

        return deleted, failed
