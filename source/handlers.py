import time
from views import logger
from slack_sdk.errors import SlackApiError

class MessageHandler:

    def purge_message(self, client, message_ts, channel, thread_ts=None):
        try:
            client.chat_delete(channel=channel, ts=message_ts, thread_ts=thread_ts)
            return True
        except SlackApiError as e:
            if e.response.status_code == 429:
                retry_after = int(e.response.headers.get("Retry-After", 1))
                time.sleep(retry_after)
                self.purge_message(client, message_ts, channel, thread_ts)
            else:
                logger.error(f"Error purging message: {e}")
                return False

