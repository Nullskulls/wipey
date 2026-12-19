import hashlib
import logging
import os

from dotenv import load_dotenv
from slack_bolt import App
from slack_bolt.adapter.socket_mode import SocketModeHandler
from slack_sdk import WebClient
from slack_sdk.errors import SlackApiError
from sqlalchemy.orm import Session

from cryptography.fernet import InvalidToken

from auth import Encrypter
from db import DatabaseMethods, engine
from handlers import MessageHandler
from views import RenderTemplate

load_dotenv()

SLACK_APP_TOKEN = os.environ.get("SLACK_APP_TOKEN")
SLACK_BOT_TOKEN = os.environ.get("SLACK_BOT_TOKEN")
SLACK_SIGNING_SECRET = os.environ.get("SLACK_SIGNING_SECRET")
ENCRYPTION_KEY = os.environ.get("ENCRYPTION_KEY")

if not ENCRYPTION_KEY:
    raise RuntimeError(
        "ENCRYPTION_KEY is not set. Add one to your .env file; it encrypts the user tokens stored in the database."
    )

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(message)s",
    handlers=[logging.FileHandler("wipey.log"), logging.StreamHandler()],
)

MAX_WIPE = 200

app = App(
    token=SLACK_BOT_TOKEN,
    signing_secret=SLACK_SIGNING_SECRET,
)

logger = logging.getLogger(__name__)
logger.info(
    "starting wipey pid=%s db=%s key_fp=%s",
    os.getpid(),
    engine.url.render_as_string(hide_password=True),
    hashlib.sha256(ENCRYPTION_KEY.encode()).hexdigest()[:12],
)

render_template = RenderTemplate(app.client)
encrypter = Encrypter()
message_handler = MessageHandler()


class UndecryptableTokenError(Exception):
    """The stored token can't be decrypted with the current ENCRYPTION_KEY."""


def get_user_client(slack_user_id):
    with Session(engine) as session:
        user = DatabaseMethods(session).get_user(slack_user_id)

    logger.info("token lookup: user=%s found=%s", slack_user_id, user is not None)
    if user is None:
        return None

    try:
        token = encrypter.decrypt_token(ENCRYPTION_KEY, user.encrypted_token)
    except (InvalidToken, ValueError):
        # InvalidToken: wrong key. ValueError covers binascii.Error: stored value isn't valid base64 at all.
        logger.info("token lookup: decrypt FAILED for user=%s", slack_user_id)
        raise UndecryptableTokenError(slack_user_id)

    return WebClient(token=token)


@app.command("/wipey")
def wipe_command(ack, command, respond):
    ack()

    text = (command.get("text") or "").strip()
    try:
        count = int(text)
    except ValueError:
        count = 0

    if not 0 < count <= MAX_WIPE:
        respond(f"Usage: `/wipey <number>` — deletes your last messages in this channel (1–{MAX_WIPE}).")
        return

    user_id = command["user_id"]
    channel_id = command["channel_id"]
    logger.info("/wipey: user=%s channel=%s count=%s", user_id, channel_id, count)

    try:
        client = get_user_client(user_id)
    except UndecryptableTokenError:
        respond("Your stored token can't be decrypted — the encryption key changed since it was saved. Re-submit your token from the app's Home tab.")
        return
    if client is None:
        respond("You haven't set up Wipey yet. Open the app's Home tab and submit your token first.")
        return

    try:
        timestamps = message_handler.fetch_user_messages(client, channel_id, user_id, count)
    except SlackApiError as e:
        error = e.response["error"]
        if error == "not_in_channel":
            respond("I can't read this conversation's history — make sure you're a member of it and try again.")
        elif error in ("invalid_auth", "token_revoked", "account_inactive"):
            respond("Your token no longer works. Submit a fresh one from the app's Home tab.")
        else:
            respond(f"Slack returned an error while reading history: `{error}`")
        return

    if not timestamps:
        respond("Couldn't find any of your messages in this conversation's recent history.")
        return

    deleted, failed = message_handler.delete_messages(client, channel_id, timestamps)
    logger.info("/wipey: user=%s deleted=%d failed=%d", user_id, deleted, failed)

    summary = f"Deleted {deleted} of your message{'s' if deleted != 1 else ''}"
    if deleted < count:
        summary += f" (only found {len(timestamps)} in recent history)"
    if failed:
        summary += f"; {failed} couldn't be deleted"
    respond(summary + ".")


@app.event("app_home_opened")
def home_tab(event):
    render_template.render_view(event["user"], render_template.render_home_tab())


@app.action("submit_token")
def handle_submit(ack, body):
    ack()

    user_id = body["user"]["id"]
    token = (
        body["view"]["state"]["values"]["token_input"]["plain_text_input-action"]["value"] or ""
    ).strip()
    logger.info("submit_token: user=%s", user_id)

    def rerender(status):
        render_template.render_view(user_id, render_template.render_home_tab(status=status))

    if not token:
        rerender("The token field can't be empty.")
        return

    try:
        auth = WebClient(token=token).auth_test()
    except SlackApiError:
        rerender("Slack rejected that token. Double-check it and try again.")
        return

    if auth.get("user_id") != user_id:
        rerender("That token isn't yours. Make sure you're pasting the *User OAuth Token* (starts with `xoxp-`) — a bot token (`xoxb-`) won't work here.")
        return

    encrypted_token = encrypter.encrypt_token(ENCRYPTION_KEY, token)
    try:
        with Session(engine) as session:
            db = DatabaseMethods(session)
            existed = db.get_user(user_id) is not None
            if existed:
                db.update_user_token(user_id, encrypted_token)
            else:
                db.add_user(user_id, encrypted_token)
    except Exception:
        logger.exception("Failed to save token for user %s", user_id)
        rerender("Something went wrong saving your token. Check the app logs and try again.")
        return

    logger.info("submit_token: saved for user=%s via %s", user_id, "update" if existed else "insert")
    rerender("Token saved. Run `/wipey <number>` in any conversation to delete your recent messages there.")


if __name__ == "__main__":
    socket_mode_handler = SocketModeHandler(app=app, app_token=SLACK_APP_TOKEN)
    socket_mode_handler.start()
