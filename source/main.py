import json
import logging
import os
import threading
import db
from slack_bolt import App
# from slack_bolt.oauth.oauth_settings import OAuthSettings
from slack_bolt.adapter.socket_mode import SocketModeHandler
from slack_sdk import WebClient
from slack_sdk.errors import SlackApiError
from slack_sdk.webhook import WebhookClient
from cryptography.fernet import InvalidToken
from dotenv import load_dotenv
from views import RenderTemplate
from auth import Encrypter
from handlers import MessageHandler
from handlers import parse_target

load_dotenv()

SLACK_APP_TOKEN = os.environ.get("SLACK_APP_TOKEN")
SLACK_BOT_TOKEN = os.environ.get("SLACK_BOT_TOKEN")
SLACK_SIGNING_SECRET = os.environ.get("SLACK_SIGNING_SECRET")
# USER_SCOPES = ["channels:history", "groups:history", "im:history", "mpim:history", "chat:write"] if not (set_scopes:= os.environ.get("USER_SCOPES")) else set_scopes.split(',')  # noqa: E501
# CLIENT_SECRET = os.environ.get("CLIENT_SECRET")
# CLIENT_ID = os.environ.get("CLIENT_ID")

# for a later day

# oauth_settings = OAuthSettings(
#     client_id=CLIENT_ID,
#     client_secret=CLIENT_SECRET,
#     scopes=USER_SCOPES,
# )

HELP = (
    "*Usage:* `/wipey <number | all | thread_link | thread_ts | help>`\n"
    "• `/wipey 20` deletes your last 20 messages in this conversation.\n"
    "• `/wipey all` deletes every message you have posted in this "
    "conversation, thread replies included.\n"
    "• `/wipey <link>` deletes your messages in a thread. The link can "
    "point to the thread or to any message in it.\n"
    "• `/wipey <thread_ts>` does the same for a thread in this "
    "conversation.\n"
    "Wipey asks you to confirm first, then deletes newest to oldest.")

NO_PASSKEY = ("Wipey restarted and no longer has your passkey. Enter it on "
              "the Home tab, then run /wipey again.")
NO_ACCESS = "Your token can't read that conversation."
DEAD_TOKEN = "Your token no longer works. Replace it on the Home tab."

SLACK_ERRORS = {
    "not_in_channel": NO_ACCESS,
    "channel_not_found": NO_ACCESS,
    "thread_not_found": "Couldn't find that thread.",
    "invalid_auth": DEAD_TOKEN,
    "token_revoked": DEAD_TOKEN,
    "account_inactive": DEAD_TOKEN,
}

app = App(
    token=SLACK_BOT_TOKEN,
    signing_secret=SLACK_SIGNING_SECRET,
)

render_template = RenderTemplate(app.client)

encrypter = Encrypter()

message_handler = MessageHandler()

logger = logging.getLogger(__name__)

# Slack user ID -> passkey. Kept in memory only, so users enter their
# passkey again after a restart.
passkeys = {}

# Slack user ID -> that user's latest WipeJob.
jobs = {}
jobs_lock = threading.Lock()


class WipeJob:
    """One user's wipe, reported in the message that confirmed it.

    Slack accepts 5 posts to a response_url within 30 minutes, so a job
    posts 5 times at most: when it starts, when it has found the
    messages, at a third and two thirds done, and when it ends. Stop and
    Refresh clicks bring a fresh response_url, which the job switches to.
    """

    def __init__(self, response_url):
        self.response_url = response_url
        self.stop = threading.Event()
        self.lock = threading.Lock()
        self.deleted = 0
        self.failed = 0
        self.total = None
        self.result = None
        self.milestones = set()

    def found(self, total):
        self.total = total
        self.milestones = {total // 3, 2 * total // 3} - {0, total}
        self.report()

    def progress(self, deleted, failed):
        self.deleted = deleted
        self.failed = failed
        if deleted + failed in self.milestones:
            self.report()

    def finish(self, result):
        self.result = result
        self.report()

    def report(self, response_url=None):
        with self.lock:
            if response_url:
                self.response_url = response_url
            if self.result is not None:
                message = {"text": self.result}
            else:
                message = render_template.wipe_progress(self._status())
            try:
                WebhookClient(self.response_url).send(
                    **message, replace_original=True)
            except Exception as e:
                logger.error(
                    f"Error updating wipe message: {type(e).__name__}")

    def _status(self):
        if self.stop.is_set():
            return "Stopping…"
        if self.total is None:
            return "Finding your messages…"

        status = f"Deleted {self.deleted} of {self.total} messages so far."
        if self.failed:
            status += f" {self.failed} couldn't be deleted."
        return status


def _running(user_id):
    return (job := jobs.get(user_id)) is not None and job.result is None


def _get_token(user_id):
    if (passkey := passkeys.get(user_id)) is None:
        return None
    if not (user := db.methods.get_user(user_id)):
        return None
    return encrypter.decrypt_token(
        passkey=passkey,
        encrypted_token=user.encrypted_token)


def _describe(target):
    if target["mode"] == "count":
        return (f"Delete your last {target['count']} messages in this "
                "conversation? Thread replies aren't counted.")
    if target["mode"] == "thread":
        return "Delete all your messages in that thread?"
    return (":warning: *This deletes every message you have posted in "
            "this conversation, thread replies included.* Deleted "
            "messages can't be recovered. Are you sure?")


def _summary(deleted, failed, total):
    summary = f"Deleted {deleted} of {total} messages"
    if failed:
        summary += f"; {failed} couldn't be deleted"
    if deleted + failed < total:
        summary += ". Stopped before the rest"
    return summary + "."


def _wipe(job, user_id, target):
    job.report()
    if not (token := _get_token(user_id)):
        return NO_PASSKEY

    user_app = WebClient(token=token)
    # The token may belong to someone else, so wipe its owner's messages.
    owner_id = user_app.auth_test()["user_id"]
    timestamps = message_handler.fetch_messages(
        user_app, target, owner_id, job.stop)
    if job.stop.is_set():
        return "Stopped. Nothing was deleted."
    if not timestamps:
        return "Found none of your messages there."

    job.found(len(timestamps))
    deleted, failed = message_handler.wipe(
        user_app, target["channel"], timestamps, job.stop, job.progress)
    return _summary(deleted, failed, len(timestamps))


def _run_wipe(job, user_id, target):
    result = "Something went wrong, so Wipey stopped."
    try:
        result = _wipe(job, user_id, target)
    except SlackApiError as e:
        error = e.response["error"]
        result = SLACK_ERRORS.get(
            error, f"Slack returned an error: `{error}`")
    except Exception as e:
        logger.error(f"Error running wipe: {type(e).__name__}")
    finally:
        job.finish(result)


def _render_home(user_id, status=None):
    render_template.render_home_tab(
        user_id=user_id,
        unlocked=user_id in passkeys,
        status=status)


@app.command("/wipey")
def wipe_command(ack, command, respond):
    ack()

    user_id = command["user_id"]
    text = command.get("text", "")

    try:
        target = parse_target(text, command["channel_id"])
    except ValueError:
        respond(f"Couldn't read `{text}`.\n{HELP}")
        return

    if target is None:
        respond(HELP)
    elif not db.methods.get_user(user_id):
        respond("Set up Wipey on its Home tab first.")
    elif user_id not in passkeys:
        respond(NO_PASSKEY)
    elif _running(user_id):
        respond("You already have a wipe running.")
    else:
        respond(**render_template.wipe_confirm(target, _describe(target)))


@app.action("wipe_confirm")
def confirm_wipe(ack, body, respond):
    ack()

    user_id = body["user"]["id"]
    target = json.loads(body["actions"][0]["value"])

    with jobs_lock:
        if _running(user_id):
            respond(text="You already have a wipe running.",
                    replace_original=True)
            return
        job = jobs[user_id] = WipeJob(body["response_url"])

    # Off the listener thread, so a long wipe doesn't hold up other users.
    threading.Thread(
        target=_run_wipe, args=(job, user_id, target), daemon=True).start()


@app.action("wipe_cancel")
def cancel_wipe(ack, respond):
    ack()
    respond(text="Cancelled. Nothing was deleted.", replace_original=True)


@app.action("wipe_stop")
def stop_wipe(ack, body):
    ack()

    if job := jobs.get(body["user"]["id"]):
        job.stop.set()
        job.report(body["response_url"])


@app.action("wipe_refresh")
def refresh_wipe(ack, body):
    ack()

    if job := jobs.get(body["user"]["id"]):
        job.report(body["response_url"])


@app.event("app_home_opened")
def home_tab(event):
    _render_home(user_id=event["user"])


@app.action("submit_token")
def handle_submit(ack, body):
    ack()

    user_id = body["user"]["id"]

    token = (body["view"]["state"]["values"]["token_input"]
             ["plain_text_input-action"]["value"])

    passkey = (body["view"]["state"]["values"]
               ["encryption_key_input"]["encryption-action"]["value"])

    token = (token or "").strip()
    if not token or not passkey:
        _render_home(user_id, "Enter both your token and a passkey.")
        return

    try:
        WebClient(token=token).auth_test()
    except SlackApiError:
        _render_home(user_id, "Slack rejected that token. Check it and "
                              "try again.")
        return

    encrypted_token = encrypter.encrypt_token(
        passkey=passkey,
        token=token)

    if db.methods.get_user(user_id):
        db.methods.update_user_token(user_id, encrypted_token)
    else:
        db.methods.add_user(
            slack_user_id=user_id,
            encrypted_token=encrypted_token,
            is_admin=False)

    passkeys[user_id] = passkey
    _render_home(user_id, "Token saved.")


@app.action("submit_passkey")
def handle_passkey(ack, body):
    ack()

    user_id = body["user"]["id"]

    passkey = (body["view"]["state"]["values"]["passkey_input"]
               ["passkey-action"]["value"])

    if not (user := db.methods.get_user(user_id)):
        _render_home(user_id)
        return

    try:
        encrypter.decrypt_token(
            passkey=passkey or "",
            encrypted_token=user.encrypted_token)
    except InvalidToken:
        _render_home(user_id, "Wrong passkey. Try again.")
        return

    passkeys[user_id] = passkey
    _render_home(user_id, "Unlocked.")


if __name__ == "__main__":
    socket_mode_handler = SocketModeHandler(app=app, app_token=SLACK_APP_TOKEN)
    socket_mode_handler.start()
