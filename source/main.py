import logging
import os
import secrets
import threading
import time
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
USED = ("That confirmation was already used or replaced. Run /wipey "
        "again if you still want a wipe.")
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

# Slack user ID -> (confirmation ID, target) of the user's latest
# unanswered /wipey. Confirm and Cancel each use it up.
confirmations = {}
# Slack user ID -> that user's latest WipeJob.
jobs = {}
# Slack user ID -> result of that user's last finished wipe, kept apart
# from jobs so a new wipe doesn't hide it from the Home tab.
last_results = {}
jobs_lock = threading.Lock()

# Slack user ID -> lock that keeps the stored token and the cached
# passkey in step while a token is saved or a passkey entered.
user_locks = {}
user_locks_lock = threading.Lock()

# Slack accepts posts to a response_url for 30 minutes; a minute of
# margin covers a slow post.
RESPONSE_URL_LIFETIME = 29 * 60


class WipeJob:
    """One user's wipe, reported in the message that confirmed it.

    Slack accepts 5 posts to a response_url within 30 minutes, so a job
    posts 5 times at most: when it starts, when it has found the
    messages, at a third and two thirds done, and when it ends. Stop and
    Refresh clicks bring a fresh response_url, which the job switches to.
    If the result can't be posted there, it goes to the Home tab.
    """

    def __init__(self, job_id, user_id, response_url):
        self.id = job_id
        self.user_id = user_id
        self.response_url = response_url
        self.url_received = time.monotonic()
        self.stop = threading.Event()
        self.lock = threading.Lock()
        self.deleted = 0
        self.failed = 0
        self.skipped = 0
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
        last_results[self.user_id] = result
        self.result = result
        self.report()

    def report(self, response_url=None):
        with self.lock:
            if response_url:
                self.response_url = response_url
                self.url_received = time.monotonic()
            final = self.result is not None
            if final:
                message = {"text": self.result}
            else:
                message = render_template.wipe_progress(
                    self._status(), self.id)

            delivered = False
            age = time.monotonic() - self.url_received
            if age < RESPONSE_URL_LIFETIME:
                try:
                    resp = WebhookClient(self.response_url).send(
                        **message, replace_original=True)
                    delivered = resp.status_code == 200
                    if not delivered:
                        logger.error(
                            "Error updating wipe message: "
                            f"{resp.status_code}")
                except Exception as e:
                    logger.error(
                        f"Error updating wipe message: {type(e).__name__}")

        # Without a working response_url, this result goes to the Home tab.
        if final and not delivered:
            try:
                _render_home(self.user_id)
            except Exception as e:
                logger.error(
                    f"Error showing wipe result: {type(e).__name__}")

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


def _user_lock(user_id):
    with user_locks_lock:
        return user_locks.setdefault(user_id, threading.Lock())


def _get_token(user_id):
    with _user_lock(user_id):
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


def _summary(job):
    summary = f"Deleted {job.deleted} of {job.total} messages"
    if job.failed:
        summary += f"; {job.failed} couldn't be deleted"
    if job.deleted + job.failed < job.total:
        summary += ". Stopped before the rest"
    summary += "."
    if job.skipped:
        summary += (f" Left {job.skipped} Slack system messages, such as "
                    "joins, which Wipey doesn't delete.")
    return summary


def _wipe(job, user_id, target):
    job.report()
    if not (token := _get_token(user_id)):
        return NO_PASSKEY

    user_app = WebClient(token=token)
    # The token may belong to someone else, so wipe its owner's messages.
    owner_id = user_app.auth_test()["user_id"]
    timestamps, job.skipped = message_handler.fetch_messages(
        user_app, target, owner_id, job.stop)
    if job.stop.is_set():
        return "Stopped. Nothing was deleted."
    if not timestamps and not job.skipped:
        return "Found none of your messages there."

    job.found(len(timestamps))
    message_handler.wipe(
        user_app, target["channel"], timestamps, job.stop, job.progress)
    return _summary(job)


def _run_wipe(job, user_id, target):
    try:
        result = _wipe(job, user_id, target)
    except Exception as e:
        if isinstance(e, SlackApiError):
            error = e.response["error"]
            result = SLACK_ERRORS.get(
                error, f"Slack returned an error: `{error}`")
        else:
            logger.error(f"Error running wipe: {type(e).__name__}")
            result = "Something went wrong, so Wipey stopped."
        # Keep what was already deleted in the report.
        if job.total is not None:
            result = f"{_summary(job)} {result}"
    job.finish(result)


def _render_home(user_id, status=None):
    if status is None and (result := last_results.get(user_id)):
        status = f"*Last wipe:* {result}"
    render_template.render_home_tab(
        user_id=user_id,
        unlocked=user_id in passkeys,
        status=status)


def _own_job(body, respond):
    job = jobs.get(body["user"]["id"])
    if job is None or job.id != body["actions"][0]["value"]:
        respond(text="That wipe already ended.", replace_original=False)
        return None
    return job


@app.error
def handle_errors(error, body, respond):
    # Bolt would log the error verbatim, and database errors carry the
    # user IDs they queried.
    logger.error(f"Error handling request: {type(error).__name__}")
    if body.get("response_url"):
        respond(text="Something went wrong. Try again later.",
                replace_original=False)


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
        confirm_id = secrets.token_urlsafe(8)
        with jobs_lock:
            confirmations[user_id] = (confirm_id, target)
        respond(**render_template.wipe_confirm(confirm_id, _describe(target)))


@app.action("wipe_confirm")
def confirm_wipe(ack, body, respond):
    ack()

    user_id = body["user"]["id"]
    confirm_id = body["actions"][0]["value"]

    with jobs_lock:
        pending = confirmations.get(user_id)
        if pending is None or pending[0] != confirm_id:
            error = USED
        elif _running(user_id):
            error = "You already have a wipe running."
        else:
            error = None
            del confirmations[user_id]
            job = jobs[user_id] = WipeJob(
                confirm_id, user_id, body["response_url"])

    if error:
        # A new message, so the one clicked keeps its own buttons.
        respond(text=error, replace_original=False)
        return

    # Off the listener thread, so a long wipe doesn't hold up other users.
    try:
        threading.Thread(
            target=_run_wipe, args=(job, user_id, pending[1]),
            daemon=True).start()
    except Exception as e:
        logger.error(f"Error starting wipe: {type(e).__name__}")
        job.finish("Wipey couldn't start the wipe, so nothing was "
                   "deleted. Run /wipey to try again.")


@app.action("wipe_cancel")
def cancel_wipe(ack, body, respond):
    ack()

    user_id = body["user"]["id"]

    with jobs_lock:
        pending = confirmations.get(user_id)
        cancelled = (pending is not None
                     and pending[0] == body["actions"][0]["value"])
        if cancelled:
            del confirmations[user_id]

    if cancelled:
        respond(text="Cancelled. Nothing was deleted.",
                replace_original=True)
    else:
        respond(text=USED, replace_original=False)


@app.action("wipe_stop")
def stop_wipe(ack, body, respond):
    ack()

    if job := _own_job(body, respond):
        job.stop.set()
        job.report(body["response_url"])


@app.action("wipe_refresh")
def refresh_wipe(ack, body, respond):
    ack()

    if job := _own_job(body, respond):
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

    with _user_lock(user_id):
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

    with _user_lock(user_id):
        if not (user := db.methods.get_user(user_id)):
            status = None
        else:
            try:
                encrypter.decrypt_token(
                    passkey=passkey or "",
                    encrypted_token=user.encrypted_token)
                passkeys[user_id] = passkey
                status = "Unlocked."
            except InvalidToken:
                status = "Wrong passkey. Try again."

    _render_home(user_id, status)


if __name__ == "__main__":
    socket_mode_handler = SocketModeHandler(app=app, app_token=SLACK_APP_TOKEN)
    socket_mode_handler.start()
