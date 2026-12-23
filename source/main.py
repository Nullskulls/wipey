import logging
import os
import re
import threading
import db
from slack_bolt import App
from slack_bolt.adapter.socket_mode import SocketModeHandler
from slack_sdk import WebClient
from slack_sdk.errors import SlackApiError
from cryptography.fernet import InvalidToken
from dotenv import load_dotenv
from views import RenderTemplate
from auth import Encrypter
from handlers import parse_target
from jobs import NO_PASSKEY
from jobs import USED
from jobs import WipeJobs
from oauth import SlackOAuth

load_dotenv()

SLACK_APP_TOKEN = os.environ.get("SLACK_APP_TOKEN")
SLACK_BOT_TOKEN = os.environ.get("SLACK_BOT_TOKEN")
SLACK_SIGNING_SECRET = os.environ.get("SLACK_SIGNING_SECRET")
# Bolt switches to its own OAuth installation flow when it finds these
# two in the environment, and then drops the bot token, so Wipey takes
# them out before creating the app.
SLACK_CLIENT_ID = os.environ.pop("SLACK_CLIENT_ID", None)
SLACK_CLIENT_SECRET = os.environ.pop("SLACK_CLIENT_SECRET", None)
SLACK_REDIRECT_URI = os.environ.get("SLACK_REDIRECT_URI")

HELP = (
    "*Usage:* `/wipey <number | all | thread_link | thread_ts | "
    "disconnect | help>`\n"
    "• `/wipey 20` deletes your last 20 messages in this conversation.\n"
    "• `/wipey all` deletes every message you have posted in this "
    "conversation, thread replies included.\n"
    "• `/wipey <link>` deletes your messages in a thread. The link can "
    "point to the thread or to any message in it.\n"
    "• `/wipey <thread_ts>` does the same for a thread in this "
    "conversation.\n"
    "• `/wipey disconnect` deletes your token from Wipey and can revoke "
    "it in Slack.\n"
    "Wipey asks you to confirm first, then deletes newest to oldest.")

# The user token scopes in the manifest shown on the Home tab.
REQUIRED_SCOPES = {"channels:history", "groups:history", "im:history",
                   "mpim:history", "chat:write"}

# Slack tokens are printable ASCII without spaces. Checking that first
# turns pasted extras, such as a line break or zero-width space that
# would break the request header, into a clear message.
TOKEN_PATTERN = re.compile(r"[!-~]+")

# auth.test errors that won't go away on a retry: the token is bad or
# Slack refuses it. Others, such as ratelimited, a Slack outage, or the
# temporary org_login_required, are worth retrying.
AUTH_ERRORS = {"invalid_auth", "not_authed", "account_inactive",
               "token_revoked", "token_expired",
               "two_factor_setup_required", "no_permission",
               "team_access_not_granted", "access_denied",
               "accesslimited", "ekm_access_denied",
               "enterprise_is_restricted"}

UNREACHABLE = "Slack couldn't be reached. Try again in a moment."

NOT_USER_TOKEN = ("That's a bot or app token. Wipey needs your user "
                  "token, the one that starts with `xoxp-`.")

NOT_CONNECTED = ("Wipey isn't set up for you, so there was nothing to "
                 "disconnect.")

REVOKED = ("Your token was revoked in Slack, so Wipey deleted it. Set up "
           "Wipey again to keep using it.")

# How long a disconnect waits for a stopped wipe to finish its current
# delete: the Slack client's default timeout for one call.
WIPE_STOP_TIMEOUT = 30

app = App(
    token=SLACK_BOT_TOKEN,
    signing_secret=SLACK_SIGNING_SECRET,
)

render_template = RenderTemplate(app.client)

encrypter = Encrypter()

logger = logging.getLogger(__name__)

# Slack user ID -> passkey. Kept in memory only, so users enter their
# passkey again after a restart.
passkeys = {}

# Slack user ID -> lock that keeps the stored token and the cached
# passkey in step while a token is saved or a passkey entered.
user_locks = {}
user_locks_lock = threading.Lock()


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


def _check_token(token):
    """Returns why Wipey can't use token, or None if it can."""
    if not TOKEN_PATTERN.fullmatch(token):
        return ("That doesn't look like a Slack token. Copy it again, "
                "without spaces or other extra characters.")
    try:
        response = WebClient(token=token).auth_test()
    except SlackApiError as e:
        if e.response["error"] == "not_allowed_token_type":
            return NOT_USER_TOKEN
        if e.response["error"] in AUTH_ERRORS:
            return "Slack rejected that token. Check it and try again."
        return UNREACHABLE
    except Exception:
        # Network errors and cut-off replies. Not logged: some carry
        # the token.
        return UNREACHABLE

    if response.get("bot_id"):
        return NOT_USER_TOKEN
    headers = {k.lower(): v for k, v in response.headers.items()}
    granted = headers.get("x-oauth-scopes", "").replace(" ", "").split(",")
    if missing := REQUIRED_SCOPES - set(granted):
        return (f"That token is missing {', '.join(sorted(missing))}. Add "
                "them to your app's user token scopes, reinstall it, and "
                "submit the new token.")
    return None


def _render_home(user_id, status=None):
    if status is None and (result := wipes.last_result(user_id)):
        status = f"*Last wipe:* {result}"
    render_template.render_home_tab(
        user_id=user_id,
        unlocked=user_id in passkeys,
        status=status,
        connect=oauth.start if oauth.enabled else None)


def _store_token(user_id, encrypted_token):
    # Callers hold the user's lock.
    if db.methods.get_user(user_id):
        db.methods.update_user_token(user_id, encrypted_token)
    else:
        db.methods.add_user(
            slack_user_id=user_id,
            encrypted_token=encrypted_token,
            is_admin=False)


def _save_connected_token(user_id, token):
    # Every state belongs to a user whose passkey is cached, and both
    # live in memory, so a restart loses them together. A disconnect
    # drops both, but not a state Slack is already redirecting with.
    with _user_lock(user_id):
        if (passkey := passkeys.get(user_id)) is None:
            return False
        _store_token(user_id, encrypter.encrypt_token(
            passkey=passkey,
            token=token))
    return True


def _revoke(token):
    try:
        return bool(WebClient(token=token).auth_revoke().get("revoked"))
    except Exception:
        # Not logged: some errors carry the token.
        return False


def _disconnect(user_id, revoke):
    """Deletes the user's token and forgets their passkey, links, and
    wipe; returns what to tell them, or None if they weren't set up."""
    token = None
    with _user_lock(user_id):
        if not (user := db.methods.get_user(user_id)):
            return None
        if revoke and (passkey := passkeys.get(user_id)):
            try:
                token = encrypter.decrypt_token(
                    passkey=passkey,
                    encrypted_token=user.encrypted_token)
            except InvalidToken:
                pass
        db.methods.delete_user(user_id)
        passkeys.pop(user_id, None)
        oauth.forget(user_id)
        # Inside the lock, so a wipe that finds no token sees it stopped.
        job = wipes.end(user_id)

    status = "Disconnected. Wipey deleted your token and passkey."
    if job:
        # Outside the lock, which the wipe may be waiting for. Its last
        # delete then can't fail on a revoked token, and its result
        # can't replace this status on the Home tab.
        job.done.wait(WIPE_STOP_TIMEOUT)
        status += " Your running wipe was stopped."
    if revoke and token and _revoke(token):
        status += " Your token was also revoked in Slack."
    elif revoke:
        status += (" Wipey couldn't revoke your token in Slack, so it "
                   "still works there.")
    return status


def _disconnect_and_show(user_id, revoke):
    try:
        status = _disconnect(user_id, revoke) or NOT_CONNECTED
    except Exception:
        _show_submit_status(user_id, "Couldn't disconnect Wipey. Try again.")
        # handle_errors logs the error type.
        raise
    _show_submit_status(user_id, status)
    return status


def _wants_revoke(state):
    # The box starts ticked, and Slack may leave out one nobody touched.
    revoke = (state["values"].get("disconnect_revoke_input", {})
              .get("disconnect-revoke-action"))
    return revoke is None or bool(revoke["selected_options"])


def _oauth_port():
    port = os.environ.get("OAUTH_PORT") or "3000"
    if not port.isdigit() or not 0 < int(port) < 65536:
        raise SystemExit("OAUTH_PORT must be a port number, such as 3000.")
    return int(port)


def _show_submit_status(user_id, status):
    # Submit always shows its outcome, even when the database is down.
    try:
        _render_home(user_id, status)
    except Exception:
        render_template.render_home_status(user_id, status)


wipes = WipeJobs(
    get_token=_get_token,
    render_progress=render_template.wipe_progress,
    render_home=_render_home)

oauth = SlackOAuth(
    client_id=SLACK_CLIENT_ID,
    client_secret=SLACK_CLIENT_SECRET,
    redirect_uri=SLACK_REDIRECT_URI,
    save_token=_save_connected_token,
    render_home=_render_home)
# Wipey's bot token serves one workspace, which every command and Home
# tab event comes from.
if oauth.enabled:
    oauth.team = app.client.auth_test()["team_id"]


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

    if text.strip().lower() == "disconnect":
        if db.methods.get_user(user_id):
            respond(**render_template.disconnect_confirm())
        else:
            respond(NOT_CONNECTED)
        return

    try:
        target = parse_target(text, command["channel_id"])
    except ValueError:
        respond(f"Couldn't read `{text}`.\n{HELP}")
        return

    # A bare /wipey leads a new user into setup when OAuth is on; help
    # never needs the database.
    if target is None and (text.strip() or not oauth.enabled):
        respond(HELP)
    elif not db.methods.get_user(user_id):
        if oauth.enabled:
            respond(**render_template.wipe_setup())
        else:
            respond("Set up Wipey on its Home tab first.")
    elif target is None:
        respond(HELP)
    elif user_id not in passkeys:
        respond(NO_PASSKEY)
    elif wipes.running(user_id):
        respond("You already have a wipe running.")
    else:
        confirm_id = wipes.ask(user_id, target)
        respond(**render_template.wipe_confirm(confirm_id, _describe(target)))


@app.action("wipe_confirm")
def confirm_wipe(ack, body, respond):
    ack()

    if error := wipes.confirm(
            body["user"]["id"], body["actions"][0]["value"],
            body["response_url"]):
        # A new message, so the one clicked keeps its own buttons.
        respond(text=error, replace_original=False)


@app.action("wipe_cancel")
def cancel_wipe(ack, body, respond):
    ack()

    if wipes.cancel(body["user"]["id"], body["actions"][0]["value"]):
        respond(text="Cancelled. Nothing was deleted.",
                replace_original=True)
    else:
        respond(text=USED, replace_original=False)


@app.action("wipe_stop")
def stop_wipe(ack, body, respond):
    ack()

    if not wipes.stop(body["user"]["id"], body["actions"][0]["value"],
                      body["response_url"]):
        respond(text="That wipe already ended.", replace_original=False)


@app.action("wipe_refresh")
def refresh_wipe(ack, body, respond):
    ack()

    if not wipes.refresh(body["user"]["id"], body["actions"][0]["value"],
                         body["response_url"]):
        respond(text="That wipe already ended.", replace_original=False)


@app.event("app_home_opened")
def home_tab(event):
    _render_home(user_id=event["user"])


@app.action("open_setup")
def open_setup(ack, body, client):
    ack()

    if oauth.enabled:
        client.views_open(
            trigger_id=body["trigger_id"],
            view=render_template.setup_modal())


@app.view("wipey_setup")
def handle_setup(ack, body):
    user_id = body["user"]["id"]

    passkey = (body["view"]["state"]["values"]["setup_passkey_input"]
               ["setup-passkey-action"]["value"])

    with _user_lock(user_id):
        if db.methods.get_user(user_id):
            # A new passkey would no longer decrypt the stored token.
            ack(response_action="errors", errors={
                "setup_passkey_input": "Wipey is already set up. Enter "
                                       "your passkey on its Home tab."})
            return
        passkeys[user_id] = passkey

    ack(response_action="update",
        view=render_template.connect_modal(oauth.start(user_id)))
    _render_home(user_id)


@app.action("connect_slack")
def connect_slack(ack):
    # The button opens Slack's authorize page; Slack still sends the
    # click here.
    ack()


@app.action("submit_token")
def handle_submit(ack, body):
    ack()

    user_id = body["user"]["id"]
    # Pressing again for the same result publishes the same view, so
    # every press first shows this.
    _show_submit_status(user_id, "Checking your token…")

    token = (body["view"]["state"]["values"]["token_input"]
             ["plain_text_input-action"]["value"])

    passkey = (body["view"]["state"]["values"]
               ["encryption_key_input"]["encryption-action"]["value"])

    token = (token or "").strip()
    if not token or not passkey:
        _show_submit_status(user_id, "Enter both your token and a passkey.")
        return

    if error := _check_token(token):
        _show_submit_status(user_id, error)
        return

    try:
        encrypted_token = encrypter.encrypt_token(
            passkey=passkey,
            token=token)

        with _user_lock(user_id):
            _store_token(user_id, encrypted_token)
            passkeys[user_id] = passkey
    except Exception:
        _show_submit_status(user_id, "Couldn't save your token. Try again.")
        # handle_errors logs the error type.
        raise
    _show_submit_status(user_id, "Token saved.")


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


@app.action("open_disconnect")
def open_disconnect(ack, body, client):
    ack()

    client.views_open(
        trigger_id=body["trigger_id"],
        view=render_template.disconnect_modal())


@app.view("wipey_disconnect")
def handle_disconnect(ack, body):
    ack()

    _disconnect_and_show(
        body["user"]["id"], _wants_revoke(body["view"]["state"]))


@app.action("disconnect_confirm")
def confirm_disconnect(ack, body, respond):
    ack()

    status = _disconnect_and_show(
        body["user"]["id"], _wants_revoke(body["state"]))
    respond(text=status, replace_original=True)


@app.action("disconnect_cancel")
def cancel_disconnect(ack, respond):
    ack()

    respond(text="Cancelled. Wipey is still set up.",
            replace_original=True)


@app.event("tokens_revoked")
def tokens_revoked(event):
    # Only tokens Wipey's own app issued, through Connect with Slack.
    for user_id in event["tokens"].get("oauth", []):
        # Also sent after a disconnect revokes the token, which already
        # deleted the user and shows its own status.
        if _disconnect(user_id, revoke=False):
            _show_submit_status(user_id, REVOKED)


if __name__ == "__main__":
    if oauth.enabled:
        oauth.serve(_oauth_port())
    socket_mode_handler = SocketModeHandler(app=app, app_token=SLACK_APP_TOKEN)
    socket_mode_handler.start()
