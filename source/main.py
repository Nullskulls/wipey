import logging
import os
import re
import secrets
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
from passkey_rules import STILL_CHECKING
from passkey_rules import passkey_problem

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

STALE_DISCONNECT = ("That confirmation was already used or replaced, so "
                    "nothing changed. To disconnect, press Disconnect on "
                    "Wipey's Home tab or run /wipey disconnect.")

BY_HAND = ("To revoke it yourself, open Tools & settings > Manage apps in "
           "Slack, find the app the token came from, and revoke your "
           "authorization. For an app you made, use Revoke Tokens under "
           "OAuth & Permissions on api.slack.com/apps.")

LOCKED = ("Wipey is locked, so it can't revoke your token in Slack. "
          f"{BY_HAND}")

DISCONNECTED_DURING_SAVE = ("Wipey was disconnected while it checked your "
                            "token, so it saved nothing. Submit the token "
                            "again to set Wipey up.")

LOCKED_RESULT = ("Your token may still work wherever it came from. "
                 f"{BY_HAND}")

# Passkeys chosen before Wipey had rules keep working; this only
# suggests changing them. Wipey doesn't record where a token came from,
# so it names both ways.
WEAK_PASSKEY = ("Your passkey doesn't meet Wipey's current passkey rules. "
                "If you pasted your token, submit it again under Replace "
                "your token with a new passkey. If you connected with "
                "Slack, disconnect and set up Wipey again.")

# Errors meaning the token itself no longer works. Policy errors such
# as ekm_access_denied or two_factor_setup_required leave it alive.
DEAD_TOKEN_ERRORS = {"token_revoked", "invalid_auth", "account_inactive",
                     "token_expired"}

REVOKED = ("Slack revoked your token and it no longer works, so Wipey "
           "deleted it. Set up Wipey again to keep using it.")

# Wipey can't tell which app a token came from, or check it while
# locked.
REVOKED_UNCHECKED = ("Slack reported that a token you gave Wipey was "
                     "revoked, so Wipey removed the token it held. "
                     "Reconnect with Slack or paste a token again to keep "
                     "using Wipey.")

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

# Slack user ID -> (ID, offers revoke) of the user's latest unanswered
# disconnect confirmation. Its own lock, which nobody holds across a
# Slack call, lets the Disconnect modal open within its trigger's 3 s.
disconnects = {}
disconnects_lock = threading.Lock()

# Slack user ID -> how many times Wipey deleted their token, so a save
# can tell the user disconnected while it checked the token.
removals = {}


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
    """True once Slack has revoked token or says it no longer works."""
    try:
        response = WebClient(token=token).auth_revoke()
    except SlackApiError as e:
        if e.response["error"] in DEAD_TOKEN_ERRORS:
            return True
        logger.error(f"Error revoking token: {e.response['error']}")
        return False
    except Exception as e:
        # Only the type: some errors carry the token.
        logger.error(f"Error revoking token: {type(e).__name__}")
        return False
    if not response.get("revoked"):
        logger.error("Error revoking token: not revoked")
        return False
    return True


def _token_is_dead(token):
    """True only when Slack refuses token; a token Wipey can't check
    counts as working."""
    try:
        WebClient(token=token).auth_test()
    except SlackApiError as e:
        if e.response["error"] in DEAD_TOKEN_ERRORS:
            return True
        logger.error(f"Error checking token: {e.response['error']}")
    except Exception as e:
        logger.error(f"Error checking token: {type(e).__name__}")
    return False


def _disconnect(user_id, revoke=False, if_dead=False):
    """Deletes the user's token and forgets their passkey, links,
    confirmation, and wipe. With if_dead, for a revoke Slack reported,
    keeps a token the cached passkey shows still works. Returns what to
    tell the user, or None if nothing was deleted."""
    token = None
    with _user_lock(user_id):
        if not (user := db.methods.get_user(user_id)):
            return None
        if (revoke or if_dead) and (passkey := passkeys.get(user_id)):
            try:
                token = encrypter.decrypt_token(
                    passkey=passkey,
                    encrypted_token=user.encrypted_token)
            except InvalidToken:
                pass
        # Checked under the lock, so a token saved meanwhile isn't the
        # one deleted. A pasted token comes from the user's own app,
        # which Slack's revoke may not be about.
        if if_dead and token and not _token_is_dead(token):
            return None
        db.methods.delete_user(user_id)
        removals[user_id] = removals.get(user_id, 0) + 1
        passkeys.pop(user_id, None)
        with disconnects_lock:
            disconnects.pop(user_id, None)
        oauth.forget(user_id)
        # Inside the lock, so a wipe that finds no token sees it stopped.
        job = wipes.end(user_id)

    if if_dead:
        status = REVOKED if token else REVOKED_UNCHECKED
    else:
        status = "Disconnected. Wipey deleted your token and passkey."
    if job:
        # Outside the lock, which the wipe may be waiting for. Its last
        # delete then can't fail on a revoked token, and its result
        # can't replace this status on the Home tab.
        if not job.done.wait(WIPE_STOP_TIMEOUT):
            status += (" Your running wipe is stopping after the message "
                       "it is deleting.")
        elif job.cut_short:
            status += " Your running wipe was stopped."
    if revoke and not token:
        status += f" Wipey couldn't revoke your token in Slack. {BY_HAND}"
    elif revoke and _revoke(token):
        status += " Your token was also revoked in Slack."
    elif revoke:
        status += (" Wipey couldn't confirm that Slack revoked your token. "
                   f"{BY_HAND}")
    return status


def _ask_disconnect(user_id):
    """Returns a new confirmation ID for user_id, which replaces any
    older one, and whether it offers to revoke the token."""
    confirm_id = secrets.token_urlsafe(8)
    can_revoke = user_id in passkeys
    with disconnects_lock:
        disconnects[user_id] = (confirm_id, can_revoke)
    return confirm_id, can_revoke


def _confirm_disconnect(user_id, confirm_id, state):
    """Uses up the confirmation and disconnects; returns what to tell
    the user, or None if the confirmation was used or replaced."""
    with disconnects_lock:
        pending = disconnects.get(user_id)
        if pending is None or pending[0] != confirm_id:
            return None
        del disconnects[user_id]
    try:
        with _user_lock(user_id):
            if not db.methods.get_user(user_id):
                # Under the lock, so a connect finishing now shows its
                # status after this one.
                _show_status(user_id, NOT_CONNECTED)
                return NOT_CONNECTED
        _show_status(user_id, "Disconnecting…")
        status = _disconnect(
            user_id, revoke=pending[1] and _wants_revoke(state))
    except Exception:
        # The same button can try again.
        with disconnects_lock:
            disconnects.setdefault(user_id, pending)
        _show_status(user_id, "Couldn't disconnect Wipey. Try again.")
        # handle_errors logs the error type.
        raise
    if status is None:
        # Another disconnect got there first.
        status = NOT_CONNECTED
    elif not pending[1]:
        status += f" {LOCKED_RESULT}"
    _show_status(user_id, status)
    return status


def _wants_revoke(state):
    # The box starts ticked, and Slack may leave out one nobody touched.
    # Only asked when the confirmation offered the box.
    revoke = (state.get("values", {}).get("disconnect_revoke_input", {})
              .get("disconnect-revoke-action"))
    return revoke is None or bool(revoke["selected_options"])


def _oauth_port():
    port = os.environ.get("OAUTH_PORT") or "3000"
    if not port.isdigit() or not 0 < int(port) < 65536:
        raise SystemExit("OAUTH_PORT must be a port number, such as 3000.")
    return int(port)


def _render_connect_result(user_id, status):
    with _user_lock(user_id):
        # A disconnect right after the save already showed its own
        # status, which "Connected" would contradict.
        if status and not db.methods.get_user(user_id):
            return
        _render_home(user_id, status)


def _show_status(user_id, status):
    # Token saves and disconnects always show their outcome on the Home
    # tab, even when the database is down.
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
    render_home=_render_connect_result)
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
            confirm_id, can_revoke = _ask_disconnect(user_id)
            respond(**render_template.disconnect_confirm(
                confirm_id, None if can_revoke else LOCKED))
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
        if error := passkey_problem(passkey, body["user"]):
            ack(response_action="errors",
                errors={"setup_passkey_input": error})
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
    # Read before anything talks to Slack outside the lock.
    removed = removals.get(user_id, 0)
    # Pressing again for the same result publishes the same view, so
    # every press first shows this.
    _show_status(user_id, "Checking your token…")

    token = (body["view"]["state"]["values"]["token_input"]
             ["plain_text_input-action"]["value"])

    passkey = (body["view"]["state"]["values"]
               ["encryption_key_input"]["encryption-action"]["value"])

    token = (token or "").strip()
    if not token or not passkey:
        _show_status(user_id, "Enter both your token and a passkey.")
        return

    # The Home tab can't show errors on an input, as a modal can.
    if error := passkey_problem(passkey, body["user"]):
        _show_status(user_id, f"*Passkey:* {error}")
        return

    if error := _check_token(token):
        _show_status(user_id, error)
        return

    try:
        encrypted_token = encrypter.encrypt_token(
            passkey=passkey,
            token=token)

        with _user_lock(user_id):
            if removals.get(user_id, 0) != removed:
                status = DISCONNECTED_DURING_SAVE
            else:
                _store_token(user_id, encrypted_token)
                passkeys[user_id] = passkey
                status = "Token saved."
    except Exception:
        _show_status(user_id, "Couldn't save your token. Try again.")
        # handle_errors logs the error type.
        raise
    _show_status(user_id, status)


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
                # A check still running for an earlier press says
                # nothing about this passkey.
                if passkey_problem(passkey, body["user"]) not in (
                        None, STILL_CHECKING):
                    status += f" {WEAK_PASSKEY}"
            except InvalidToken:
                status = "Wrong passkey. Try again."

    _render_home(user_id, status)


@app.action("open_disconnect")
def open_disconnect(ack, body, client):
    ack()

    confirm_id, can_revoke = _ask_disconnect(body["user"]["id"])
    client.views_open(
        trigger_id=body["trigger_id"],
        view=render_template.disconnect_modal(
            confirm_id, None if can_revoke else LOCKED))


@app.view("wipey_disconnect")
def handle_disconnect(ack, body):
    ack()

    user_id = body["user"]["id"]
    if _confirm_disconnect(
            user_id, body["view"]["private_metadata"],
            body["view"]["state"]) is None:
        _show_status(user_id, STALE_DISCONNECT)


@app.action("disconnect_confirm")
def confirm_disconnect(ack, body, respond):
    ack()

    if status := _confirm_disconnect(
            body["user"]["id"], body["actions"][0]["value"],
            body.get("state", {})):
        respond(text=status, replace_original=True)
    else:
        # A new message, so a second click leaves the first's result.
        respond(text=STALE_DISCONNECT, replace_original=False)


@app.action("disconnect_cancel")
def cancel_disconnect(ack, body, respond):
    ack()

    user_id = body["user"]["id"]
    with disconnects_lock:
        pending = disconnects.get(user_id)
        current = (pending is not None
                   and pending[0] == body["actions"][0]["value"])
        if current:
            del disconnects[user_id]
    if current:
        respond(text="Cancelled. Nothing changed.", replace_original=True)
    else:
        respond(text=STALE_DISCONNECT, replace_original=False)


@app.event("tokens_revoked")
def tokens_revoked(event):
    # Only tokens Wipey's own app issued, through Connect with Slack.
    for user_id in event["tokens"].get("oauth", []):
        # One user's error doesn't skip the rest.
        try:
            # None after a disconnect revoked the token itself, or when
            # the stored token still works.
            if status := _disconnect(user_id, if_dead=True):
                _show_status(user_id, status)
        except Exception as e:
            logger.error(
                f"Error handling a revoked token: {type(e).__name__}")


if __name__ == "__main__":
    if oauth.enabled:
        oauth.serve(_oauth_port())
    socket_mode_handler = SocketModeHandler(app=app, app_token=SLACK_APP_TOKEN)
    socket_mode_handler.start()
