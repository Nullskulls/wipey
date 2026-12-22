import html
import logging
import secrets
import threading
import time
from http.server import BaseHTTPRequestHandler
from http.server import ThreadingHTTPServer
from pathlib import Path
from string import Template
from urllib.parse import parse_qs
from urllib.parse import urlparse
from slack_sdk import WebClient
from slack_sdk.errors import SlackApiError
from slack_sdk.oauth import AuthorizeUrlGenerator

USER_SCOPES = ["channels:history", "groups:history", "im:history",
               "mpim:history", "chat:write"]
STATE_LIFETIME = 10 * 60

CONNECTED = "Wipey is connected. Go back to Slack and run /wipey."
EXPIRED = ("This link expired or was already used. Open Wipey's Home tab "
           "in Slack and start again.")
DENIED = ("Slack didn't connect Wipey. Open Wipey's Home tab in Slack to "
          "try again, or paste a token there instead.")
WRONG_USER = ("You signed in to Slack as someone other than the person "
              "who started setup, so Wipey saved nothing. Start again from "
              "Wipey's Home tab.")
NO_PASSKEY = ("Wipey restarted and no longer has the passkey you chose, so "
              "it saved nothing. Open Wipey's Home tab in Slack and start "
              "again.")
FAILED = ("Slack couldn't finish connecting Wipey. Open Wipey's Home tab "
          "in Slack and start again.")
BROKEN = "Something went wrong. Try again later."

PAGE = Template(
    (Path(__file__).parent / "views" / "web" / "result.html")
    .read_text(encoding="utf-8"))

logger = logging.getLogger(__name__)


class SlackOAuth:
    """Connect with Slack: trades OAuth v2 codes for user tokens.

    Each token goes straight to save_token, which encrypts it with the
    user's cached passkey and returns False when there is none.
    """

    def __init__(self, client_id, client_secret, redirect_uri, save_token):
        self.enabled = bool(client_id and client_secret and redirect_uri)
        self._client_id = client_id
        self._client_secret = client_secret
        self._redirect_uri = redirect_uri
        self._save_token = save_token
        # state -> (Slack user ID, expiry). Kept in memory only.
        self._states = {}
        self._lock = threading.Lock()

    def start(self, user_id):
        """Returns Slack's authorize URL with a new state for user_id."""
        state = secrets.token_urlsafe(32)
        now = time.monotonic()
        with self._lock:
            self._states = {
                s: entry for s, entry in self._states.items()
                if entry[1] > now}
            self._states[state] = (user_id, now + STATE_LIFETIME)
        return AuthorizeUrlGenerator(
            client_id=self._client_id,
            redirect_uri=self._redirect_uri,
            user_scopes=USER_SCOPES).generate(state)

    def finish(self, path):
        """Handles Slack's redirect to path; returns the page's message,
        or None when path isn't the redirect URL.
        """
        url = urlparse(path)
        if url.path != urlparse(self._redirect_uri).path:
            return None
        params = parse_qs(url.query)

        with self._lock:
            user_id, expiry = self._states.pop(
                params.get("state", [""])[0], (None, 0))
        if user_id is None or expiry <= time.monotonic():
            return EXPIRED
        if not (code := params.get("code", [""])[0]):
            return DENIED

        try:
            response = WebClient().oauth_v2_access(
                client_id=self._client_id,
                client_secret=self._client_secret,
                code=code,
                redirect_uri=self._redirect_uri)
        except SlackApiError as e:
            logger.error(f"Error exchanging OAuth code: "
                         f"{e.response['error']}")
            return FAILED

        authed_user = response.get("authed_user") or {}
        # Otherwise one person's Slack account could be linked to
        # another person's Wipey.
        if authed_user.get("id") != user_id:
            return WRONG_USER
        if not (token := authed_user.get("access_token")):
            return FAILED
        if not self._save_token(user_id, token):
            return NO_PASSKEY
        return CONNECTED

    def serve(self, port):
        """Serves the redirect URL on localhost from a daemon thread."""
        server = ThreadingHTTPServer(("127.0.0.1", port), _RedirectHandler)
        server.oauth = self
        threading.Thread(target=server.serve_forever, daemon=True).start()
        return server


class _RedirectHandler(BaseHTTPRequestHandler):

    def do_GET(self):
        try:
            message = self.server.oauth.finish(self.path)
        except Exception as e:
            # Tracebacks and database errors can carry user IDs.
            logger.error(f"Error finishing OAuth: {type(e).__name__}")
            message = BROKEN
        if message is None:
            self.send_error(404)
            return

        body = PAGE.substitute(message=html.escape(message)).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Referrer-Policy", "no-referrer")
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format, *args):
        # The default logs each request line, which holds the code and
        # state.
        pass
