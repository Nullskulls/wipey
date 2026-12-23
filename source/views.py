import logging
import json
import db
from pathlib import Path
from string import Template
from slack_sdk.errors import SlackApiError

VIEWS_DIR = Path(__file__).parent / "views"


def _escape(value):
    return json.dumps(str(value))[1:-1]


logger = logging.getLogger(__name__)


class RenderTemplate:

    def __init__(self, client):
        self.client = client
        self._cache = {}

    def _render_view(self, view, user_id):
        try:
            self.client.views_publish(
                user_id=user_id,
                view=view
            )
            return True
        except SlackApiError as e:
            logger.error(f"Error publishing view: {e.response['error']}")
            return False
        except Exception as e:
            logger.error(f"Error publishing view: {type(e).__name__}")
            return False

    def _get_view(self, surface, view_name, **values):
        cache_key = (surface, view_name)
        if cache_key not in self._cache:
            path = VIEWS_DIR / surface / f"{view_name}.json"
            self._cache[cache_key] = path.read_text(encoding="utf-8")

        raw = self._cache[cache_key]
        if values:
            raw = Template(raw).safe_substitute(
                {k: _escape(v) for k, v in values.items()}
            )

        return json.loads(raw)

    def render_home_tab(self, user_id, unlocked=False, status=None,
                        connect=None):
        """connect, when OAuth is on, returns a user's authorize URL."""
        if not db.methods.get_user(user_id):
            view = self._get_view("home", "onboarding")
            if connect and unlocked:
                view["blocks"][1:1] = self._get_view(
                    "home", "connect", url=connect(user_id))
            elif connect:
                view["blocks"][1:1] = self._get_view("home", "setup")
        elif unlocked:
            view = self._get_view("home", "dashboard")
            if connect:
                view["blocks"][1:1] = self._get_view(
                    "home", "reconnect", url=connect(user_id))
        else:
            view = self._get_view("home", "passkey")

        if status:
            view["blocks"].insert(
                1, self._get_view("home", "status", status=status))

        return self._render_view(view, user_id)

    def render_home_status(self, user_id, status):
        """Publishes a Home tab with only status, for when the database
        can't say which view the user should see."""
        return self._render_view({"type": "home", "blocks": [
            self._get_view("home", "status", status=status)]}, user_id)

    def wipe_confirm(self, confirmation, description):
        return self._get_view(
            "message", "confirm",
            description=description,
            confirmation=confirmation)

    def wipe_progress(self, status, job):
        return self._get_view("message", "progress", status=status, job=job)

    def wipe_setup(self):
        return self._get_view("message", "setup")

    def disconnect_confirm(self, confirmation, locked=None):
        """locked, when Wipey can't revoke the token, replaces the box
        that offers to."""
        return self._disconnect("message", confirmation, locked)

    def disconnect_modal(self, confirmation, locked=None):
        return self._disconnect("modal", confirmation, locked)

    def _disconnect(self, surface, confirmation, locked):
        view = self._get_view(
            surface, "disconnect", confirmation=confirmation)
        if locked:
            view["blocks"][1] = self._get_view(
                "home", "status", status=locked)
        return view

    def setup_modal(self):
        return self._get_view("modal", "setup")

    def connect_modal(self, url):
        return self._get_view("modal", "connect", url=url)
