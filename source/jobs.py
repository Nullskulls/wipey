import logging
import secrets
import threading
import time
from slack_sdk import WebClient
from slack_sdk.errors import SlackApiError
from slack_sdk.webhook import WebhookClient
from handlers import MessageHandler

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

# Slack accepts posts to a response_url for 30 minutes; a minute of
# margin covers a slow post.
RESPONSE_URL_LIFETIME = 29 * 60

logger = logging.getLogger(__name__)


class _WipeJob:
    """One user's wipe, reported in the message that confirmed it."""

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
        # Set once the result is reported.
        self.done = threading.Event()
        # Whether Stop ended the wipe before it deleted everything.
        self.cut_short = False


class WipeJobs:
    """Confirms, runs, and reports each user's wipes, one at a time.

    Slack accepts 5 posts to a response_url within 30 minutes, so a job
    posts 5 times at most: when it starts, when it has found the
    messages, at a third and two thirds done, and when it ends. Stop and
    Refresh clicks bring a fresh response_url, which the job switches to.
    If the result can't be posted there, it goes to the Home tab.

    get_token(user_id) returns the user's Slack token or None,
    render_progress(status, job_id) builds the progress message, and
    render_home(user_id) republishes the user's Home tab.
    """

    def __init__(self, get_token, render_progress, render_home):
        self._get_token = get_token
        self._render_progress = render_progress
        self._render_home = render_home
        self._message_handler = MessageHandler()
        # Slack user ID -> (confirmation ID, target) of the user's latest
        # unanswered /wipey. Confirm and Cancel each use it up.
        self._confirmations = {}
        # Slack user ID -> that user's latest _WipeJob.
        self._jobs = {}
        # Slack user ID -> result of that user's last finished wipe, kept
        # apart from _jobs so a new wipe doesn't hide it from the Home tab.
        self._last_results = {}
        self._lock = threading.Lock()

    def ask(self, user_id, target):
        """Stores target until the user confirms; returns its ID."""
        confirm_id = secrets.token_urlsafe(8)
        with self._lock:
            self._confirmations[user_id] = (confirm_id, target)
        return confirm_id

    def running(self, user_id):
        return ((job := self._jobs.get(user_id)) is not None
                and job.result is None)

    def last_result(self, user_id):
        return self._last_results.get(user_id)

    def confirm(self, user_id, confirm_id, response_url):
        """Starts the confirmed wipe; returns why it didn't, if it didn't.
        """
        with self._lock:
            pending = self._confirmations.get(user_id)
            if pending is None or pending[0] != confirm_id:
                return USED
            if self.running(user_id):
                return "You already have a wipe running."
            del self._confirmations[user_id]
            job = self._jobs[user_id] = _WipeJob(
                confirm_id, user_id, response_url)

        # Off the listener thread, so a long wipe doesn't hold up other
        # users.
        try:
            threading.Thread(
                target=self._run, args=(job, user_id, pending[1]),
                daemon=True).start()
        except Exception as e:
            logger.error(f"Error starting wipe: {type(e).__name__}")
            self._finish(job, "Wipey couldn't start the wipe, so nothing "
                              "was deleted. Run /wipey to try again.")
        return None

    def cancel(self, user_id, confirm_id):
        """Drops the confirmation; False if it was already used."""
        with self._lock:
            pending = self._confirmations.get(user_id)
            if pending is None or pending[0] != confirm_id:
                return False
            del self._confirmations[user_id]
            return True

    def end(self, user_id):
        """Drops the user's confirmation and stops their running wipe,
        which first finishes the message it is deleting. Returns that
        wipe, or None."""
        with self._lock:
            self._confirmations.pop(user_id, None)
            # done, unlike running(), covers a wipe still reporting its
            # result.
            job = self._jobs.get(user_id)
            if job is None or job.done.is_set():
                return None
        job.stop.set()
        return job

    def stop(self, user_id, job_id, response_url):
        """Stops the job; False if it isn't the user's current job."""
        if not (job := self._own_job(user_id, job_id)):
            return False
        job.stop.set()
        self._report(job, response_url)
        return True

    def refresh(self, user_id, job_id, response_url):
        """Reposts the job's state; False if it isn't the current job."""
        if not (job := self._own_job(user_id, job_id)):
            return False
        self._report(job, response_url)
        return True

    def _own_job(self, user_id, job_id):
        job = self._jobs.get(user_id)
        if job is None or job.id != job_id:
            return None
        return job

    def _run(self, job, user_id, target):
        try:
            result = self._wipe(job, user_id, target)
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
        self._finish(job, result)

    def _wipe(self, job, user_id, target):
        self._report(job)
        if not (token := self._get_token(user_id)):
            # Stopped by a disconnect, which also deleted the token.
            if job.stop.is_set():
                job.cut_short = True
                return "Stopped. Nothing was deleted."
            return NO_PASSKEY

        user_app = WebClient(token=token)
        # The token may belong to someone else, so wipe its owner's
        # messages.
        owner_id = user_app.auth_test()["user_id"]
        timestamps, job.skipped = self._message_handler.fetch_messages(
            user_app, target, owner_id, job.stop)
        if job.stop.is_set():
            job.cut_short = True
            return "Stopped. Nothing was deleted."
        if not timestamps and not job.skipped:
            return "Found none of your messages there."

        job.total = len(timestamps)
        job.milestones = ({job.total // 3, 2 * job.total // 3}
                          - {0, job.total})
        self._report(job)
        self._message_handler.wipe(
            user_app, target["channel"], timestamps, job.stop,
            lambda deleted, failed: self._progress(job, deleted, failed))
        job.cut_short = job.deleted + job.failed < job.total
        return _summary(job)

    def _progress(self, job, deleted, failed):
        job.deleted = deleted
        job.failed = failed
        if deleted + failed in job.milestones:
            self._report(job)

    def _finish(self, job, result):
        self._last_results[job.user_id] = result
        job.result = result
        self._report(job)
        job.done.set()

    def _report(self, job, response_url=None):
        with job.lock:
            if response_url:
                job.response_url = response_url
                job.url_received = time.monotonic()
            final = job.result is not None
            if final:
                message = {"text": job.result}
            else:
                message = self._render_progress(_status(job), job.id)

            delivered = False
            age = time.monotonic() - job.url_received
            if age < RESPONSE_URL_LIFETIME:
                try:
                    resp = WebhookClient(job.response_url).send(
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
                self._render_home(job.user_id)
            except Exception as e:
                logger.error(
                    f"Error showing wipe result: {type(e).__name__}")


def _status(job):
    if job.stop.is_set():
        return "Stopping…"
    if job.total is None:
        return "Finding your messages…"

    status = f"Deleted {job.deleted} of {job.total} messages so far."
    if job.failed:
        status += f" {job.failed} couldn't be deleted."
    return status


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
