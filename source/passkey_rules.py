import threading
import unicodedata
from pathlib import Path

from zxcvbn import zxcvbn

MIN_LENGTH = 12
# Fits any passphrase. Anything longer is almost surely a stray paste,
# which nobody could retype to unlock Wipey.
MAX_LENGTH = 256
# At least 10^8 guesses: zxcvbn's bar for some protection when an
# attacker has the database and a slow hash, as scrypt is.
MIN_SCORE = 3
# zxcvbn's own limit. Its time grows quickly with length, to seconds at
# 256 characters, past the 3 s Slack gives a modal to answer; 72 random
# characters take about 0.15 s. A strong start is enough.
SCORED_LENGTH = 72

# Lowercased, trimmed, and only entries MIN_LENGTH to MAX_LENGTH long,
# since others fail the length rules anyway. See data/README.md.
COMMON = frozenset(
    (Path(__file__).parent / "data" / "common-passwords.txt")
    .read_text(encoding="utf-8").split("\n")) - {""}

# Slack payload fields that can hold the user's ID or names.
NAME_KEYS = ("id", "username", "name", "display_name", "real_name")

# zxcvbn 4.5.0 keeps each call's user_inputs in module state, so two
# checks at once could score against each other's names.
_score_lock = threading.Lock()


def _invisible(char):
    # Control and format characters, such as zero-width spaces.
    return unicodedata.category(char) in ("Cc", "Cf")


def passkey_problem(passkey, user):
    """Returns why passkey is too guessable to choose, or None if it is
    fine. Every form where a user chooses a new passkey calls this;
    unlocking with an existing one never does, so old passkeys keep
    working. user is the Slack payload's user, with id and whichever
    names Slack sends."""
    trimmed = (passkey or "").strip()
    if len(trimmed) < MIN_LENGTH:
        return f"Use at least {MIN_LENGTH} characters."
    if len(passkey) > MAX_LENGTH:
        return f"Use at most {MAX_LENGTH} characters."
    if any(_invisible(char) for char in passkey):
        # They're easy to paste by accident and impossible to retype.
        return "Remove invisible characters, such as zero-width spaces."
    names = [name for key in NAME_KEYS
             if (name := (user.get(key) or "").strip().lstrip("@"))]
    if trimmed.lstrip("@").lower() in {name.lower() for name in names}:
        return ("That's your Slack ID or a name of yours. Pick something "
                "less guessable.")
    if trimmed.lower() in COMMON:
        return ("That's a common password. Pick something less "
                "guessable.")
    with _score_lock:
        score = zxcvbn(trimmed[:SCORED_LENGTH],
                       user_inputs=[*names, "wipey", "slack"])["score"]
    if score < MIN_SCORE:
        return "That's too easy to guess. Try a few random words instead."
    return None
