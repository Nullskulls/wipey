import re
import threading
import unicodedata
from pathlib import Path

from zxcvbn import matching
from zxcvbn import zxcvbn

MIN_LENGTH = 12
# Fits any passphrase. Anything longer is almost surely a stray paste,
# which nobody could retype to unlock Wipey.
MAX_LENGTH = 256
# At least 10^10 guesses, zxcvbn's top score. A dumped database lets an
# attacker guess offline, and score 3 let through patterns such as
# Summer2026!! that cracking tools try early.
MIN_SCORE = 4
# zxcvbn's time grows steeply with length and with how many distinct
# look-alike symbols, such as @ for a or 1 for l, it has to try:
# crafted 72-character passkeys take about 2 s. It scores at most the
# first 32 characters, stopping before a 13th distinct look-alike
# symbol. That start is at least 12 characters and must reach
# MIN_SCORE on its own. With the repeat-collapsed copy also scored, the
# worst case found is about 0.2 s.
SCORED_LENGTH = 32
SCORED_LOOK_ALIKES = 12
LOOK_ALIKES = frozenset(
    char for chars in matching.L33T_TABLE.values() for char in chars)

# Lowercased, trimmed, and only entries MIN_LENGTH to MAX_LENGTH long,
# since others fail the length rules anyway. See data/README.md.
COMMON = frozenset(
    (Path(__file__).parent / "data" / "common-passwords.txt")
    .read_text(encoding="utf-8").split("\n")) - {""}

# The fields of a Slack payload's user that hold the user's ID or
# names; Slack sends only these and team_id.
NAME_KEYS = ("id", "username", "name")
NOT_NAME_PART = re.compile(r"[\W_]+")
# A chunk of 4 or more characters typed again, with separators or not.
# Scoring only the start would miss Summer2026!! typed three times, so
# a copy with each repeat collapsed to one is scored too.
REPEATS = re.compile(r"(.{4,}?)(?:[\W_]*\1)+")

# The joiners some scripts and emoji sequences need. Every other
# control or format character is invisible, as are these fillers.
JOINERS = {"\u200c", "\u200d"}
FILLERS = {"\u115f", "\u1160", "\u3164", "\uffa0"}

STILL_CHECKING = ("Wipey is still checking your last passkey. Try again "
                  "in a moment.")

# zxcvbn 4.5.0 keeps each call's user_inputs in module state, so two
# checks at once could score against each other's names.
_score_lock = threading.Lock()
# Slack user IDs with a strength check running, so repeated presses
# get an answer at once instead of queuing for _score_lock.
_checking = set()
_checking_lock = threading.Lock()


def _blank(char):
    """True for characters that show as blank but aren't the ordinary
    space: other spaces, line breaks, and invisible characters."""
    if char == " " or char in JOINERS:
        return False
    return (char.isspace() or char in FILLERS
            or unicodedata.category(char) in ("Cc", "Cf"))


def _name_parts(user):
    # Splitting at separators also drops padding and an @.
    names = [name for key in NAME_KEYS
             if (name := (user.get(key) or "").lower())]
    parts = {part for name in names
             for part in NOT_NAME_PART.split(name) if part}
    joined = {NOT_NAME_PART.sub("", name) for name in names}
    return names, parts | joined


def _only_name_parts(passkey, parts):
    """True when passkey, without separators, is name parts end to end,
    in any order, such as zerrouki.oussama."""
    letters = NOT_NAME_PART.sub("", passkey.lower())
    # ends[i]: letters[:i] splits into name parts.
    ends = [True] + [False] * len(letters)
    for i in range(1, len(letters) + 1):
        ends[i] = any(ends[i - len(part)] and letters.endswith(part, 0, i)
                      for part in parts if len(part) <= i)
    return bool(letters) and ends[-1]


def _scored(passkey):
    seen = set()
    for i, char in enumerate(passkey[:SCORED_LENGTH]):
        if char in LOOK_ALIKES and char not in seen:
            if len(seen) == SCORED_LOOK_ALIKES:
                return passkey[:i]
            seen.add(char)
    return passkey[:SCORED_LENGTH]


def passkey_problem(passkey, user):
    """Returns why passkey is too guessable to choose, or None if it is
    fine. Every form where a user chooses a new passkey calls this;
    unlocking with an existing one only uses it for a suggestion, so
    old passkeys keep working. user is the Slack payload's user."""
    trimmed = (passkey or "").strip()
    if len(trimmed) < MIN_LENGTH:
        return f"Use at least {MIN_LENGTH} characters."
    if len(passkey) > MAX_LENGTH:
        return f"Use at most {MAX_LENGTH} characters."
    if any(_blank(char) for char in passkey):
        # Easy to paste by accident and impossible to retype.
        return ("Use only ordinary spaces. Remove other spaces, line "
                "breaks, and invisible characters.")
    names, parts = _name_parts(user)
    if _only_name_parts(trimmed, parts):
        return ("That's made from your Slack ID or username. Pick "
                "something less guessable.")
    if trimmed.lower() in COMMON:
        return ("That's a common password. Pick something less "
                "guessable.")
    with _checking_lock:
        if user["id"] in _checking:
            return STILL_CHECKING
        _checking.add(user["id"])
    try:
        with _score_lock:
            score = min(
                zxcvbn(_scored(text), user_inputs=[
                    *names, *parts, "wipey", "slack"])["score"]
                for text in {trimmed, REPEATS.sub(r"\1", trimmed)})
    finally:
        with _checking_lock:
            _checking.discard(user["id"])
    if score < MIN_SCORE:
        return "That's too easy to guess. Try four random words instead."
    return None
