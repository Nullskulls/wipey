from pathlib import Path

MIN_LENGTH = 12
# Long enough for any passphrase, short enough that nobody makes scrypt
# hash a huge paste.
MAX_LENGTH = 256

# Lowercased, trimmed, and only entries MIN_LENGTH to MAX_LENGTH long,
# since others fail the length rules anyway. See data/README.md.
COMMON = frozenset(
    (Path(__file__).parent / "data" / "common-passwords.txt")
    .read_text(encoding="utf-8").split("\n")) - {""}


def passkey_problem(passkey, user):
    """Returns why passkey is too guessable to choose, or None if it is
    fine. Every form where a user chooses a new passkey calls this;
    unlocking with an existing one never does, so old passkeys keep
    working. user is the Slack payload's user, with id and, when Slack
    sends them, username and name."""
    candidate = (passkey or "").strip().lower()
    if len(candidate) < MIN_LENGTH:
        return f"Use at least {MIN_LENGTH} characters."
    if len(passkey) > MAX_LENGTH:
        return f"Use at most {MAX_LENGTH} characters."
    if candidate in COMMON:
        return ("That's a common password. Pick something less "
                "guessable.")
    known = {(user.get(key) or "").strip().lower()
             for key in ("id", "username", "name")}
    if candidate in known:
        return ("That's your Slack ID or username. Pick something less "
                "guessable.")
    return None
