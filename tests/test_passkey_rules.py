import random
import string
import threading
import time
from types import SimpleNamespace
from urllib.parse import parse_qs
from urllib.parse import urlencode
from urllib.parse import urlparse

import pytest
from zxcvbn import matching

import oauth
import passkey_rules
from conftest import PASSKEY
from conftest import TOKEN
from conftest import USER
from conftest import _blocks
from conftest import _enter_passkey
from conftest import _sign_up
from conftest import _texts
from conftest import db
from conftest import main
from passkey_rules import STILL_CHECKING
from passkey_rules import passkey_problem

SHORT = "Use at least 12 characters."
LONG = "Use at most 256 characters."
COMMON = "That's a common password. Pick something less guessable."
OWN_NAME = ("That's made from your Slack ID or username. Pick something "
            "less guessable.")
GUESSABLE = "That's too easy to guess. Try four random words instead."
BLANK = ("Use only ordinary spaces. Remove other spaces, line breaks, and "
         "invisible characters.")
HINT = "Use at least 12 characters. Four random words work well."
# A random passkey at the cap, the same on every run.
AT_CAP = "".join(random.Random(0).choices(
    string.ascii_letters + string.digits, k=256))
# Slack sends only these fields in a payload's user.
SLACK_USER = {"id": USER, "username": "jordan.mcallister",
              "name": "jmcallister.design", "team_id": "T1"}
# The reviewer's slowest case: 2 s to score in full.
CRAFTED = ("4a@b8c(d{e[f<g3hpassword6i9j!k1l|m7n0o$p5q+r%s2t4u@v8w(x{y[z<"
           "a3b6c9d!e1f")


@pytest.mark.parametrize("passkey, problem", [
    ("kettle-river-marble-lamp", None),
    ("kettle-rive", SHORT),
    # Padding doesn't count toward the length.
    ("  kettle-rive  ", SHORT),
    ("", SHORT),
    (None, SHORT),
    (AT_CAP, None),
    (AT_CAP + "x", LONG),
    # The cap counts the passkey as typed, padding included.
    (AT_CAP + " ", LONG),
    # From the bundled list, which holds them lowercased.
    ("password1234", COMMON),
    ("  PassWord1234 ", COMMON),
    ("iloveyouforever", COMMON),
    ("jordan.mcallister", OWN_NAME),
    (" JORDAN.McAllister ", OWN_NAME),
    ("JMcAllister.Design", OWN_NAME),
    ("@jordan.mcallister", OWN_NAME),
    # Name parts in any order, with any separator or none.
    ("jordanmcallister", OWN_NAME),
    ("McAllister.Jordan", OWN_NAME),
    ("design jordan mcallister", OWN_NAME),
    ("ucmd-jordan-ucmd", OWN_NAME),
    # Separators alone are no name.
    ("-" * 12, GUESSABLE),
    # Common words with padding, substitutions, or repeats, which the
    # list of long passwords alone missed.
    ("password123456", GUESSABLE),
    ("letmein12345", GUESSABLE),
    ("P@ssw0rd1234", GUESSABLE),
    ("wipeywipeywipey", GUESSABLE),
    ("qwertyuiop-zxcv", GUESSABLE),
    ("abcdefghijklmnopq", GUESSABLE),
    # Score 3, which MIN_SCORE 4 refuses.
    ("Admin@123456", GUESSABLE),
    ("qwerty@2026!", GUESSABLE),
    ("Passkey@2026", GUESSABLE),
    ("wipey@2026!!", GUESSABLE),
    ("mypasskey123", GUESSABLE),
    ("Summer2026!!", GUESSABLE),
    ("password    1234", GUESSABLE),
    ("correct horse", GUESSABLE),
    # The user's names and Wipey's, with padding; zxcvbn alone rates
    # each 4.
    ("jordan.mcallister99", GUESSABLE),
    ("wipeypasskey!!", GUESSABLE),
    ("slackpasskey!!", GUESSABLE),
    # A leaked password zxcvbn alone rates strong.
    ("woodernships", COMMON),
    ("correct horse battery staple", None),
    ("piovpvnimgro", None),
    ("mN42Pb87yBhpDW_0wQ2ZUQ", None),
    # 6 characters, though 12 once lowercased.
    ("\u0130" * 6, SHORT),
    ("kettle-river\u200b-lamp", BLANK),
    ("kettle\u00a0river marble lamp", BLANK),
    ("kettle\u3164river marble lamp", BLANK),
    ("kettle river\nmarble lamp", BLANK),
    ("kettle\triver marble lamp", BLANK),
    # Joiners that scripts and emoji sequences need.
    ("\u0645\u06cc\u200c\u062e\u0648\u0627\u0647\u0645 kettle river",
     None),
    ("family \U0001f468\u200d\U0001f469\u200d\U0001f467 marble lamp",
     None),
    # Only a strong start is scored: the first 32 characters...
    (AT_CAP[:32] + "a" * 100, None),
    ("a" * 32 + AT_CAP[:100], GUESSABLE),
    # ...before a 13th distinct look-alike symbol, here the $.
    ("aaaa0123456789@!$mCtFGdaRnmZyRyH", GUESSABLE),
])
def test_rules(passkey, problem):
    assert passkey_problem(passkey, SLACK_USER) == problem


ZERROUKI = {"id": "U0123ABCD", "username": "oussama.zerrouki",
            "name": "oussama.zerrouki", "team_id": "T1"}


@pytest.mark.parametrize("passkey, problem", [
    ("oussamazerrouki", OWN_NAME),
    ("zerrouki.oussama", OWN_NAME),
    ("zerrouki2026", GUESSABLE),
    ("Zerrouki123!", GUESSABLE),
    # Rated 4 unless zxcvbn knows the joined form.
    ("oussamazerrouki.2026!", GUESSABLE),
])
def test_variants_of_the_handle_are_refused(passkey, problem):
    assert passkey_problem(passkey, ZERROUKI) == problem


@pytest.mark.parametrize("passkey, problem", [
    # Weak passkeys typed again until the scored start looked strong.
    ("Mohamed1995Mohamed1995Mohamed1995", GUESSABLE),
    ("Summer2026!!Summer2026!!Summer2026!!", GUESSABLE),
    ("Summer2026!! Summer2026!! Summer2026!!", GUESSABLE),
    ("Admin@123456-Admin@123456-Admin@123456", GUESSABLE),
    ("Admin@123456Admin@123456Admin@123456x", GUESSABLE),
    # A strong passkey stays strong when repeated.
    ("marble kettle river lamp marble kettle river lamp", None),
])
def test_repeats_are_scored_once(passkey, problem):
    assert passkey_problem(passkey, SLACK_USER) == problem


def test_slack_id_is_refused_when_long_enough():
    # Enterprise Grid user IDs start with W and can reach 12 characters.
    assert passkey_problem(
        "w0123456789ab", {"id": "W0123456789AB"}) == OWN_NAME


def test_names_are_matched_without_padding_or_an_at_sign():
    assert passkey_problem("oussamazerrouki", {
        "id": USER, "username": " @oussama.zerrouki "}) == OWN_NAME


def test_missing_username_and_name_are_ignored():
    assert passkey_problem(
        "kettle-river-marble-lamp", {"id": USER, "username": None}) is None


def test_the_slowest_known_passkey_is_scored_quickly():
    # About 0.02 s here, and 2 s if scored in full.
    started = time.perf_counter()
    passkey_problem(CRAFTED, SLACK_USER)
    assert time.perf_counter() - started < 1


def _hold_scoring(monkeypatch):
    """Holds the next strength check inside zxcvbn until released."""
    inside = threading.Event()
    release = threading.Event()
    real_omnimatch = matching.omnimatch
    held = []

    def omnimatch(*args, **kwargs):
        if not held:
            held.append(True)
            inside.set()
            assert release.wait(5)
        return real_omnimatch(*args, **kwargs)

    monkeypatch.setattr(matching, "omnimatch", omnimatch)
    return inside, release


def test_a_second_check_by_the_same_user_answers_at_once(monkeypatch):
    inside, release = _hold_scoring(monkeypatch)
    results = []
    first = threading.Thread(target=lambda: results.append(
        passkey_problem("jordan.mcallister99", SLACK_USER)))
    first.start()
    assert inside.wait(5)

    assert passkey_problem(
        "kettle-river-marble-lamp", SLACK_USER) == STILL_CHECKING
    release.set()
    first.join(5)

    assert results == [GUESSABLE]
    assert passkey_problem("kettle-river-marble-lamp", SLACK_USER) is None


def test_a_failed_check_lets_the_next_one_run(monkeypatch):
    def fail(*args, **kwargs):
        raise RuntimeError

    monkeypatch.setattr(passkey_rules, "zxcvbn", fail)
    with pytest.raises(RuntimeError):
        passkey_problem("kettle-river-marble-lamp", SLACK_USER)
    monkeypatch.undo()

    assert passkey_problem("kettle-river-marble-lamp", SLACK_USER) is None


def test_unlock_during_a_check_doesnt_call_the_passkey_weak(
        wipey, monkeypatch):
    # Weak only by its score, so it reaches the check.
    _sign_up_before_rules("Summer2026!!")
    inside, release = _hold_scoring(monkeypatch)
    first = threading.Thread(target=passkey_problem, args=(
        "kettle-river-marble-lamp", {"id": USER}))
    first.start()
    assert inside.wait(5)

    _enter_passkey("Summer2026!!")
    release.set()
    first.join(5)

    assert _status(wipey.views[-1]) == "Unlocked."


def test_checks_at_once_score_against_their_own_names(monkeypatch):
    # zxcvbn keeps the names in module state. Holds the first check
    # inside zxcvbn until the second sets its names, or for a second.
    other_named = threading.Event()
    real_build = matching.build_ranked_dict
    real_omnimatch = matching.omnimatch

    def build(names):
        ranked = real_build(names)
        if "uother" in names:
            other_named.set()
        return ranked

    held = []

    def omnimatch(*args, **kwargs):
        if threading.current_thread().name == "first" and not held:
            held.append(True)
            if other_named.wait(1):
                # Lets the second check store its names.
                time.sleep(0.1)
        return real_omnimatch(*args, **kwargs)

    monkeypatch.setattr(matching, "build_ranked_dict", build)
    monkeypatch.setattr(matching, "omnimatch", omnimatch)
    results = {}
    first = threading.Thread(name="first", target=lambda: results.update(
        first=passkey_problem("jordan.mcallister99", SLACK_USER)))
    second = threading.Thread(target=lambda: results.update(
        second=passkey_problem("kettle-river-marble-lamp", {"id": "UOTHER"})))
    first.start()
    time.sleep(0.1)
    second.start()
    first.join(5)
    second.join(5)

    assert results == {"first": GUESSABLE, "second": None}


def _choose(passkey, user=SLACK_USER):
    """Submits the setup modal; returns what Wipey acked."""
    acks = []
    main.handle_setup(ack=lambda **kwargs: acks.append(kwargs), body={
        "user": user,
        "view": {"state": {"values": {
            "setup_passkey_input": {
                "setup-passkey-action": {"value": passkey}},
        }}},
    })
    return acks[-1]


def _paste(passkey, user=SLACK_USER):
    main.handle_submit(ack=lambda: None, body={
        "user": user,
        "view": {"state": {"values": {
            "token_input": {"plain_text_input-action": {"value": TOKEN}},
            "encryption_key_input": {
                "encryption-action": {"value": passkey}},
        }}},
    })


def _status(view):
    return view["blocks"][1]["text"]["text"]


@pytest.mark.parametrize("passkey, problem", [
    ("short", SHORT), ("password1234", COMMON),
    ("jordan.mcallister", OWN_NAME)])
def test_setup_shows_the_problem_on_the_passkey_input(
        wipey, passkey, problem):
    ack = _choose(passkey)

    assert ack == {"response_action": "errors",
                   "errors": {"setup_passkey_input": problem}}
    assert main.passkeys == {}
    assert main.oauth._states == {}
    assert wipey.views == []


def test_setup_errors_name_a_block_in_the_modal():
    assert "setup_passkey_input" in _blocks(main.render_template.setup_modal())


def test_choosing_another_passkey_keeps_the_first_if_weak(wipey):
    _choose(PASSKEY)
    home = wipey.views[-1]
    another = next(
        element for block in home["blocks"] if block["type"] == "actions"
        for element in block["elements"]
        if element["text"]["text"] == "Choose another passkey")
    opened = []
    main.open_setup(
        ack=lambda: None,
        client=SimpleNamespace(views_open=lambda **kw: opened.append(kw)),
        body={"user": {"id": USER}, "trigger_id": "T1",
              "actions": [another]})

    assert opened[0]["view"]["callback_id"] == "wipey_setup"
    assert _choose("short")["errors"] == {"setup_passkey_input": SHORT}
    assert main.passkeys == {USER: PASSKEY}


def _count_auth_tests(slack):
    calls = []
    real = slack.auth_test

    def auth_test():
        calls.append(1)
        return real()

    slack.auth_test = auth_test
    return calls


@pytest.mark.parametrize("passkey, problem", [
    ("short", SHORT), ("x" * 257, LONG), ("password1234", COMMON),
    ("jordan.mcallister", OWN_NAME)])
def test_paste_refuses_a_weak_passkey_before_checking_the_token(
        wipey, passkey, problem):
    calls = _count_auth_tests(wipey.slack)

    _paste(passkey)

    assert _status(wipey.views[-1]) == f"*Passkey:* {problem}"
    assert calls == []
    assert db.methods.get_user(USER) is None
    assert main.passkeys == {}


def test_replacing_a_token_refuses_a_weak_new_passkey(wipey):
    _sign_up()
    stored = db.methods.get_user(USER).encrypted_token

    _paste("password1234")

    assert _status(wipey.views[-1]) == f"*Passkey:* {COMMON}"
    assert db.methods.get_user(USER).encrypted_token == stored
    assert main.passkeys == {USER: PASSKEY}


def test_paste_accepts_a_strong_passkey(wipey):
    _paste("kettle-river-marble-lamp")

    assert _status(wipey.views[-1]) == "Token saved."
    assert main.passkeys == {USER: "kettle-river-marble-lamp"}


def _sign_up_before_rules(passkey):
    db.methods.add_user(
        slack_user_id=USER,
        encrypted_token=main.encrypter.encrypt_token(passkey, TOKEN),
        is_admin=False)


@pytest.mark.parametrize("passkey", [
    "hunter2", "password1234", "x" * 300, "wipeywipey2026"])
def test_unlock_accepts_old_weak_passkeys_and_suggests_a_new_one(
        wipey, passkey):
    _sign_up_before_rules(passkey)

    _enter_passkey(passkey)

    assert main.passkeys == {USER: passkey}
    assert _status(wipey.views[-1]) == f"Unlocked. {main.WEAK_PASSKEY}"
    # The note points at a form the unlocked Home tab has.
    assert "*Replace your token*" in _texts(wipey.views[-1])


def test_unlock_with_a_strong_passkey_says_only_unlocked(wipey):
    _sign_up()
    main.passkeys.clear()

    _enter_passkey(PASSKEY)

    assert _status(wipey.views[-1]) == "Unlocked."


def _passkey_input(view, block_id):
    return next(block for block in view["blocks"]
                if block.get("block_id") == block_id)


def test_new_passkey_inputs_carry_the_hint_and_cap(wipey):
    _paste("short")
    onboarding = wipey.views[-1]
    _sign_up()
    dashboard = wipey.views[-1]
    inputs = [
        _passkey_input(main.render_template.setup_modal(),
                       "setup_passkey_input"),
        _passkey_input(onboarding, "encryption_key_input"),
        _passkey_input(dashboard, "encryption_key_input"),
    ]

    for block in inputs:
        assert block["hint"]["text"].startswith(HINT)
        assert block["element"]["max_length"] == 256


def test_unlock_input_has_no_cap(wipey):
    _sign_up()
    main.passkeys.clear()
    main.home_tab({"user": USER})

    block = _passkey_input(wipey.views[-1], "passkey_input")
    assert "max_length" not in block["element"]


PADDED = "  kettle-river-marble-lamp "


def test_setup_keeps_the_passkey_exactly_as_typed(wipey):
    _choose(PADDED)

    assert main.passkeys == {USER: PADDED}


def test_paste_keeps_the_passkey_exactly_as_typed(wipey):
    _paste(PADDED)

    stored = db.methods.get_user(USER).encrypted_token
    assert main.encrypter.decrypt_token(PADDED, stored) == TOKEN
    assert main.passkeys == {USER: PADDED}


def test_unlock_uses_the_passkey_exactly_as_typed(wipey):
    _sign_up_before_rules(" hunter2 ")

    _enter_passkey("hunter2")
    assert _status(wipey.views[-1]) == "Wrong passkey. Try again."
    _enter_passkey(" hunter2 ")
    assert main.passkeys == {USER: " hunter2 "}


def test_connecting_with_slack_still_saves_for_an_old_weak_passkey(
        wipey, monkeypatch):
    _sign_up_before_rules("hunter2")
    _enter_passkey("hunter2")
    url = next(
        element["url"] for block in wipey.views[-1]["blocks"]
        if block["type"] == "actions" for element in block["elements"]
        if element["action_id"] == "connect_slack")
    state = parse_qs(urlparse(url).query)["state"][0]

    class Client:
        def oauth_v2_access(self, **kwargs):
            return {"ok": True, "team": {"id": "T1"}, "authed_user": {
                "id": USER, "access_token": "xoxp-new"}}

    monkeypatch.setattr(oauth, "WebClient", Client)
    assert main.oauth.finish(
        "/slack/oauth_redirect?" + urlencode(
            {"state": state, "code": "c"})) == oauth.CONNECTED

    stored = db.methods.get_user(USER).encrypted_token
    assert main.encrypter.decrypt_token("hunter2", stored) == "xoxp-new"
