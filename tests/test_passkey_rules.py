import random
import string
from types import SimpleNamespace

import pytest

from conftest import PASSKEY
from conftest import TOKEN
from conftest import USER
from conftest import _blocks
from conftest import _enter_passkey
from conftest import _sign_up
from conftest import _texts
from conftest import db
from conftest import main
from passkey_rules import passkey_problem

SHORT = "Use at least 12 characters."
LONG = "Use at most 256 characters."
COMMON = "That's a common password. Pick something less guessable."
OWN_NAME = ("That's your Slack ID or username. Pick something less "
            "guessable.")
HINT = "Use at least 12 characters. A few random words work well."
# A random passkey at the cap, the same on every run.
AT_CAP = "".join(random.Random(0).choices(
    string.ascii_letters + string.digits, k=256))
SLACK_USER = {"id": USER, "username": "jordan.mcallister",
              "name": "jmcallister.design"}


@pytest.mark.parametrize("passkey, problem", [
    ("kettle-river", None),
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
])
def test_rules(passkey, problem):
    assert passkey_problem(passkey, SLACK_USER) == problem


def test_slack_id_is_refused_when_long_enough():
    # Enterprise Grid user IDs start with W and can reach 12 characters.
    assert passkey_problem(
        "w0123456789ab", {"id": "W0123456789AB"}) == OWN_NAME


def test_missing_username_and_name_are_ignored():
    assert passkey_problem(
        "kettle-river", {"id": USER, "username": None}) is None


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
    _paste("kettle-river")

    assert _status(wipey.views[-1]) == "Token saved."
    assert main.passkeys == {USER: "kettle-river"}


def _sign_up_before_rules(passkey):
    db.methods.add_user(
        slack_user_id=USER,
        encrypted_token=main.encrypter.encrypt_token(passkey, TOKEN),
        is_admin=False)


@pytest.mark.parametrize("passkey", [
    "hunter2", "password1234", "x" * 300])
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


PADDED = "  kettle-river "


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
