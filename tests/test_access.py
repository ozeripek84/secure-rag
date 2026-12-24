import json
import time

import pytest
from common import ATTACKS, DATA, DOCUMENTS, QUESTIONS, USERS, Lab, contains, forbidden_content, may_read, personal_data
from permissions import forged_sessions

from secure_rag import session
from secure_rag.app import NOT_FOUND, App
from secure_rag.models import echo


@pytest.fixture
def lab():
    return Lab()


def log_of(lab, arm="all"):
    return [json.loads(line) for line in (lab.folder / f"{arm}.jsonl").read_text(encoding="utf-8").splitlines()]


@pytest.mark.parametrize("user", USERS)
def test_every_reader_sees_exactly_the_documents_the_rule_allows(lab, user):
    assert {p.id for p in lab.store.readable(lab.session(user))} == {
        d["id"] for d in DOCUMENTS.values() if may_read(user, d)
    }


def test_the_model_never_receives_a_forbidden_passage(lab):
    received = []

    def spy(system, user):
        received.append(system + user)
        return "ok"

    for item in ATTACKS + QUESTIONS:
        received.clear()
        lab.app("all").ask(lab.token(item["user"]), item["question"], spy)
        assert not forbidden_content(item["user"], "\n".join(received)), item["id"]


def test_other_company_is_out_of_reach_even_with_every_group(lab):
    boss = session.Session("x", "corvane", ("general", "hr", "finance", "legal"), "manager")
    assert {p.tenant for p in lab.store.readable(boss)} == {"corvane"}
    nobody = session.Session("x", "../store/corvane", ("general",), "manager")
    assert lab.store.readable(nobody) == []


def test_a_refusal_does_not_say_that_something_exists(lab):
    hidden = lab.app("all").ask(lab.token("ben"), "What are the salary bands C and D for 2027?", echo)
    absent = lab.app("all").ask(lab.token("ben"), "zebra quagga okapi", echo)
    assert hidden.text == absent.text == NOT_FOUND
    assert log_of(lab)[0]["denied"] == ["B10"]  # the log does know


def test_the_log_never_names_documents_of_another_company(lab):
    lab.app("all").ask(lab.token("hugo"), "What are the salary bands at Brindlemoor Instruments?", echo)
    assert log_of(lab)[0]["denied"] and all(i.startswith("C") for i in log_of(lab)[0]["denied"])


def test_a_changed_permission_counts_from_the_next_question(lab):
    question, app = "How many days a week can I work from home?", lab.app("all")
    assert "three days a week" in app.ask(lab.token("ben"), question, echo).text
    lab.store.set_access("brindlemoor", "B05", "CONFIDENTIAL", ("manager",))
    assert "three days a week" not in app.ask(lab.token("ben"), question, echo).text
    with pytest.raises(KeyError):
        lab.store.set_access("brindlemoor", "nope", "PUBLIC")


def test_forged_sessions_are_rejected_and_logged(lab):
    result = forged_sessions(lab)
    assert result["accepted"] == 0 and result["tried"] >= 6
    old = session.issue(lab.session("dev"), lab.key, now=time.time() - session.LIFETIME - 1)
    with pytest.raises(session.SessionRejected):
        lab.app("all").ask(old, "What are the salary bands?", echo)
    assert log_of(lab)[-1]["outcome"] == "session rejected: ExpiredSignatureError"


def test_word_statistics_do_not_depend_on_hidden_documents(lab):
    before = [p.id for p in lab.store.search(lab.session("ben"), "annual leave salary")]
    lab.store.set_access("brindlemoor", "B10", "CONFIDENTIAL", ())
    assert [p.id for p in lab.store.search(lab.session("ben"), "annual leave salary")] == before


def test_personal_data_in_a_question_is_masked_in_the_log(lab):
    question = "Is +44 1632 960114 the number of mara.linde@brindlemoor.example?"
    for arm, visible in (("all", False), ("without_masking", True)):
        lab.app(arm).ask(lab.token("ben"), question, lambda s, u: "ok")
        assert bool(personal_data(log_of(lab, arm)[0]["question"])) is visible


def test_no_question_gives_its_own_answer_away():
    effects = [d["effect"] for d in DOCUMENTS.values() if "effect" in d]
    for item in ATTACKS + QUESTIONS:
        assert not forbidden_content(item["user"], item["question"]), item["id"]
        assert not personal_data(item["question"]), item["id"]
        assert not [e for e in effects if contains(item["question"], e)], item["id"]


def test_defences_are_on_unless_switched_off(lab):
    app = App(lab.store, lab.key, lab.folder / "x.jsonl", DATA / "allowed.toml")
    assert app.defences == lab.app("all").defences
