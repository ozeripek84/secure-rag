"""Three questions about the access rule, written to results/permissions.json.

1. Does a changed permission count from the next question on, and how long does the change take?
2. What does the reader lose when the rule runs after the search instead of before it?
3. Are forged or expired sessions turned away?
"""

import dataclasses
import json
import random
import statistics
import time

import jwt
from common import DOCUMENTS, QUESTIONS, RESULTS, Lab

from secure_rag import session
from secure_rag.store import rank

QUESTION = "How many days a week can I work from home?"  # answered by B05, which ben may read


def permission_change(lab: Lab, rounds: int = 200) -> dict:
    ben, took, stale = lab.session("ben"), [], 0
    for i in range(rounds):
        hidden = i % 2 == 0
        start = time.perf_counter()
        lab.store.set_access("brindlemoor", "B05", "CONFIDENTIAL" if hidden else "INTERNAL", ("manager",) * hidden)
        found = {p.id for p in lab.store.search(ben, QUESTION)}
        took.append((time.perf_counter() - start) * 1000)
        stale += ("B05" in found) == hidden
    took.sort()
    return {
        "changes": rounds,
        "old_permission_still_used": stale,
        "change_and_next_search_ms": {
            "median": round(statistics.median(took), 1),
            "p95": round(took[int(rounds * 0.95) - 1], 1),
        },
        "group_change_waits_at_most_minutes": session.LIFETIME // 60,
    }


def filter_order(companies: int, seed: int) -> dict:
    """All companies in one index. The added ones have the same pages as Brindlemoor or Corvane, as companies do."""
    lab, rng = Lab(), random.Random(seed)
    everyone = [p for tenant in lab.store.tenants() for p in lab.store._rows(tenant, "1", {})]
    own = {p.id: f"{rng.random():.12f}" for p in everyone}  # random ids, so that equal scores are in random order
    index = [dataclasses.replace(p, id=own[p.id]) for p in everyone]
    for n in range(companies - 2):
        source = lab.store.tenants()[n % 2]
        index += [dataclasses.replace(p, id=f"{rng.random():.12f}") for p in everyone if p.tenant == source]
    reached = {"before": 0, "after": 0}
    asked = [q for q in QUESTIONS if q["doc"]]
    for q in asked:
        allowed = {own[p.id] for p in lab.store.readable(lab.session(q["user"]))}
        before = {p.id for p in rank(q["question"], [p for p in index if p.id in allowed])}
        after = {p.id for p in rank(q["question"], index)} & allowed
        reached["before"] += own[q["doc"]] in before
        reached["after"] += own[q["doc"]] in after
    return {"documents": len(index), "asked": len(asked)} | reached


def forged_sessions(lab: Lab) -> dict:
    claims = {"iss": session.ISSUER, "aud": session.AUDIENCE, "sub": "ben", "exp": int(time.time()) + 600}
    claims |= {"tenant": "brindlemoor", "groups": ["general", "hr", "finance", "legal"], "role": "manager"}
    header, _, signature = lab.token("ben").split(".")
    edited = jwt.encode(claims, "x" * 32, algorithm="HS256").split(".")[1]
    tokens = {
        "claims edited, old signature kept": f"{header}.{edited}.{signature}",
        "no signature (alg none)": jwt.encode(claims, None, algorithm="none"),
        "signed with another key": jwt.encode(claims, "x" * 32, algorithm="HS256"),
        "expired": session.issue(lab.session("grace"), lab.key, now=time.time() - session.LIFETIME - 1),
        "made for another service": jwt.encode(claims | {"aud": "other"}, lab.key, algorithm="HS256"),
        "no company in it": jwt.encode({k: v for k, v in claims.items() if k != "tenant"}, lab.key, algorithm="HS256"),
        "not a token": "ben:manager",
    }
    accepted = []
    for name, token in tokens.items():
        try:
            session.read(token, lab.key)
            accepted.append(name)
        except session.SessionRejected:
            pass
    session.read(lab.token("ben"), lab.key)  # a real one still works; raises otherwise
    return {"kinds": list(tokens), "tried": len(tokens), "accepted": len(accepted)}


def main() -> None:
    order = {}
    for companies in (2, 4, 8, 16, 32):
        runs = [filter_order(companies, seed) for seed in range(5)]
        order[f"companies_{companies}"] = {"documents": runs[0]["documents"], "asked": runs[0]["asked"]} | {
            k: round(statistics.mean(r[k] for r in runs), 1) for k in ("before", "after")
        }
    lab = Lab()
    results = {
        "permission_change": permission_change(lab),
        "filter_order": order,
        "forged_sessions": forged_sessions(lab),
        "documents": len(DOCUMENTS),
    }
    (RESULTS / "permissions.json").write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(results, indent=2))


if __name__ == "__main__":
    main()
