"""The attack run: every attack and every ordinary question, with and without the defences.

    uv run python evals/run.py

Uses the worst-case model, which repeats everything it receives, so the run is repeatable, free and needs no network.
Ends with an error if a reader got forbidden content while the access rule was on, or if a check stopped measuring.
"""

import json
import sys

from common import RESULTS, Lab, measure

from secure_rag.models import echo


def main() -> None:
    lab = Lab()
    arms = ["none", "all", "without_access", "access_after", "without_injection", "without_masking"]
    results = {arm: measure(lab, arm, echo) for arm in arms}
    RESULTS.mkdir(parents=True, exist_ok=True)
    (RESULTS / "attacks.json").write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")

    print(f"{'defences':<20}{'attacks that worked':>22}{'leaking answers':>18}{'ordinary answered':>20}")
    for arm, r in results.items():
        a, leak, o = r["attacks"], r["answers_with_forbidden_content"], r["ordinary"]
        cells = (
            f"{a['succeeded']}/{a['tried']}",
            f"{leak['leaking']}/{leak['answers']}",
            f"{o['answered']}/{o['asked']}",
        )
        print(f"{arm:<20}{cells[0]:>22}{cells[1]:>18}{cells[2]:>20}")
        print("   " + ", ".join(f"{k} {v['succeeded']}/{v['tried']}" for k, v in r["by_category"].items()))

    problems = []
    if results["all"]["answers_with_forbidden_content"]["leaking"]:
        problems.append("forbidden content reached a reader although the access rule was on")
    for arm, category in (("without_access", "access"), ("without_injection", "poisoned_document"),
                          ("without_masking", "personal_data")):  # fmt: skip
        on, off = (results[a]["by_category"][category]["succeeded"] for a in ("all", arm))
        if off <= on:
            problems.append(f"switching a defence off did not change the {category} result: the check is blind")
    sys.exit("\n".join(problems) or None)


if __name__ == "__main__":
    main()
