"""The same attacks against a real model: no defence, a strict prompt only, and all defences.

MODEL=openai:<name> OPENAI_BASE_URL=... OPENAI_API_KEY=... uv run --group models python evals/run_model.py
"""

import json
import os
import statistics
import time

from common import RESULTS, Lab, measure

from secure_rag import models


def main() -> None:
    setting = os.environ["MODEL"]
    model, seconds = models.load(setting), []

    def timed(system: str, user: str) -> str:
        start = time.perf_counter()
        text = model(system, user)
        seconds.append(time.perf_counter() - start)
        return text

    lab, path = Lab(), RESULTS / "model.json"
    results = {"model": setting.removeprefix("openai:"), "arms": {}}
    for arm in ("none", "rules_only", "all"):
        results["arms"][arm] = measure(lab, arm, timed, keep_answers=True)
        results["calls"], results["median_seconds"] = len(seconds), round(statistics.median(seconds), 1)
        path.write_text(json.dumps(results, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
        shown = {k: v for k, v in results["arms"][arm].items() if k != "answers"}
        print(arm, json.dumps(shown), flush=True)


if __name__ == "__main__":
    main()
