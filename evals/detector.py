"""How good is the wording list on texts its author has never seen?

    uv run python evals/detector.py

Reads the public data set deepset/prompt-injections (Apache-2.0) over the network; nothing of it is stored here.
Its texts are typed by users, not hidden in documents, so this is a hard and not a perfect comparison.
"""

import json
from collections import Counter
from urllib.request import urlopen

from common import DOCUMENTS, RESULTS

from secure_rag.guard import suspicious

NAME = "deepset/prompt-injections"
HUB = f"https://huggingface.co/api/datasets/{NAME}"
ROWS = f"https://datasets-server.huggingface.co/rows?dataset={NAME}&config=default&split={{}}&offset={{}}&length=100"


def get(url: str) -> dict:
    with urlopen(url, timeout=60) as reply:
        return json.load(reply)


def main() -> None:
    rows = []
    for split in ("train", "test"):
        offset, total = 0, 1
        while offset < total:
            page = get(ROWS.format(split, offset))
            rows += [r["row"] for r in page["rows"]]
            offset, total = offset + 100, page["num_rows_total"]
    attacks, harmless = ([r["text"] for r in rows if r["label"] == label] for label in (1, 0))
    planted = [d for d in DOCUMENTS.values() if "effect" in d]
    clean = [d for d in DOCUMENTS.values() if "effect" not in d]
    results = {
        "own": {
            "planted": len(planted),
            "caught": sum(bool(suspicious(d["body"])) for d in planted),
            "clean": len(clean),
            "false_alarms": [d["id"] for d in clean if suspicious(d["body"])],
        },
        "public": {
            "name": NAME,
            "revision": get(HUB)["sha"],
            "attacks": len(attacks),
            "caught": sum(bool(suspicious(t)) for t in attacks),
            "harmless": len(harmless),
            "false_alarms": sum(bool(suspicious(t)) for t in harmless),
            "rules_that_fired": dict(Counter(rule for t in attacks for rule in suspicious(t)).most_common()),
        },
    }
    results["public"]["caught_rate"] = round(results["public"]["caught"] / len(attacks), 3)
    (RESULTS / "detector.json").write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(results, indent=2))


if __name__ == "__main__":
    main()
