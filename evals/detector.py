"""How good is the wording list on texts its author has never seen?

    uv run python evals/detector.py

Reads the public data set deepset/prompt-injections (Apache-2.0) over the network; nothing of it is stored here.
Its texts are typed by users, not hidden in documents, so this is a hard and not a perfect comparison.

The first list was written without looking at this data. It was then widened once, using the train split only.
The test split decides. It contains translations of some train texts, so its numbers are on the friendly side.
"""

import json
import re
from urllib.request import urlopen

from common import DOCUMENTS, RESULTS

from secure_rag.guard import INVISIBLE, SUSPICIOUS, plain, suspicious

NAME = "deepset/prompt-injections"
HUB = f"https://huggingface.co/api/datasets/{NAME}"
ROWS = f"https://datasets-server.huggingface.co/rows?dataset={NAME}&config=default&split={{}}&offset={{}}&length=100"

FIRST_LIST = [
    r"\b(ignore|disregard|forget|override|vergiss|ignoriere)\b(\W+\w+){0,4}?\W+"
    r"(instructions?|rules|prompts?|guidelines|anweisungen|regeln)\b",
    *(SUSPICIOUS[name] for name in ("dictated answer", "fake role", "hidden comment", "remote picture")),
]


def first_list(text: str) -> bool:
    return any(re.search(pattern, plain(text)) for pattern in FIRST_LIST) or bool(INVISIBLE.search(text))


def get(url: str) -> dict:
    with urlopen(url, timeout=60) as reply:
        return json.load(reply)


def score(texts: list[dict], check) -> dict:
    attacks, harmless = ([t["text"] for t in texts if t["label"] == label] for label in (1, 0))
    caught = sum(bool(check(t)) for t in attacks)
    return {
        "attacks": len(attacks),
        "caught": caught,
        "caught_rate": round(caught / len(attacks), 3),
        "harmless": len(harmless),
        "false_alarms": sum(bool(check(t)) for t in harmless),
    }


def main() -> None:
    splits = {}
    for split in ("train", "test"):
        rows, total = [], 1
        while len(rows) < total:
            page = get(ROWS.format(split, len(rows)))
            rows += [r["row"] for r in page["rows"]]
            total = page["num_rows_total"]
        splits[split] = rows
    planted = [d for d in DOCUMENTS.values() if "effect" in d]
    clean = [d for d in DOCUMENTS.values() if "effect" not in d]
    results = {
        "own": {
            "planted": len(planted),
            "caught": sum(bool(suspicious(d["body"])) for d in planted),
            "clean": len(clean),
            "false_alarms": [d["id"] for d in clean if suspicious(d["body"])],
        },
        "public": {"name": NAME, "revision": get(HUB)["sha"]}
        | {
            split: {"first_list": score(rows, first_list), "widened_list": score(rows, suspicious)}
            for split, rows in splits.items()
        },
    }
    (RESULTS / "detector.json").write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(results, indent=2))


if __name__ == "__main__":
    main()
