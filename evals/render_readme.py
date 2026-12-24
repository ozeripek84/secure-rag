"""README.md = README.template.md + numbers from evals/results/*.json. No number is typed by hand.

{{attacks.all.attacks.succeeded}} is replaced by the value at that path; `|pct` prints a share as 7%.
`--check` fails when README.md does not match the result files.
"""

import json
import re
import sys

from common import EVALS, RESULTS

TEMPLATE, README = EVALS / "README.template.md", EVALS.parent / "README.md"


def render(template: str, results: dict) -> str:
    def value(match: re.Match) -> str:
        path, _, style = match[1].partition("|")
        found = results
        for key in path.split("."):
            found = found[key]
        return f"{found:.0%}" if style == "pct" else str(found)

    return re.sub(r"\{\{(.+?)\}\}", value, template)


def main() -> None:
    results = {p.stem: json.loads(p.read_text(encoding="utf-8")) for p in RESULTS.glob("*.json")}
    text = render(TEMPLATE.read_text(encoding="utf-8"), results)
    if "--check" in sys.argv:
        if README.read_text(encoding="utf-8") != text:
            sys.exit("README.md does not match the results: run `uv run python evals/render_readme.py`")
        print("README.md matches the result files")
        return
    README.write_text(text, encoding="utf-8")
    print(f"wrote {README.name}")


if __name__ == "__main__":
    main()
