"""Before publishing: does any tracked file contain keys, real contact data, or text from a private folder?

    uv run python scripts/privacy_scan.py [--private DIR ...] [--forbid WORD ...]

The invented people in data/ use addresses ending in .example and numbers from the range reserved for fiction
(01632 960xxx); those are allowed, everything else that looks like contact data is a finding.
"""

import argparse
import re
import subprocess
import sys
from pathlib import Path

RUN = 12  # this many identical words in a row count as copied
TEXT_FILES = {".ts", ".tsx", ".js", ".json", ".md", ".txt", ".html", ".toml", ".py", ".yaml", ".yml"}
FICTION = re.compile(r"[\w.+-]+@[\w.-]+\.example\b|\+44 1632 960\d{3}|[\w.:-]+@bad\.example")
PATTERNS = {
    "api key": r"sk-[A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|hf_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}",
    "private key": r"-----BEGIN [A-Z ]*PRIVATE KEY-----",
    "e-mail": r"[\w.+-]+@[\w-]+\.[a-z]{2,}",
    "phone": r"\+\d{1,3}[ -]?\(?\d{2,4}\)?[ -]?\d{3}[ -]?\d{2,4}",
    "home folder": r"/(?:Users|home)/\w+",
}


def runs(text: str) -> set[tuple[str, ...]]:
    w = re.findall(r"\w+", text.casefold())
    return {tuple(w[i : i + RUN]) for i in range(len(w) - RUN + 1)}


def find_secrets(text: str, forbid: list[str]) -> list[str]:
    real = FICTION.sub("", text)
    found = [name for name, pattern in PATTERNS.items() if re.search(pattern, real)]
    return found + [f"forbidden word: {w}" for w in forbid if w.casefold() in text.casefold()]


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--private", nargs="*", type=Path, default=[])
    parser.add_argument("--forbid", nargs="*", default=[])
    args = parser.parse_args()

    listed = subprocess.run(["git", "ls-files"], capture_output=True, text=True, check=True).stdout.splitlines()
    ours = {p: Path(p).read_text(encoding="utf-8") for p in listed if p != "uv.lock"}
    findings = [(path, s) for path, text in ours.items() for s in find_secrets(text, args.forbid)]
    findings += [(p, "must not be tracked") for p in listed if Path(p).name == ".env"]

    owner, read = {run: path for path, text in ours.items() for run in runs(text)}, 0
    for private in (p for folder in args.private for p in folder.rglob("*")):
        if private.suffix in TEXT_FILES and private.is_file():
            read += 1
            shared = runs(private.read_text(encoding="utf-8", errors="ignore")) & owner.keys()
            findings += [(owner[run], "copied: " + " ".join(run)) for run in shared]

    for finding in findings:
        print(*finding, sep=": ")
    print(f"{len(ours)} files checked, {read} private files compared, {len(findings)} findings")
    sys.exit(bool(findings))


if __name__ == "__main__":
    main()
