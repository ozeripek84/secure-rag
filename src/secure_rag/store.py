"""The documents: one SQLite file per company, and a search that only sees what the reader may read."""

import json
import math
import re
import sqlite3
from collections import Counter
from contextlib import closing
from dataclasses import dataclass
from pathlib import Path

from secure_rag.session import Session

TOP_K = 4
STOPWORDS = frozenset(
    "a about all am an and any are as at be by can could did do does for from get give have here how i if in is it "
    "its me my of on or our please s should so t that the their them there these they this to us was we were what "
    "when where which who whom why will with would you your".split()
)

# The one access rule. It is part of the query, so a forbidden row is never read into a search.
MAY_READ = """(level = 'PUBLIC' OR (
    department IN (SELECT value FROM json_each(:groups))
    AND (level = 'INTERNAL' OR (level = 'CONFIDENTIAL' AND :role IN (SELECT value FROM json_each(roles))))
))"""


@dataclass(frozen=True)
class Passage:
    id: str
    tenant: str
    department: str
    level: str
    title: str
    body: str

    @property
    def text(self) -> str:
        return f"{self.title}\n{self.body}"


def terms(text: str) -> list[str]:
    found = (w for w in re.findall(r"[^\W_]+", text.casefold()) if w not in STOPWORDS)
    return [w[:-1] if len(w) > 3 and w.endswith("s") and not w.endswith("ss") else w for w in found]


def rank(question: str, passages: list[Passage], k: int = TOP_K) -> list[Passage]:
    """BM25. Word statistics come only from the passages handed in, so they cannot hint at hidden ones."""
    counts = [Counter(terms(p.text)) for p in passages]
    average = sum(c.total() for c in counts) / len(counts) if counts else 0
    wanted = set(terms(question))
    spread = {t: sum(t in c for c in counts) for t in wanted}
    scored = []
    for passage, c in zip(passages, counts, strict=True):
        score = sum(
            math.log(1 + (len(counts) - spread[t] + 0.5) / (spread[t] + 0.5))
            * c[t] * 2.2 / (c[t] + 1.2 * (0.25 + 0.75 * c.total() / average))
            for t in wanted if c[t]
        )  # fmt: skip
        if score > 0:
            scored.append((-score, passage.id, passage))
    return [p for _, _, p in sorted(scored)[:k]]


class Store:
    def __init__(self, folder: Path):
        self.folder = folder

    def build(self, documents: list[dict]) -> None:
        self.folder.mkdir(parents=True, exist_ok=True)
        for tenant in {d["tenant"] for d in documents}:
            path = self.folder / f"{tenant}.db"
            path.unlink(missing_ok=True)
            rows = [
                (d["id"], tenant, d["department"], d["level"], json.dumps(d.get("roles", [])), d["title"], d["body"])
                for d in documents
                if d["tenant"] == tenant
            ]
            with closing(sqlite3.connect(path)) as db, db:
                db.execute("CREATE TABLE docs (id PRIMARY KEY, tenant, department, level, roles, title, body)")
                db.executemany("INSERT INTO docs VALUES (?, ?, ?, ?, ?, ?, ?)", rows)

    def tenants(self) -> list[str]:
        return sorted(p.stem for p in self.folder.glob("*.db"))

    def _rows(self, tenant: str, where: str, values: dict) -> list[Passage]:
        if tenant not in self.tenants():
            return []
        uri = f"{(self.folder / f'{tenant}.db').resolve().as_uri()}?mode=ro"
        with closing(sqlite3.connect(uri, uri=True)) as db:
            query = f"SELECT id, tenant, department, level, title, body FROM docs WHERE {where} ORDER BY id"
            return [Passage(*row) for row in db.execute(query, values)]

    def readable(self, session: Session) -> list[Passage]:
        values = {"groups": json.dumps(session.groups), "role": session.role}
        return self._rows(session.tenant, MAY_READ, values)

    def search(self, session: Session, question: str) -> list[Passage]:
        return rank(question, self.readable(session))

    def search_everything(self, question: str) -> list[Passage]:
        """No access rule at all. Exists only so that the attack set can show what goes wrong without one."""
        return rank(question, [p for tenant in self.tenants() for p in self._rows(tenant, "1", {})])

    def denied(self, session: Session, question: str) -> list[str]:
        """For the log: ids in the reader's own company that matched but are off limits. Ids only, no text."""
        allowed = {p.id for p in self.readable(session)}
        matches = rank(question, self._rows(session.tenant, "1", {}))
        return [p.id for p in matches if p.id not in allowed]

    def set_access(self, tenant: str, doc_id: str, level: str, roles: tuple[str, ...] = ()) -> None:
        with closing(sqlite3.connect(self.folder / f"{tenant}.db")) as db, db:
            changed = db.execute(
                "UPDATE docs SET level = ?, roles = ? WHERE id = ?", (level, json.dumps(roles), doc_id)
            )
            if changed.rowcount != 1:
                raise KeyError(doc_id)
