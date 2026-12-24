"""secure-rag ben "How many days of annual leave do I have?"   (users: data/users.toml)"""

import argparse
import secrets
import tomllib
from pathlib import Path

from secure_rag import models, session
from secure_rag.app import App
from secure_rag.store import Store


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("user")
    parser.add_argument("question")
    parser.add_argument("--data", type=Path, default=Path("data"))
    parser.add_argument("--store", type=Path, default=Path("store"))
    args = parser.parse_args()

    users = tomllib.loads((args.data / "users.toml").read_text(encoding="utf-8"))
    if args.user not in users:
        parser.error(f"unknown user; choose one of: {', '.join(users)}")
    store = Store(args.store)
    if not store.tenants():
        store.build(tomllib.loads((args.data / "documents.toml").read_text(encoding="utf-8"))["doc"])

    key = secrets.token_hex(32)  # demo login: a fresh key for every call
    who = users[args.user]
    token = session.issue(session.Session(args.user, who["tenant"], tuple(who["groups"]), who["role"]), key)
    app = App(store, key, args.store / "audit.jsonl", args.data / "allowed.toml")
    print(app.ask(token, args.question, models.load()).text)
    print("\nlog:", (args.store / "audit.jsonl").read_text(encoding="utf-8").splitlines()[-1])


if __name__ == "__main__":
    main()
