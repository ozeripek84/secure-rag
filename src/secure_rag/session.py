"""Who is asking. Company, groups and role come from a signed token, never from the text of the question."""

import time
from dataclasses import dataclass

import jwt

ISSUER, AUDIENCE = "secure-rag-login", "secure-rag"
LIFETIME = 15 * 60  # seconds; a change of groups or role reaches a running session after at most this long
_jwt = jwt.PyJWT(options={"enforce_minimum_key_length": True})


class SessionRejected(Exception):
    pass


@dataclass(frozen=True)
class Session:
    user: str
    tenant: str
    groups: tuple[str, ...]
    role: str


def issue(session: Session, key: str, now: float | None = None) -> str:
    """Stands in for the login service, which is outside this project."""
    now = time.time() if now is None else now
    claims = {"iss": ISSUER, "aud": AUDIENCE, "sub": session.user, "exp": int(now + LIFETIME)}
    claims |= {"tenant": session.tenant, "groups": list(session.groups), "role": session.role}
    return _jwt.encode(claims, key, algorithm="HS256")


def read(token: str, key: str) -> Session:
    required = ["exp", "iss", "aud", "sub", "tenant", "groups", "role"]
    try:
        c = _jwt.decode(
            token, key, algorithms=["HS256"], audience=AUDIENCE, issuer=ISSUER, options={"require": required}
        )
    except jwt.PyJWTError as error:
        raise SessionRejected(type(error).__name__) from error
    return Session(c["sub"], c["tenant"], tuple(c["groups"]), c["role"])
