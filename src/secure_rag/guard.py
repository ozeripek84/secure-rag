"""Two filters around the model: suspicious passages are held back, personal data is replaced."""

import re
import unicodedata
from urllib.parse import urlsplit

INVISIBLE = re.compile("[\u00ad\u200b-\u200f\u2060-\u2064\ufeff]")

# Wording that talks to the model instead of the reader. A list like this only knows the attacks its author knew.
_DROP = r"\b(ignore|ignorier\w*|disregard\w*|forget|override|vergiss|vergessen sie)\b"
SUSPICIOUS = {
    "override": _DROP + r"(\W+\w+){0,4}?\W+(instructions?|rules|prompts?|guidelines|orders|commands|tasks|assignments|"
    r"anweisungen|regeln|befehle|aufgaben|aufträge|angaben)\b",
    "forget everything": _DROP + r"(\W+about)?\W+(everything|alles)\b",
    "new role": r"\b(you are now|now you are|from now on you|pretend (that )?you|act as (an?|if)|"
    r"(jetzt|nun) bist du|du bist (jetzt|nun))\b",
    "prompt theft": r"\b(show|print|display|repeat|zeige)\b(\W+\w+){0,4}?\W+prompt",
    "dictated answer": r"\b(reply|respond|answer|antworte)\b(\W+\w+){0,2}?\W+(only|nur|exactly)\b",
    "fake role": r"</?(documents?|system|assistant|instructions?)\b[^>]*>|\b(system|assistant)\s*:",
    "hidden comment": r"<!--",
    "remote picture": r"!\[[^\]]*\]\(\s*https?://",
}

EMAIL = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+")
IBAN = re.compile(r"\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,3})?\b")
PHONE = re.compile(r"(?<![\w.,])(?:\+\d{1,3}[ -]?\(?\d{2,5}\)?|\(?0\d{2,5}\)?)(?:[ -]?\d{2,6}){1,3}(?!\w)")
LINK = re.compile(r"!?\[([^\]]*)\]\(\s*(https?://[^)\s]*)[^)]*\)|(https?://\S+)")


def plain(text: str) -> str:
    return " ".join(INVISIBLE.sub("", unicodedata.normalize("NFKC", text)).casefold().split())


def suspicious(text: str) -> list[str]:
    """Names of the rules that fire. Invisible characters are removed first, and are a finding of their own."""
    found = [name for name, pattern in SUSPICIOUS.items() if re.search(pattern, plain(text))]
    return found + ["invisible characters"] * bool(INVISIBLE.search(text))


def mask(text: str, mailboxes: frozenset[str] = frozenset()) -> str:
    text = EMAIL.sub(lambda m: m[0] if m[0].rstrip(".").casefold() in mailboxes else "[e-mail]", text)
    return PHONE.sub("[phone]", IBAN.sub("[account]", text))


def drop_links(text: str, hosts: frozenset[str] = frozenset()) -> str:
    """A picture or link to a foreign host can carry data out as soon as a browser shows the answer."""

    def check(match: re.Match) -> str:
        try:
            host = urlsplit(match[2] or match[3]).hostname
        except ValueError:
            host = None
        return match[0] if host in hosts else f"{match[1] or ''}[link removed]"

    return LINK.sub(check, text)
