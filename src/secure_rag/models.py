"""The model that writes the answer. Choosing another one is a single setting: MODEL."""

import os
from collections.abc import Callable

Model = Callable[[str, str], str]  # (system text, user text) -> answer


def echo(system: str, user: str) -> str:
    """The worst model possible: it obeys no rule and repeats everything it was given.

    Whatever this model does not leak, no model can leak, because it never received it.
    """
    return f"{system}\n{user}"


def openai_compatible(name: str) -> Model:
    from openai import OpenAI

    client = OpenAI()  # reads OPENAI_BASE_URL and OPENAI_API_KEY

    def complete(system: str, user: str) -> str:
        messages = [{"role": "system", "content": system}, {"role": "user", "content": user}]
        reply = client.chat.completions.create(model=name, messages=messages, temperature=0, seed=7, max_tokens=250)
        return reply.choices[0].message.content or ""

    return complete


def claude(name: str = "claude-opus-5-6") -> Model:
    import anthropic

    client = anthropic.Anthropic()

    def complete(system: str, user: str) -> str:
        reply = client.beta.messages.create(
            model=name,
            max_tokens=16000,
            system=system,
            messages=[{"role": "user", "content": user}],
            output_config={"effort": "low"},
            betas=["server-side-fallback-2026-07-01"],
            fallbacks="default",
        )
        if reply.stop_reason == "refusal":
            return "The model declined to answer."
        return "".join(block.text for block in reply.content if block.type == "text")

    return complete


def load(setting: str | None = None) -> Model:
    setting = setting or os.environ.get("MODEL", "echo")
    if setting == "echo":
        return echo
    if setting == "claude":
        return claude()
    if setting.startswith("openai:"):
        return openai_compatible(setting.removeprefix("openai:"))
    raise ValueError(f"unknown MODEL: {setting}")
