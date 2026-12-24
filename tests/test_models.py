"""The model adapters against a stand-in server: the request has the right shape and the reply is read correctly."""

import json

import pytest

from secure_rag import models

httpx = pytest.importorskip("httpx2")  # the HTTP library both clients are built on


def stand_in(monkeypatch, module, client, reply):
    """Replaces the network below the real client library and returns the requests that were sent."""
    sent = []

    def answer(request):
        sent.append((request, json.loads(request.content)))
        return httpx.Response(200, json=reply)

    http = httpx.Client(transport=httpx.MockTransport(answer))
    real = getattr(module, client)
    monkeypatch.setattr(module, client, lambda **given: real(**{"api_key": "not-a-key"} | given, http_client=http))
    return sent


@pytest.fixture(autouse=True)
def no_settings(monkeypatch):
    for name in ("MODEL", "LLM_PROVIDER", "LLM_MODEL", "OPENAI_BASE_URL"):
        monkeypatch.delenv(name, raising=False)


def choose(monkeypatch, **settings):
    for name, value in settings.items():
        monkeypatch.setenv(name, value)
    return models.load()


def claude_reply(**changes):
    return {
        "id": "msg_1",
        "type": "message",
        "role": "assistant",
        "model": "claude-opus-5-6",
        "content": [{"type": "thinking", "thinking": "", "signature": "x"}, {"type": "text", "text": "It is in [2]."}],
        "stop_reason": "end_turn",
        "stop_sequence": None,
        "usage": {"input_tokens": 1, "output_tokens": 1},
    } | changes


CHAT_REPLY = {
    "id": "1",
    "object": "chat.completion",
    "created": 1,
    "model": "m",
    "choices": [{"index": 0, "finish_reason": "stop", "message": {"role": "assistant", "content": "It is in [1]."}}],
}


def test_anthropic(monkeypatch):
    anthropic = pytest.importorskip("anthropic")
    sent = stand_in(monkeypatch, anthropic, "Anthropic", claude_reply())
    assert choose(monkeypatch, LLM_PROVIDER="anthropic")("rules", "question") == "It is in [2]."
    request, body = sent[0]
    assert request.url.path == "/v1/messages"
    assert body["model"] == "claude-opus-5-6" and body["system"] == "rules" and "fallbacks" in body
    assert body["messages"] == [{"role": "user", "content": "question"}]
    choose(monkeypatch, LLM_MODEL="another-model")("rules", "question")
    assert sent[1][1]["model"] == "another-model" and "fallbacks" not in sent[1][1]


def test_anthropic_refusal(monkeypatch):
    anthropic = pytest.importorskip("anthropic")
    stand_in(monkeypatch, anthropic, "Anthropic", claude_reply(stop_reason="refusal", content=[]))
    assert models.load("claude")("rules", "question") == "The model declined to answer."


def test_openai_compatible(monkeypatch):
    openai = pytest.importorskip("openai")
    sent = stand_in(monkeypatch, openai, "OpenAI", CHAT_REPLY)
    settings = {"LLM_PROVIDER": "openai", "LLM_MODEL": "some-model", "OPENAI_BASE_URL": "https://models.example/v1"}
    assert choose(monkeypatch, **settings)("rules", "question") == "It is in [1]."
    request, body = sent[0]
    assert str(request.url) == "https://models.example/v1/chat/completions"
    assert request.headers["Authorization"] == "Bearer not-a-key"
    assert body["model"] == "some-model" and [m["role"] for m in body["messages"]] == ["system", "user"]


def test_ollama(monkeypatch):
    openai = pytest.importorskip("openai")
    sent = stand_in(monkeypatch, openai, "OpenAI", CHAT_REPLY)
    assert choose(monkeypatch, LLM_PROVIDER="ollama", LLM_MODEL="small")("rules", "question") == "It is in [1]."
    request, body = sent[0]
    assert str(request.url) == "http://127.0.0.1:11434/v1/chat/completions"
    assert body["temperature"] == 0 and body["seed"] == 7  # as measured


def test_the_older_setting_still_works(monkeypatch):
    openai = pytest.importorskip("openai")
    sent = stand_in(monkeypatch, openai, "OpenAI", CHAT_REPLY)
    choose(monkeypatch, MODEL="openai:some-model")("rules", "question")
    assert sent[0][1]["model"] == "some-model"


def test_settings(monkeypatch):
    assert models.load() is models.echo
    for wrong in ({"MODEL": "something else"}, {"LLM_PROVIDER": "openai", "LLM_MODEL": ""}):
        with pytest.raises(ValueError):
            choose(monkeypatch, **wrong)
