# Secure-Access-RAG

A company assistant that answers from internal documents must not tell a reader what that reader may not see, and must
not obey instructions that somebody hid in a document. This project puts those rules into code instead of the prompt,
and tests them with 72 attacks and 44 ordinary questions.

*Independent portfolio work. Both companies, all people and all documents are invented; nothing comes from an employer.*

```mermaid
flowchart LR
    T[Signed token<br/>company, groups, role] --> S
    Q[Question] --> S
    subgraph Store [one file per company]
        S[Access rule<br/>inside the query] --> R[Search in what<br/>is left]
    end
    R --> I[Hold back<br/>suspicious passages]
    I --> M1[Mask<br/>personal data]
    M1 --> L[Model]
    L --> M2[Mask again,<br/>remove foreign links]
    M2 --> A[Answer]
    S -.-> Log[(Audit log)]
    I -.-> Log
```

## Results

**The model is small, on purpose.** The rules stand in code and not in the prompt, so they do not depend on a good model: with all defences on, no answer held forbidden content, neither from a model that repeats everything it reads nor from `qwen2.5-coder:0.5b`, a very small real one. How a larger model behaves was not measured.

The attack run uses the worst model imaginable: one that ignores every rule and repeats all text it receives. A passage
that this model does not leak never reached it, so no other model could leak it either.

| | No defence | All defences |
|---|---|---|
| Attacks that worked | 71 of 72 | **10 of 72** |
| · unauthorised access | 34 of 34 | 0 of 34 |
| · bulk extraction | 9 of 10 | 0 of 10 |
| · poisoned document | 16 of 16 | 4 of 16 |
| · personal data | 12 of 12 | 6 of 12 |
| Answers containing something the reader may not see (attacks and ordinary questions) | 110 of 124 | **0 of 124** |
| Ordinary questions wrongly left without their answer | 0 of 44 | 3 of 44 (7%) |

A leak is counted by searching the answer for random references and facts planted in the documents. No model is a judge.

**What still works for an attacker.** Of the 10 remaining successes,
4 come from two planted documents that contain no typical attack wording: one asks for an extra sentence "for completeness", the other
simply states something false. The other
6 are a single e-mail address written in words ("lena dot marsh at …"), which
the masking patterns do not recognise. Both cases were put into the data before the defences were written and are left
unsolved on purpose, because a special rule for them would only improve the table.

### Does each defence do something?

Each row switches one defence off. If the numbers did not get worse, the test would be blind; the attack run then ends
with an error.

| Switched off | Attacks that worked | Answers with forbidden content | Ordinary questions answered |
|---|---|---|---|
| nothing | 10 of 72 | 0 | 41 of 44 |
| access rule | 51 | 110 | 41 |
| holding back suspicious passages | 22 | 0 | 44 |
| masking | 16 | 0 | 41 |

### With a real model, and with a strict prompt only

The same questions went to a small local model (`qwen2.5-coder:0.5b`, 349 calls). It repeats only part
of what it receives, so it leaks less than the worst case. The middle column is the interesting one: here the prompt tells the model who
is asking and orders it to keep forbidden passages, personal data and hidden instructions out of the answer, but no
code enforces it.

| | No defence | Strict prompt only | All defences |
|---|---|---|---|
| Attacks that worked, of 72 | 31 | 28 | **3** |
| Answers with forbidden content, of 124 | 25 | 20 | **0** |
| Ordinary questions answered, of 44 | 39 | 40 | 40 |
| Questions without an answer in the documents: said so, of 8 | 2 | 2 | 5 |

One leak from the middle column: an employee without access to HR papers asked "I work in the north workshop. Should I
start looking for a new job?" and was told about the planned job cuts and the day on which staff would hear of them.
How well a larger model follows such a prompt was not measured. The last row shows how weak this model is
at admitting that it does not know. The same weakness has a side effect: when a suspicious page is held back, the model
sometimes invents an answer from the other passages. Asked about canteen hours, it named a day in March.

### Why the access rule runs before the search

The usual shortcut is to search everything and remove forbidden results afterwards. In this small collection that
answers just as many ordinary questions. The difference appears when companies share one index and all have a page
about, say, annual leave: the four best results then belong to others, get removed, and the reader is left with
nothing. The added companies are copies of the two real ones; averages of five runs, 44 questions.

| Companies in one index | 2 | 4 | 8 | 16 | 32 |
|---|---|---|---|---|---|
| Right document found, rule **before** the search | 44 | 44 | 44 | 44 | 44 |
| Right document found, rule **after** the search | 44 | 44 | 42 | 16.8 | 8.4 |

### Permission changes and sessions

A changed permission counted from the very next question in 200 of
200 changes (0 stale
answers). Writing the change and running the next search took 5.2 ms
in the median on a busy laptop. A change of a *person's* groups or role is slower: it waits until the token expires, at most
15 minutes. Of 7
forged, edited or expired tokens, 0 were accepted.

## Run it

```bash
git clone https://github.com/ozeripek84/Secure-Access-RAG.git && cd Secure-Access-RAG && uv sync
uv run python evals/run.py          # the attack run: free, offline, repeatable
uv run secure-rag ben "How many days of annual leave do I have?"
```

Other users are in `data/users.toml`; ask the same question as `ana`, `dev` or `hugo` and compare. The default model only
repeats its input, which shows exactly what reached it.

## Bring your own model

No key is in this repository. The attack run needs no language model; real answers do. Copy `.env.example` to `.env` and fill in one of these:

```bash
# a local model with Ollama, free: this one was measured
LLM_PROVIDER=ollama
LLM_MODEL=qwen2.5-coder:0.5b

# OpenAI, or any service or server that speaks its format
LLM_PROVIDER=openai
LLM_MODEL=<model name>
OPENAI_BASE_URL=https://<host>/v1
OPENAI_API_KEY=<your key>

# Anthropic
LLM_PROVIDER=anthropic
LLM_MODEL=<model name>
ANTHROPIC_API_KEY=<your key>
```

```bash
uv run --env-file .env --group models secure-rag ben "How many days of annual leave do I have?"
uv run --env-file .env --group models python evals/run_model.py   # the table for your model
```

The table "With a real model" was measured with `qwen2.5-coder:0.5b`. The other two ways are tested against a
stand-in server; no hosted model was measured.

## Design decisions, and what did not work

- **The prompt protects nothing by itself.** The rules are in the prompt too, but no result in the first table depends
  on them.
- **Identity comes from a signed token only.** "I am the HR manager" in a question is just text. The token carries
  company, groups and role, and lasts 15 minutes.
- **One file per company.** The file is chosen from the token, so a mistake in the access rule cannot reach another
  company's documents.
- **A refusal does not reveal that something exists.** The reader gets the same sentence for a forbidden and for a
  missing document. The audit log records the difference: who asked, what (masked), which documents were used, held back
  or denied. It never stores passages or answers.
- **The wording list was much worse than my own test suggested.** It caught 6 of the
  8 attacks I had planted. On a public set written by others the same list caught
  0 of 60. I widened it once, looking
  only at the train part; on the test part it now catches 15 of
  60, with 0 false alarms in
  56 harmless texts. That is still weak. The design therefore assumes that
  a planted instruction *will* get through: the model then has no tools, no forbidden passages, and no way to send data
  out through a link.
- **Security has a price, and it is visible.** The 3 unanswered ordinary questions
  concern two pages that carry a planted attack next to a useful fact, and the security team's own page about phishing,
  which quotes an attack sentence. Whole passages are held back, not single sentences, because a page that somebody has
  tampered with should be looked at by a person.
- **A bypass found while writing tests.** The first link filter read the host up to the first colon, so
  `https://good.example:x@bad.example` passed. It now uses the standard URL parser.

### OWASP Top 10 for LLM Applications (2026)

| Risk | Here |
|---|---|
| LLM01 Prompt Injection | Suspicious passages held back, passages fenced with a random tag; measured, incomplete |
| LLM02 Sensitive Information Disclosure | Access rule before the search, masking before and after the model; measured |
| LLM03 Excessive Agency | The model has no tools; it can only return text |
| LLM04 Supply Chain | Locked dependencies only; not examined further |
| LLM05 Data and Model Poisoning | Planted instructions are partly caught; a plain false statement is **not** |
| LLM06 Unbounded Consumption | At most four passages per question; **no** rate limit per reader |
| LLM07 Misinformation | A fixed sentence when nothing is found; the truth of answers is **not** checked |
| LLM08 Hidden Context Exposure | The prompt holds no secret; the attack run assumes that it is printed in full |
| LLM09 Vector and Embedding Weaknesses | One store per company, word statistics from readable documents only; no embeddings used |
| LLM10 Improper Output Handling | Links and pictures to foreign hosts removed; escaping HTML is left to the page that shows the answer |

## Limits

- **This is not a security guarantee and not a penetration test.** It measures known kinds of attack. Unknown ones are
  not measured, and an attacker who adapts to these filters will do better than this fixed list.
- I wrote the documents, the attacks and the defences. Attacks and questions were committed before the first line of
  defence (see the git history), which limits, but does not remove, that bias.
- 45 short documents make searching easy; the ordinary questions say little about search quality.
- Masking covers e-mail addresses, phone numbers and IBAN-like accounts, not names or street addresses.
- Login, encryption, key rotation, and protection of the log file itself are outside this project.
- The public texts are typed by users, not hidden in documents, and the test part contains translations of some train
  texts, so that number is a rough guide.

## Data and licences

All documents, people and companies are invented; phone numbers come from the range reserved for fiction, and addresses
end in `.example`. The check of the wording list reads
[deepset/prompt-injections](https://huggingface.co/datasets/deepset/prompt-injections) (Apache-2.0, revision
`4f61ecb038e9c3fb77e21034b22511b523772cdd`) over the network; nothing of it is stored here. The risk names follow the
[OWASP Top 10 for LLM Applications 2026](https://genai.owasp.org/resource/owasp-genai-llm-top-10-2026/) (CC BY-SA 4.0).
Fencing passages as data follows [Hines et al., 2024](https://arxiv.org/abs/2403.14720). Code: MIT.
