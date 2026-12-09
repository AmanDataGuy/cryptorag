# CryptoRAG

Retrieval-augmented generation over clinical notes where **encryption, not a software check, decides what an AI
agent can read**. Every note is locked with ciphertext-policy attribute-based encryption (CP-ABE, Bethencourt–Sahai–Waters
2007); an agent only ever sees the chunks its attribute key can open.

![Ask view](docs/screenshots/ask.png)

## How it works

```mermaid
flowchart LR
    subgraph Ingest
        N[Clinical note] --> C[Section chunks]
        N --> K[Random note key]
        K -->|BSW07 CP-ABE under policy| H[Header]
        C -->|AES + HMAC with note key,<br/>bound to note:chunk:policy| E[Encrypted chunks]
        C --> V[Embeddings]
    end
    subgraph Postgres + pgvector
        H & E & V --> DB[(notes · chunks)]
    end
    subgraph Query
        Q[Question] --> S[Vector search over<br/>policies the agent satisfies]
        DB --> S --> U[Open note headers<br/>with agent key] --> D[Decrypt chunks] --> L[LLM answer]
    end
```

- **One CP-ABE header per note, AES per chunk.** All chunks of a note share its policy, so per-chunk ABE would cost
  3.2× more for no extra security.
- **Chunks are bound** to `note_id:chunk_no:policy`; a server that swaps or relabels them fails the MAC check.
- **Search is filtered** to policies the agent can satisfy. This is for relevance only; a server that ignores it
  still cannot make a chunk readable.

## Quick start

Requires Docker. Put Groq API keys in `.env` (`GROQ_API_KEY`, `GROQ_API_KEY_2`, …; used in turn when one runs out).

```bash
docker compose up -d db                                 # Postgres 16 + pgvector
docker compose run --rm app python ingest.py --reset    # keys + chunk, embed, encrypt, load (~25 min)
docker compose up app                                   # http://localhost:8501
```

| Command | Purpose |
|---|---|
| `docker compose run --rm app python ingest.py 300 --reset` | Load a 300-note sample (~2 min) |
| `docker compose run --rm app pytest -q` | Tests (31) |
| `docker compose run --rm app python bench.py` | Benchmarks → `bench/*.csv` |
| `docker compose run --rm app python eval.py` | Retrieval quality → `bench/retrieval.csv` |

An interrupted load resumes when run again without `--reset`. The app container is capped at 3 GB (a full load
peaks around 1.5 GB).

## Project structure

| Path | Contents |
|---|---|
| `crypto.py` | CP-ABE via Charm: seal/unseal note keys, lock/unlock chunks, safe JSON storage |
| `chunking.py` | Splits notes at section headers into chunks of ≤ 200 words |
| `policies.py` | Specialty → policy rules and agent attributes |
| `db.py` | Schema: `notes`, `chunks`, `baseline_chunks` (plaintext comparison), `audit` |
| `ingest.py` | Key authority and batched, memory-safe data load |
| `rag.py` | Query pipeline and the software-only baseline |
| `app.py` | Streamlit demo: ask, threat demo, benchmarks, audit log, dataset |
| `bench.py`, `eval.py` | Performance and retrieval measurements |
| `tests/` | Crypto, chunking and pipeline tests |
| `docs/` | Study guide, slides, screenshots |
| `papers/` | The papers this project builds on |

## Results

| Measure | Result |
|---|---|
| Dataset | 4,966 notes (Kaggle *Medical Transcriptions*, CC0) → 16,928 chunks, 36 policies, 6 agents |
| Query latency (k = 5) | search ~6 ms · open headers 60–330 ms first time, ~0 ms cached · LLM ~2 s |
| ABE per note vs per chunk (300 notes) | 300 headers, 3.4 s, 336 KB vs 985 headers, 10.9 s, 1,088 KB |
| Readable share of top 5, Records admin | 0.7 % without policy filter → 100 % with it |
| Retrieval Recall@1 / @10 | whole notes 69 % / 93 % → section chunks + context line 78 % / 97 % |
| HNSW vs exact search | 100 % top-10 overlap |

## Security model

| Threat | Software access control | CryptoRAG |
|---|---|---|
| Database stolen | All text exposed | Ciphertext only |
| Server skips the access check | Leaks restricted notes | Agent key cannot open them |
| Server swaps or relabels chunks | Undetected | MAC check fails |
| Agents pool their keys | n/a | Fails (collusion resistance) |

![Threat demo](docs/screenshots/attack2.png)

**Known limits.** Embeddings are stored in plaintext and can leak content (encrypted search is future work). A
malicious server can hide results, though not reveal them. Keys cannot be revoked, and the key authority can decrypt
everything. BN254 gives about 100-bit security.

## Research basis

- Bethencourt, Sahai, Waters, *Ciphertext-Policy Attribute-Based Encryption*, IEEE S&P 2007 — the scheme used.
- Sarkar, Murshid, Mandal, *Batched ABE from Bilinear Pairings*, ProvSec 2026 — next step: label chunks by ingest
  period so each key opens only one period's chunks that satisfy its policy (access that expires), with threshold
  key issuance removing the single authority.
- Murshid, Sarkar, Mandal, *Registered ABE with Certified Deletion*, 2026 — removes the all-powerful key authority.
- Bassit, Boddeti, *SecureRAG*, NeurIPS 2025 workshop — closest prior work (key-policy ABE on whole documents).

Details in [papers/](papers/README.md). New to the topic? Start with the [study guide](docs/STUDY_GUIDE.md).
