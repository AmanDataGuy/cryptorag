"""
# rag.py - question answering over CP-ABE encrypted chunks in Postgres, plus the software-only baseline

- ask(): search only the chunks whose policy this agent's attributes satisfy (prefilter; an efficiency step,
  not the security boundary), open each distinct note's CP-ABE header with the agent's key (in parallel worker
  processes, cached per agent and note), unlock the chunks with the note key, audit every chunk, and send only
  opened chunks to the LLM. prefilter=False plays a server that ignores the filter; swap=True plays a server that
  swaps two chunks' ciphertexts (the binding catches it).
- baseline_ask(): the same over plaintext `baseline_chunks`, where only a software check stands guard.
- load_keys / embed_query / answer / dump: helpers for the above and for the "stolen dump" view.
- Used by app.py, bench.py and tests/test_rag.py.
"""
import json
import multiprocessing
import os
import time
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

from fastembed import TextEmbedding
from groq import AuthenticationError, Groq, RateLimitError

import crypto
from policies import AGENTS

KEYS_DIR = Path(__file__).with_name("keys")
MODEL = "BAAI/bge-small-en-v1.5"
LLM = "openai/gpt-oss-120b"
MAX_CHARS = 1500  # per chunk in the prompt
WORKERS = 4       # Charm holds Python's GIL, so parallel unsealing needs processes, not threads
# All Groq keys (GROQ_API_KEY, GROQ_API_KEY_2, ...), used one at a time; `current` is the one in use.
GROQ_KEYS = [v for k, v in sorted(os.environ.items()) if k.startswith("GROQ_API_KEY") and v]
current = 0
_model = None
_pool = None
_note_keys = {}  # (agent, note_id) -> (note key or None, ms); notes never change, so this never goes stale


# Read the public key and every agent's secret key from keys/ (written by ingest.py), as JSON text.
def load_keys():
    return (KEYS_DIR / "public.json").read_text(), json.loads((KEYS_DIR / "agents.json").read_text())


# Turn a question into a search vector (the embedding model loads once, on first use).
def embed_query(question):
    global _model
    if _model is None:
        _model = TextEmbedding(MODEL)
    return next(iter(_model.query_embed(question))).tolist()


# The worker processes that unseal headers (started once, on first use; each loads only Charm).
def pool():
    global _pool
    if _pool is None:
        _pool = ProcessPoolExecutor(WORKERS, mp_context=multiprocessing.get_context("spawn"))
    return _pool


# The policies in the database that this agent's attributes satisfy (a plain check on public strings).
def allowed_policies(conn, agent):
    return [p for (p,) in conn.execute("SELECT DISTINCT policy FROM notes") if crypto.satisfies(p, AGENTS[agent])]


# The k rows of `table` closest to the question, only among `policies` unless that is None. Table and column
# names come only from our code.
def _search(conn, table, columns, question, k, policies):
    t = time.perf_counter()
    vec = embed_query(question)
    embed_ms = (time.perf_counter() - t) * 1000
    t = time.perf_counter()
    where, params = ("WHERE policy = ANY(%s)", [policies]) if policies is not None else ("", [])
    rows = conn.execute(f"SELECT {columns}, embedding <=> %s::vector AS dist FROM {table} {where} "
                        f"ORDER BY dist LIMIT %s", [vec, *params, k]).fetchall()
    rows.sort(key=lambda r: r[-1])  # relaxed_order scans may return near-ties slightly out of order
    return rows, {"embed_ms": embed_ms, "search_ms": (time.perf_counter() - t) * 1000}


# Open the CP-ABE header of every note not yet opened by this agent, in parallel. Returns the new note ids.
def _unseal_notes(conn, agent, policies_by_note):
    todo = [nid for nid in policies_by_note if (agent, nid) not in _note_keys]
    if not todo:
        return set()
    pk_json, keys = load_keys()
    headers = dict(conn.execute("SELECT id, header FROM notes WHERE id = ANY(%s)", [todo]).fetchall())
    results = pool().map(crypto.unseal_json, [pk_json] * len(todo), [keys[agent]] * len(todo),
                         [headers[nid] for nid in todo], [policies_by_note[nid] for nid in todo])
    _note_keys.update({(agent, nid): r for nid, r in zip(todo, results)})
    return set(todo)


# CryptoRAG: retrieve chunks, open what this agent's key opens, log every chunk, answer from the opened ones.
def ask(conn, agent, question, k=5, prefilter=True, swap=False):
    rows, timings = _search(conn, "chunks", "id, note_id, n, policy, body", question, k,
                            allowed_policies(conn, agent) if prefilter else None)
    if swap and len(rows) >= 2:  # demo: a malicious server returns two chunks' ciphertexts in each other's place
        rows[0], rows[1] = (*rows[0][:4], rows[1][4], rows[0][5]), (*rows[1][:4], rows[0][4], rows[1][5])
    t = time.perf_counter()
    fresh = _unseal_notes(conn, agent, {r[1]: r[3] for r in rows})
    timings["unseal_ms"] = (time.perf_counter() - t) * 1000
    t = time.perf_counter()
    retrieved = []
    for cid, nid, n, policy, body, dist in rows:
        key, ms = _note_keys[(agent, nid)]
        plain = crypto.unlock(key, json.loads(body), crypto.bound(nid, n, policy)) if key else None
        doc = json.loads(plain) if plain else {}
        retrieved.append({"id": cid, "note_id": nid, "n": n, "policy": policy, "score": 1 - dist,
                          "allowed": plain is not None, "tampered": key is not None and plain is None,
                          "title": doc.get("title"), "section": doc.get("section"), "text": doc.get("text"),
                          "ms": ms if nid in fresh else 0.0})
    timings["unlock_ms"] = (time.perf_counter() - t) * 1000
    with conn.cursor() as cur:
        cur.executemany("INSERT INTO audit (agent, question, chunk_id, granted, ms) VALUES (%s, %s, %s, %s, %s)",
                        [(agent, question, r["id"], r["allowed"], r["ms"]) for r in retrieved])
    return _finish(question, retrieved, [r for r in retrieved if r["allowed"]], timings)


# Software-only system: plaintext chunks, and the server's policy check is the only guard. honest=True filters
# by policy like CryptoRAG does; honest=False (a compromised server) skips the check and hands everything over.
def baseline_ask(conn, agent, question, k=5, honest=True):
    rows, timings = _search(conn, "baseline_chunks", "id, note_id, n, policy, specialty, title, section, body",
                            question, k, allowed_policies(conn, agent) if honest else None)
    retrieved = []
    for cid, nid, n, policy, specialty, title, section, body, dist in rows:
        allowed = crypto.satisfies(policy, AGENTS[agent])
        retrieved.append({"id": cid, "note_id": nid, "n": n, "policy": policy, "specialty": specialty,
                          "score": 1 - dist, "allowed": allowed, "title": title, "section": section,
                          "text": body if allowed or not honest else None})
    return _finish(question, retrieved, [r for r in retrieved if r["text"] is not None], timings)


# Call the LLM on the readable chunks and add its time to the result.
def _finish(question, retrieved, readable, timings):
    t = time.perf_counter()
    reply = answer(question, [f"[{r['note_id']}:{r['n']}] {r['title']} / {r['section']}\n{r['text']}"
                              for r in readable])
    timings["llm_ms"] = (time.perf_counter() - t) * 1000
    return {"retrieved": retrieved, "answer": reply, "timings": timings}


# Ask the Groq LLM to answer from the chunks; if a key is used up or invalid, move on to the next key.
def answer(question, texts):
    global current
    if not texts:
        return "Access denied: none of the retrieved chunks can be read with this agent's key."
    docs = "\n\n---\n\n".join(t[:MAX_CHARS] for t in texts)
    prompt = (f"Answer only from these clinical note excerpts. Cite the [note:chunk] tags you use.\n\n{docs}\n\n"
              f"Question: {question}")
    for _ in GROQ_KEYS:
        try:
            reply = Groq(api_key=GROQ_KEYS[current], max_retries=0).chat.completions.create(
                model=LLM, messages=[{"role": "user", "content": prompt}])
            return reply.choices[0].message.content
        except (RateLimitError, AuthenticationError):
            current = (current + 1) % len(GROQ_KEYS)
        except Exception as e:
            return f"LLM call failed ({type(e).__name__}), so here are the readable chunks:\n\n{docs}"
    return "No working Groq key (none set, or all used up), so here are the readable chunks:\n\n" + docs


# What a thief who copies the database sees: the first n rows of a table, long values shortened.
def dump(conn, table, n=5):
    if table not in ("chunks", "baseline_chunks", "notes"):
        raise ValueError(f"unknown table {table!r}")
    order = "id" if table == "notes" else "note_id, n"
    cur = conn.execute(f"SELECT * FROM {table} ORDER BY {order} LIMIT %s", (n,))
    names = [c.name for c in cur.description]
    return [{k: (v[:200] if isinstance(v, str) else v) for k, v in zip(names, row) if k != "embedding"}
            for row in cur.fetchall()]
