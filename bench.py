"""
# bench.py - timing numbers for CryptoRAG

- abe_scaling.csv: keygen / seal / unseal time and header size for 1..64 attributes (AND policy), like the
  evaluation in Bethencourt-Sahai-Waters 2007. Median of REPS runs each.
- pairing.csv: cost of one pairing on each PBC curve Charm offers (why BN254 decryption is slow).
- granularity.csv: on the same 300 notes, CP-ABE once per note (what we do) vs once per chunk.
- pipeline.csv: per-stage time per agent and question, first time (cold) and again (note keys cached), LLM stubbed.
- usable_context.csv: share of the top 5 chunks each agent can open, with and without the policy filter.
- hnsw_recall.csv: overlap of the HNSW index's top 10 with exact search.
- Run: docker compose run --rm app python bench.py   (needs the data loaded)
"""
import csv
import random
import statistics
import string
import time
from pathlib import Path

from charm.toolbox.pairinggroup import G1, G2, PairingGroup, pair

import chunking
import crypto
from policies import AGENTS, policy

REPS = 10
QUESTIONS = ["chest pain and shortness of breath", "knee arthroscopy postoperative care", "MRI of the brain findings"]


# Run fn once and return (result, milliseconds taken).
def timed(fn):
    t = time.perf_counter()
    out = fn()
    return out, (time.perf_counter() - t) * 1000


# Write rows (list of dicts) to bench/<name>.csv and print them as a plain table.
def save(name, rows):
    Path("bench").mkdir(exist_ok=True)
    with open(f"bench/{name}.csv", "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=rows[0].keys())
        w.writeheader()
        w.writerows(rows)
    print(f"\n{name}.csv")
    print("  ".join(rows[0].keys()))
    for r in rows:
        print("  ".join(f"{v:.3f}" if isinstance(v, float) else str(v) for v in r.values()))


# CP-ABE cost as the number of attributes in the key and the AND policy grows.
def abe_scaling():
    pk, msk = crypto.setup()
    rows = []
    for n in [1, 2, 4, 8, 16, 32, 64]:
        attrs = ["ATTR" + a + b for a in string.ascii_uppercase for b in string.ascii_uppercase][:n]
        pol = " and ".join(attrs)
        kg, enc, dec = [], [], []
        for _ in range(REPS):
            key, ms = timed(lambda: crypto.keygen(pk, msk, attrs)); kg.append(ms)
            (note_key, header), ms = timed(lambda: crypto.seal(pk, pol)); enc.append(ms)
            got, ms = timed(lambda: crypto.unseal(pk, key, header, pol)); dec.append(ms)
            assert got == note_key
        rows.append({"n_attrs": n, "keygen_ms": statistics.median(kg), "seal_ms": statistics.median(enc),
                     "unseal_ms": statistics.median(dec), "header_bytes": len(crypto.to_json(header))})
    save("abe_scaling", rows)


# One pairing on each curve the PBC backend offers.
def pairing():
    rows = []
    for name, bits in [("SS512", "about 80 (the curve the BSW07 toolkit used)"), ("MNT224", "about 100 or less"),
                       ("BN254", "about 100 (ours)")]:
        g = PairingGroup(name)
        a, b = g.random(G1), g.random(G2)
        rows.append({"curve": name, "pairing_ms": statistics.median(timed(lambda: pair(a, b))[1] for _ in range(20)),
                     "security_bits": bits})
    save("pairing", rows)


# Seal 300 notes' chunks two ways: one header per note (ours) or one header per chunk.
def granularity():
    from ingest import read_notes
    pk, _ = crypto.setup()
    notes = read_notes(300)
    rows = []
    for mode in ["per note (ours)", "per chunk"]:
        headers, size, t = 0, 0, time.perf_counter()
        for n in notes:
            pol = policy(n["specialty"])
            parts = chunking.chunks(n["text"])
            groups = [parts] if mode.startswith("per note") else [[p] for p in parts]
            for group in groups:
                key, header = crypto.seal(pk, pol)
                headers, size = headers + 1, size + len(crypto.to_json(header))
                for j, (_, text) in enumerate(group):
                    crypto.lock(key, text.encode(), crypto.bound(n["id"], j, pol))
        rows.append({"mode": mode, "notes": len(notes), "abe_headers": headers, "seconds": time.perf_counter() - t,
                     "header_kb": size / 1024})
    save("granularity", rows)


# Per-stage time of real queries for every agent: first with an empty note-key cache, then again.
def pipeline(conn, rag):
    rag.answer = lambda q, t: ""
    rag.embed_query("warm up")  # load the embedding model before timing starts
    rows = []
    for agent in AGENTS:
        for q in QUESTIONS:
            for run in ["cold", "warm"]:
                if run == "cold":
                    rag._note_keys.clear()
                r = rag.ask(conn, agent, q, k=5)
                t = r["timings"]
                rows.append({"agent": agent, "question": q, "run": run, "embed_ms": t["embed_ms"],
                             "search_ms": t["search_ms"], "unseal_ms": t["unseal_ms"], "unlock_ms": t["unlock_ms"],
                             "chunks": len(r["retrieved"]), "notes": len({x["note_id"] for x in r["retrieved"]}),
                             "opened": sum(x["allowed"] for x in r["retrieved"])})
    save("pipeline", rows)


# Descriptions of 30 random stored notes, used as realistic questions.
def sample_questions(conn):
    from ingest import read_notes
    stored = {r[0] for r in conn.execute("SELECT id FROM notes")}
    notes = [n for n in read_notes() if n["id"] in stored and n["description"]]
    return [n["description"] for n in random.Random(1).sample(notes, 30)]


# For each agent: what share of the top 5 it can open when search ignores permissions vs when it filters.
def usable_context(conn, rag, questions):
    rows = []
    for agent in AGENTS:
        allowed = rag.allowed_policies(conn, agent)
        shares = {"no filter": [], "policy filter": []}
        for q in questions:
            for mode, pols in [("no filter", None), ("policy filter", allowed)]:
                found, _ = rag._search(conn, "chunks", "policy", q, 5, pols)
                shares[mode].append(sum(crypto.satisfies(p, AGENTS[agent]) for p, _ in found) / 5)
        rows.append({"agent": agent, **{m: statistics.mean(v) for m, v in shares.items()}})
    save("usable_context", rows)


# How many of the exact top 10 chunks the HNSW index also returns.
def hnsw_recall(conn, rag, questions):
    overlaps = []
    for q in questions:
        vec = rag.embed_query(q)
        sql = "SELECT id FROM chunks ORDER BY embedding <=> %s::vector LIMIT 10"
        fast = {r[0] for r in conn.execute(sql, [vec])}
        with conn.transaction():
            conn.execute("SET LOCAL enable_indexscan = off")
            exact = {r[0] for r in conn.execute(sql, [vec])}
        overlaps.append(len(fast & exact) / 10)
    save("hnsw_recall", [{"queries": len(questions), "ef_search": 100, "recall@10": statistics.mean(overlaps)}])


if __name__ == "__main__":
    import db
    import rag
    abe_scaling()
    pairing()
    granularity()
    conn = db.connect()
    questions = sample_questions(conn)
    pipeline(conn, rag)
    usable_context(conn, rag, questions)
    hnsw_recall(conn, rag, questions)
