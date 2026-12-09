"""
# ingest.py - key authority setup + load the MTSamples notes into Postgres as encrypted chunks

- Step 1 (key authority): create the public/master keys and one key per agent in keys/ (kept out of the DB).
- Step 2: read data/mtsamples.csv (Kaggle "Medical Transcriptions", CC0), cut each note into section chunks,
  embed the chunks, seal one CP-ABE header per note and lock every chunk with that note's key, then store
  header, chunk ciphertexts and embeddings. The same chunks go in plaintext to `baseline_chunks`.
- Memory stays flat: notes are processed in batches of BATCH, embedding runs in this one process (one model in
  RAM), and encryption runs in WORKERS small processes that only load Charm.
- A crashed run can be restarted: notes already stored are skipped. --reset wipes the tables first.
- Run: docker compose run --rm app python ingest.py --reset      (all 4,966 notes)
       docker compose run --rm app python ingest.py 300 --reset  (a quick sample)
"""
import csv
import json
import multiprocessing
import sys
import time
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

from fastembed import TextEmbedding

import chunking
import crypto
import db
from policies import AGENTS, policy

KEYS = Path(__file__).with_name("keys")
CSV = Path(__file__).parent / "data" / "mtsamples.csv"
CSV_URL = "https://huggingface.co/datasets/NickyNicky/medical_mtsamples/resolve/main/mtsamples%20(1).csv"
MODEL = "BAAI/bge-small-en-v1.5"
BATCH = 256
WORKERS = 4
EMBED_BATCH = 16  # the model's memory pool grows to the largest batch seen; 64 long chunks pushed it to 3.6 GB


# Key authority: make the master keys and every agent's key once; reuse them on later runs. Returns the public key
# as JSON text (what the worker processes need).
def authority():
    KEYS.mkdir(exist_ok=True)
    if not (KEYS / "public.json").exists():
        pk, msk = crypto.setup()
        (KEYS / "public.json").write_text(crypto.to_json(pk))
        (KEYS / "master.json").write_text(crypto.to_json(msk))
        agents = {name: crypto.to_json(crypto.keygen(pk, msk, attrs)) for name, attrs in AGENTS.items()}
        (KEYS / "agents.json").write_text(json.dumps(agents))
    return (KEYS / "public.json").read_text()


# Read the notes from the CSV (downloading it first if missing), skipping empty ones. The id is the CSV row
# number, so it stays the same whatever sample size is used.
def read_notes(limit=None):
    if not CSV.exists():
        import urllib.request
        CSV.parent.mkdir(exist_ok=True)
        urllib.request.urlretrieve(CSV_URL, CSV)
    rows = [r for r in csv.DictReader(CSV.open(encoding="utf-8")) if r["transcription"].strip()]
    if limit:
        rows = rows[:: max(1, len(rows) // limit)][:limit]  # spread the sample across specialties
    return [{"id": int(r[""]), "specialty": r["medical_specialty"].strip(), "title": r["sample_name"].strip(),
             "description": r["description"].strip(), "text": r["transcription"].strip()} for r in rows]


# The (bound, plaintext) pairs a note's chunks are locked as: title, section and text all go inside.
def sealed_items(note):
    return [(crypto.bound(note["id"], j, note["policy"]),
             json.dumps({"title": note["title"], "section": s, "text": c}).encode())
            for j, (s, c) in enumerate(note["chunks"])]


# Chunk, embed, encrypt and store one batch of notes in a single transaction. Returns seconds per stage.
def store_batch(conn, model, pool, pk_json, batch):
    for n in batch:
        n["policy"], n["chunks"] = policy(n["specialty"]), chunking.chunks(n["text"])
    t0 = time.time()
    texts = [chunking.context_line(n["specialty"], n["title"], s) + "\n" + c for n in batch for s, c in n["chunks"]]
    vectors = iter(list(model.embed(texts, batch_size=EMBED_BATCH)))
    t1 = time.time()
    sealed = list(pool.map(crypto.seal_note, [pk_json] * len(batch), [n["policy"] for n in batch],
                           [sealed_items(n) for n in batch]))
    t2 = time.time()
    notes, chunks, plain = [], [], []
    for n, (header, cts) in zip(batch, sealed):
        notes.append((n["id"], n["specialty"], n["policy"], header))
        for j, ((section, text), ct) in enumerate(zip(n["chunks"], cts)):
            v = next(vectors)
            chunks.append((n["id"], j, n["policy"], ct, v))
            plain.append((n["id"], j, n["policy"], n["specialty"], n["title"], section, text, v))
    with conn.transaction(), conn.cursor() as cur:
        cur.executemany("INSERT INTO notes VALUES (%s, %s, %s, %s)", notes)
        cur.executemany("INSERT INTO chunks (note_id, n, policy, body, embedding) VALUES (%s, %s, %s, %s, %s)",
                        chunks)
        cur.executemany("INSERT INTO baseline_chunks (note_id, n, policy, specialty, title, section, body, embedding) "
                        "VALUES (%s, %s, %s, %s, %s, %s, %s, %s)", plain)
    return t1 - t0, t2 - t1, time.time() - t2, len(chunks)


# Load every note not stored yet, batch by batch, then build the search indexes.
def main(limit=None, reset=False):
    pk_json = authority()
    conn = db.connect()
    db.create_schema(conn, reset)
    done = {r[0] for r in conn.execute("SELECT id FROM notes")}
    todo = [n for n in read_notes(limit) if n["id"] not in done]
    print(f"{len(done)} notes already stored, {len(todo)} to go")
    model = TextEmbedding(MODEL)
    totals = [0.0, 0.0, 0.0, 0]
    with ProcessPoolExecutor(WORKERS, mp_context=multiprocessing.get_context("spawn")) as pool:
        for i in range(0, len(todo), BATCH):
            step = store_batch(conn, model, pool, pk_json, todo[i:i + BATCH])
            totals = [a + b for a, b in zip(totals, step)]
            print(f"  {min(i + BATCH, len(todo))}/{len(todo)} notes, {totals[3]} chunks "
                  f"(embed {totals[0]:.0f} s, encrypt {totals[1]:.0f} s, store {totals[2]:.0f} s)", flush=True)
    t = time.time()
    db.create_indexes(conn)
    print(f"indexes built in {time.time() - t:.0f} s")


if __name__ == "__main__":
    args = [a for a in sys.argv[1:] if a != "--reset"]
    main(int(args[0]) if args else None, reset="--reset" in sys.argv)
