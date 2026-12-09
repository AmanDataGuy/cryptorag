"""
# eval.py - how well does search find the right note? Compares ways of cutting notes into chunks.

- Test: take a note's one-line `description` as the question and see where that note lands in the results
  (the note's rank is the rank of its best chunk). Descriptions are never part of the indexed text.
- Ways compared: A whole note (cut off by the model at 512 tokens), B fixed 200-word windows, C section-aware
  chunks (chunking.py), D = C with the "specialty | title | section" line in front (what ingest.py stores).
- Runs on plaintext: CP-ABE doesn't change the embeddings, so retrieval quality is the same encrypted or not.
- Output: bench/retrieval.csv (Recall@1/5/10, MRR@10). One process, one model at a time, so memory stays small.
- Run: docker compose run --rm --no-deps app python eval.py
"""
import random

import numpy as np
from fastembed import TextEmbedding

import chunking
from bench import save
from ingest import EMBED_BATCH, MODEL, read_notes

CORPUS, QUERIES, SEED = 800, 300, 7


# Fixed windows of `size` words that overlap like the chunker's long-section windows.
def windows(text, size=chunking.MAX_WORDS):
    words = text.split()
    return [" ".join(words[i:i + size]) for i in range(0, max(len(words) - chunking.OVERLAP, 1), size - chunking.OVERLAP)]


# What gets embedded for one note under each way of cutting it.
WAYS = {
    "A whole note": lambda n: [n["text"]],
    "B fixed 200-word windows": lambda n: windows(n["text"]),
    "C section chunks": lambda n: [c for _, c in chunking.chunks(n["text"])],
    "D section chunks + context line": lambda n: [chunking.context_line(n["specialty"], n["title"], s) + "\n" + c
                                                  for s, c in chunking.chunks(n["text"])],
}


# Note rank (1-based) of the target for each query, from chunk scores; ranks past 10 count as misses.
def note_ranks(order_per_query, owners):
    ranks = []
    for qi, order in enumerate(order_per_query):
        seen = []
        for j in order:
            if owners[j] not in seen:
                seen.append(owners[j])
            if len(seen) == 10:
                break
        ranks.append(seen.index(qi) + 1 if qi in seen else None)
    return ranks


# Recall@1/5/10 and MRR@10 from the ranks.
def scores(name, ranks, n_pieces):
    hit = lambda k: sum(r is not None and r <= k for r in ranks) / len(ranks)
    return {"way": name, "pieces": n_pieces, "recall@1": hit(1), "recall@5": hit(5), "recall@10": hit(10),
            "mrr@10": sum(1 / r for r in ranks if r) / len(ranks)}


# Embed the corpus each way, search with the descriptions, and save the table.
def main():
    notes = [n for n in read_notes() if n["description"]]
    random.Random(SEED).shuffle(notes)
    corpus = notes[:CORPUS]  # the first QUERIES notes are also the queries, so query i's target is note i
    model = TextEmbedding(MODEL)
    q = np.array(list(model.query_embed([n["description"] for n in corpus[:QUERIES]])))
    rows = []
    for name, pieces in WAYS.items():
        owners, texts = zip(*[(i, t) for i, n in enumerate(corpus) for t in pieces(n)])
        m = np.array(list(model.embed(list(texts), batch_size=EMBED_BATCH)))
        order = np.argsort(-(q @ m.T), axis=1)
        rows.append(scores(name, note_ranks(order, owners), len(texts)))
        print(rows[-1], flush=True)
    save("retrieval", rows)


if __name__ == "__main__":
    main()
