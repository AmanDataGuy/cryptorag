"""
# test_rag.py - checks the retrieval pipeline against the ingested sample in Postgres

- CryptoRAG: an agent opens exactly the chunks its attributes allow, every chunk is audited, the policy filter
  finds readable chunks even for the records admin, and a server ignoring the filter or swapping chunks leaks nothing.
- Baseline: an honest server hides disallowed chunks; a compromised one leaks them.
- Needs `python ingest.py 300 --reset` first. The LLM is stubbed, so no Groq calls.
"""
import pytest

import crypto
import db
import rag
from policies import AGENTS

QUESTION = "surgery procedure and anesthesia"


# One database connection for the file, with the LLM replaced by a stub.
@pytest.fixture(scope="module")
def conn():
    rag.answer = lambda question, texts: "stub"
    return db.connect()


# With the filter, every retrieved chunk is readable and matches the policy; every chunk is audited.
@pytest.mark.parametrize("agent", [a for a in AGENTS if a != "Researcher (no approval)"])
def test_ask_opens_allowed(conn, agent):
    before = conn.execute("SELECT count(*) FROM audit WHERE agent = %s", (agent,)).fetchone()[0]
    r = rag.ask(conn, agent, QUESTION)
    assert r["retrieved"] and r["answer"] == "stub"
    for row in r["retrieved"]:
        assert row["allowed"] and crypto.satisfies(row["policy"], AGENTS[agent]) and row["text"]
    after = conn.execute("SELECT count(*) FROM audit WHERE agent = %s", (agent,)).fetchone()[0]
    assert after - before == len(r["retrieved"])


# A server that ignores the filter returns locked chunks: they stay unreadable, with no title or text.
@pytest.mark.parametrize("agent", AGENTS)
def test_no_filter_still_safe(conn, agent):
    for row in rag.ask(conn, agent, QUESTION, prefilter=False)["retrieved"]:
        assert row["allowed"] == crypto.satisfies(row["policy"], AGENTS[agent])
        assert (row["text"] is not None) == row["allowed"] and not row["tampered"]


# A server that swaps two chunks' ciphertexts is caught: the swapped chunks are flagged and not shown.
def test_swap_detected(conn):
    rows = rag.ask(conn, "Surgeon", QUESTION, swap=True)["retrieved"]
    assert rows[0]["tampered"] and rows[1]["tampered"]
    assert rows[0]["text"] is None and rows[1]["text"] is None


# An honest baseline server never hands over text the policy forbids.
@pytest.mark.parametrize("agent", AGENTS)
def test_baseline_honest_hides(conn, agent):
    for row in rag.baseline_ask(conn, agent, QUESTION)["retrieved"]:
        assert (row["text"] is not None) == row["allowed"]


# A compromised baseline server leaks forbidden chunks (here: surgery chunks to the records admin).
def test_baseline_compromised_leaks(conn):
    rows = rag.baseline_ask(conn, "Records admin", QUESTION, honest=False)["retrieved"]
    assert all(row["text"] is not None for row in rows)
    assert any(not row["allowed"] for row in rows)


# The stolen-dump view refuses any table name but ours, and CryptoRAG's rows hold no readable text.
def test_dump(conn):
    rows = rag.dump(conn, "chunks", 3)
    assert len(rows) == 3 and set(rows[0]) == {"id", "note_id", "n", "policy", "body"}
    with pytest.raises(ValueError):
        rag.dump(conn, "audit")
