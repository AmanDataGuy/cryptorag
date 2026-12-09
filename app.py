"""
# app.py - Streamlit demo UI for CryptoRAG: RAG over clinical note chunks locked with CP-ABE

- Tabs: ask as an agent, threat demo (plaintext baseline vs CryptoRAG under three attacks), benchmarks and
  retrieval evaluation, audit log, dataset & policies.
- Run: `docker compose up -d db`, then `docker compose up app` and open http://localhost:8501.
- Uses rag.py (ask, baseline_ask, dump), db.py (connection) and policies.py (agents and rules).
"""
from pathlib import Path

import pandas as pd
import streamlit as st

import db
import rag
from policies import AGENTS

BENCH = Path(__file__).with_name("bench")
st.set_page_config(page_title="CryptoRAG", layout="wide")


# One database connection shared by every session of this server process.
@st.cache_resource
def conn():
    return db.connect()


# Run a read-only SQL query and return the rows as a table.
def query(sql):
    cur = conn().execute(sql)
    return pd.DataFrame(cur.fetchall(), columns=[c.name for c in cur.description])


# How a CryptoRAG chunk came out: opened (and how long its note header took), locked, or tampered with.
def crypto_access(h):
    if h["tampered"]:
        return "⚠️ tampered (MAC check failed, not shown)"
    if not h["allowed"]:
        return "❌ locked (stays ciphertext)"
    return f"✅ opened ({h['ms']:.0f} ms)" if h["ms"] else "✅ opened (note key cached)"


# Turn retrieved chunks into table rows. For the plaintext baseline, flag chunks returned despite a failed policy.
def hits_table(hits, plaintext=False):
    rows = []
    for h in hits:
        if plaintext:
            leaked = h["text"] is not None and not h["allowed"]
            access = "🚨 LEAKED (policy not satisfied)" if leaked else "✅ allowed" if h["allowed"] else "❌ denied"
        else:
            access = crypto_access(h)
        rows.append({"note:chunk": f"{h['note_id']}:{h['n']}", "title": h["title"] or "🔒",
                     "section": h["section"] or "🔒", "policy": h["policy"], "score": round(h["score"], 3),
                     "access": access})
    return pd.DataFrame(rows)


# Show a dump of a table as an attacker would see it.
def dump_table(table):
    return pd.DataFrame(rag.dump(conn(), table))


# Show a benchmark CSV if it exists, with a caption.
def bench_csv(name, caption):
    if (BENCH / f"{name}.csv").exists():
        st.markdown(f"**{caption}**")
        st.dataframe(pd.read_csv(BENCH / f"{name}.csv"), hide_index=True)


st.title("CryptoRAG: retrieval over clinical note chunks encrypted with CP-ABE")
st.caption("Each note gets a random key, locked under a policy on attributes with BSW07 CP-ABE; every chunk of the "
           "note is encrypted with that key. An agent reads only chunks its attribute key unlocks; the database "
           "holds only ciphertext. (In this demo one process holds every agent's key, to switch agents; a real "
           "deployment keeps each key with its agent.)")

# Sidebar: pick the agent, show its attributes, choose how many chunks to retrieve.
agent = st.sidebar.selectbox("Agent", list(AGENTS))
st.sidebar.write("Attributes in its key:")
st.sidebar.code(" ".join(AGENTS[agent]))
k = st.sidebar.slider("Chunks to retrieve (k)", 1, 10, 5)

ask_tab, threat_tab, bench_tab, audit_tab, data_tab = st.tabs(
    ["Ask", "Threat demo", "Benchmarks", "Audit log", "Dataset & policies"])

# Ask tab: search the chunks this agent may read, open them with its key, answer from what opened.
with ask_tab:
    question = st.text_input("Question", "chest pain and shortness of breath")
    if st.button("Ask", type="primary"):
        with st.spinner("Embedding, searching, unsealing, answering..."):
            res = rag.ask(conn(), agent, question, k=k)
        st.dataframe(hits_table(res["retrieved"]), hide_index=True)
        for h in res["retrieved"]:
            if h["allowed"]:
                with st.expander(f"[{h['note_id']}:{h['n']}] {h['title']} / {h['section']}"):
                    st.text(h["text"])
        st.subheader("Answer")
        st.write(res["answer"])
        with st.container(horizontal=True):
            for name, ms in res["timings"].items():
                st.metric(name.removesuffix("_ms"), f"{ms:.0f} ms", border=True)

# Threat demo: the same attacks against a plaintext database with software checks, and against CryptoRAG.
with threat_tab:
    st.subheader("Attack 1: the database is stolen")
    left, right = st.columns(2)
    left.markdown("**Software access control (plaintext DB)**")
    left.dataframe(dump_table("baseline_chunks"), hide_index=True)
    right.markdown("**CryptoRAG (CP-ABE)**: chunks, then the per-note headers")
    right.dataframe(dump_table("chunks"), hide_index=True)
    right.dataframe(dump_table("notes"), hide_index=True)
    st.caption("The plaintext dump hands over every chunk. The CryptoRAG dump is ciphertext; no stolen row opens "
               "without an agent key. Still visible: ids, policies and the embeddings (see the limits below).")

    t_agent = st.selectbox("Agent", list(AGENTS), index=list(AGENTS).index("Records admin"), key="t_agent")
    t_question = st.text_input("Question", "abdominal pain, surgery recommended", key="t_question")

    st.subheader("Attack 2: a compromised server ignores the access check")
    if st.button("Run attack 2"):
        with st.spinner("Running both systems..."):
            base = rag.baseline_ask(conn(), t_agent, t_question, k=k, honest=False)
            ours = rag.ask(conn(), t_agent, t_question, k=k, prefilter=False)
        left, right = st.columns(2)
        with left:
            st.markdown("**Software access control (plaintext DB)**")
            st.dataframe(hits_table(base["retrieved"], plaintext=True), hide_index=True)
            st.write(base["answer"])
        with right:
            st.markdown("**CryptoRAG (CP-ABE)**")
            st.dataframe(hits_table(ours["retrieved"]), hide_index=True)
            st.write(ours["answer"])
        st.caption("Skipping the software check leaks the chunks in plaintext. Skipping the policy filter in CryptoRAG "
                   "changes nothing: the agent's key can't satisfy the policy, so the note header doesn't open.")

    st.subheader("Attack 3: a compromised server swaps two chunks")
    if st.button("Run attack 3"):
        res = rag.ask(conn(), "Surgeon", t_question, k=k, swap=True)
        st.dataframe(hits_table(res["retrieved"]), hide_index=True)
        st.caption("The server hands the Surgeon two chunks' ciphertexts in each other's place. Each chunk is bound "
                   "to its note, position and policy, so the MAC check fails and the wrong text is never shown.")

# Benchmarks tab: CP-ABE cost against the number of attributes, per-note vs per-chunk ABE, pipeline timings and
# retrieval quality.
with bench_tab:
    if not (BENCH / "abe_scaling.csv").exists():
        st.info("Run `docker compose run --rm app python bench.py` (and `eval.py`) to generate the benchmark files.")
    else:
        abe = pd.read_csv(BENCH / "abe_scaling.csv").set_index("n_attrs")
        left, right = st.columns(2)
        left.markdown("**Header time (ms) vs number of attributes**")
        left.line_chart(abe[["keygen_ms", "seal_ms", "unseal_ms"]], x_label="attributes", y_label="ms")
        right.markdown("**Header size (bytes) vs number of attributes**")
        right.line_chart(abe[["header_bytes"]], x_label="attributes", y_label="bytes")
        st.caption("Same shape of evaluation as Bethencourt-Sahai-Waters (2007): cost grows linearly with the "
                   "number of attributes.")
    bench_csv("granularity", "ABE once per note vs once per chunk (same 300 notes)")
    bench_csv("pairing", "Cost of one pairing per curve (PBC backend)")
    bench_csv("pipeline", "Pipeline timings per agent and question (cold = first time, warm = note keys cached)")
    bench_csv("usable_context", "Share of the top 5 chunks the agent can open, with and without the policy filter")
    bench_csv("hnsw_recall", "HNSW index vs exact search (top 10 overlap)")
    bench_csv("retrieval", "Retrieval quality: find the note from its one-line description (500 queries)")

# Audit tab: every chunk an agent tried to open, newest first, and how many were granted or denied per agent.
with audit_tab:
    st.dataframe(query("SELECT * FROM audit ORDER BY at DESC LIMIT 200"), hide_index=True)
    st.dataframe(query("SELECT agent, count(*) FILTER (WHERE granted) AS granted, "
                       "count(*) FILTER (WHERE NOT granted) AS denied FROM audit GROUP BY agent ORDER BY agent"),
                 hide_index=True)

# Dataset tab: notes and chunks per specialty and their policy, plus the agents' attributes.
with data_tab:
    st.dataframe(query("SELECT n.specialty, min(n.policy) AS policy, count(DISTINCT n.id) AS notes, "
                       "count(c.id) AS chunks FROM notes n JOIN chunks c ON c.note_id = n.id "
                       "GROUP BY n.specialty ORDER BY notes DESC"), hide_index=True)
    st.dataframe(pd.DataFrame({"agent": list(AGENTS), "attributes": [", ".join(a) for a in AGENTS.values()]}),
                 hide_index=True)
    st.caption('Data: Kaggle "Medical Transcriptions" (tboyle10/medicaltranscriptions), scraped from mtsamples.com, '
               "CC0. Notes are cut into chunks at their section headers (HISTORY, PLAN, ...).")

st.divider()
st.caption("Known limits: embeddings are stored in plaintext and can leak chunk content (encrypted search, e.g. "
           "SecureRAG, is future work); a malicious server can hide results but not reveal them; the BN254 curve "
           "gives about 100-bit security; keys can't be revoked yet (the supervisor's batched / registered ABE "
           "work is the next step).")
