"""
# db.py - Postgres connection and schema (pgvector for similarity search)

- notes: one row per note. Its policy and its CP-ABE header (the locked note key). No readable text.
- chunks: the note cut into pieces. Each piece is encrypted with the note key (title, section and text inside),
  plus its embedding for search. Plaintext columns: ids, policy, embedding.
- baseline_chunks: the same chunks in plaintext, for the "software access control" comparison.
- audit: every chunk an agent tried to open (who, which chunk, granted or not, how long).
- Used by ingest.py, rag.py, bench.py, app.py.
"""
import os

import psycopg
from pgvector.psycopg import register_vector

DIM = 384  # BAAI/bge-small-en-v1.5 embedding size
TABLES = "audit, chunks, baseline_chunks, notes, baseline_notes"  # baseline_notes: old whole-note layout

SCHEMA = f"""
CREATE EXTENSION IF NOT EXISTS vector;
CREATE TABLE IF NOT EXISTS notes (
    id          integer PRIMARY KEY,
    specialty   text NOT NULL,
    policy      text NOT NULL,
    header      text NOT NULL
);
CREATE TABLE IF NOT EXISTS chunks (
    id          serial PRIMARY KEY,
    note_id     integer NOT NULL REFERENCES notes ON DELETE CASCADE,
    n           integer NOT NULL,
    policy      text NOT NULL,
    body        text NOT NULL,
    embedding   vector({DIM}) NOT NULL,
    UNIQUE (note_id, n)
);
CREATE TABLE IF NOT EXISTS baseline_chunks (
    id          serial PRIMARY KEY,
    note_id     integer NOT NULL,
    n           integer NOT NULL,
    policy      text NOT NULL,
    specialty   text NOT NULL,
    title       text NOT NULL,
    section     text NOT NULL,
    body        text NOT NULL,
    embedding   vector({DIM}) NOT NULL
);
CREATE TABLE IF NOT EXISTS audit (
    at          timestamptz NOT NULL DEFAULT now(),
    agent       text NOT NULL,
    question    text NOT NULL,
    chunk_id    integer NOT NULL,
    granted     boolean NOT NULL,
    ms          real NOT NULL
);
CREATE INDEX IF NOT EXISTS chunks_policy ON chunks (policy);
CREATE INDEX IF NOT EXISTS baseline_policy ON baseline_chunks (policy);
"""

# Built after the bulk load (much faster than updating the graph on every insert).
INDEXES = """
SET maintenance_work_mem = '256MB';
CREATE INDEX IF NOT EXISTS chunks_hnsw ON chunks USING hnsw (embedding vector_cosine_ops);
CREATE INDEX IF NOT EXISTS baseline_hnsw ON baseline_chunks USING hnsw (embedding vector_cosine_ops);
"""


# Open a connection to the database named in DATABASE_URL, with the vector type registered and filtered
# HNSW search set to keep scanning until it has enough rows (pgvector >= 0.8).
def connect():
    conn = psycopg.connect(os.environ["DATABASE_URL"], autocommit=True)
    conn.execute("CREATE EXTENSION IF NOT EXISTS vector")
    register_vector(conn)
    conn.execute("SET hnsw.iterative_scan = relaxed_order")
    conn.execute("SET hnsw.ef_search = 100")
    return conn


# Create the tables if they don't exist yet; reset=True drops everything first (including the old layout).
def create_schema(conn, reset=False):
    if reset:
        conn.execute(f"DROP TABLE IF EXISTS {TABLES} CASCADE")
    conn.execute(SCHEMA)


# Build the vector search indexes (call once the data is in).
def create_indexes(conn):
    conn.execute(INDEXES)
