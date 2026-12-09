# CryptoRAG: what to say, what to show, what to study

Read in this order: **Part 3 (study)** first, then **Part 1 (script)**, then practise **Part 2 (demo)** once.
Total talk: about 10 minutes plus questions.

---

## Part 1: What to say on each slide

Speak in your own words; the lines below are a safe version you can almost read out.

**Slide 1: CryptoRAG (30 s)**
> "Sir, my project is CryptoRAG. It is a RAG system: an AI agent answers questions from a store of clinical notes.
> Every note is encrypted with ciphertext-policy attribute-based encryption, so what an agent can read is decided
> by its cryptographic key, not by a software rule on the server."

**Slide 2: The problem (1 min)**
> "In RAG, the agent pulls text chunks from a shared database. In a hospital, a researcher must not see a
> surgeon's notes. Today this is a software check on the server: look at the role, filter the results. But the
> plaintext still sits on the server. If the database is stolen or the server is hacked, the check is gone.
> Papers show you can even pull the whole database out of a RAG system with prompts. So access control should be
> a property of the data itself."

**Slide 3: The idea: CP-ABE (1.5 min)**
> "CP-ABE, from Bethencourt, Sahai and Waters 2007. Data is encrypted under a policy, for example
> DOCTOR AND SURGERY. A key authority gives each agent a key for its attributes. Decryption only works if the
> attributes satisfy the policy: a wrong key mathematically can't open it. And it is collusion resistant: two
> agents can't combine keys to satisfy a policy neither satisfies alone."

**Slide 4: Architecture (1 min)**
> "Postgres with pgvector stores ciphertext and embeddings. A question is embedded, the server searches only the
> policies this agent can satisfy, the agent opens each note's header with its key, in parallel, then decrypts
> the chunks, and only those go to the LLM. The filter in the search is just so agents get chunks they can read;
> the security comes from the encryption. I use the Charm library's BSW07 on the BN254 curve."

**Slide 5: Chunk-level encryption (1.5 min)**
> "RAG works on chunks, not whole documents, so I encrypt at chunk level. I cut 4,966 real clinical notes from
> Kaggle into about 17,000 chunks along their section headers, like HISTORY and PLAN. But I don't run ABE on every
> chunk. Each note gets one random key; BSW07 locks that key under the note's policy; and every chunk is
> encrypted with AES under that key. All chunks of a note share its policy, so per-chunk ABE would be 3.2 times
> the work for no extra security. Each chunk is also bound to its note, position and policy, so a server can't
> swap chunks around."

**Slides 6–7: Demo and attacks (switch to the app, 3 min)**: follow Part 2.

**Slides 8–9: Results (1.5 min)**: recall 69% → 78% with section chunks and a context line; Records admin 0.7% → 100% readable; ABE per note is 3.2× cheaper than per chunk; cost grows linearly with attributes, as in BSW07.

**Slide 10: Next steps, building on your work (1 min)**
> "Honest limits: the embeddings are not encrypted, so they leak some content; agents can't be revoked; and the
> key authority can decrypt everything. Your Batched ABE paper fits the next step: if each chunk is labelled with
> its ingest period, one short key opens only that period's chunks that satisfy the policy, so access expires
> by itself instead of lasting forever, and the threshold version means no single authority issues keys. Your
> registered ABE removes the all-powerful key authority. Sir, would you scope batches by time period, or is
> there a way to batch by query, since the digest covers the whole batch?"

End with that question. It shows you read his paper and gives you direction.

---

## Part 2: What to show (the demo)

Before the meeting: `docker compose up -d db`, then `docker compose up app`, open http://localhost:8501 and ask
one question as any agent (the first query loads the model and starts the workers, ~20 s).

| Step | Do this | Say this |
|---|---|---|
| 1 | Sidebar **Surgeon**. Question *abdominal pain, surgery recommended*. **Ask** | "It searched only chunks a surgeon's key can open, opened each note's header once, and answered with citations like [note:chunk]." |
| 2 | Point at the timing boxes | "Embedding and search take milliseconds. Opening a note header costs about 100–160 ms of pairings, done in parallel and cached." |
| 3 | Switch to **Records admin**, **Ask** the same | "Records admin can open only about 2% of notes, the administrative ones. Without the policy filter its top 5 would all be locked." |
| 4 | Switch to **Researcher (no approval)** | "Its key satisfies no policy: access denied, nothing reaches the LLM." |
| 5 | Tab **Threat demo**, Attack 1 | "A stolen database: left, the plaintext system gives away everything; right, ours is ciphertext and headers." |
| 6 | Attack 2 (Records admin) | "The server ignores the access check. The plaintext system leaks surgery notes; ours returns ciphertext the key can't open." |
| 7 | Attack 3 | "The server swaps two chunks. Each chunk is bound to its place, so the MAC check fails and nothing wrong is shown." |
| 8 | Tab **Benchmarks** | "Cost grows linearly with attributes, as in BSW07's evaluation; per-note ABE vs per-chunk; retrieval quality." |
| 9 | Tab **Audit log** | "Every chunk an agent tried to open, granted or denied." |
| 10 | Terminal: `docker compose run --rm app pytest -q` | "Including collusion, relabelling and swap tests." |

If something breaks: the tests and the slides still show everything. Say "let me show the tests".

---

## Part 3: Study from zero

### 3.1 RAG (Retrieval-Augmented Generation)

An LLM doesn't know your private documents. RAG fixes this in two steps:
1. **Retrieve**: cut documents into **chunks**, turn each into an **embedding** (a list of 384 numbers that
   captures its meaning, from the `bge-small-en-v1.5` model), and find the chunks whose embeddings are closest to
   the question's. **pgvector** adds this "closest vector" search to Postgres, with an **HNSW** index so it stays
   fast as data grows.
2. **Generate**: paste those chunks into the LLM prompt and ask it to answer only from them.

**Why chunks?** Half the notes are longer than the 512 tokens the embedding model reads, so whole-note embeddings
miss the end of the note. Chunks of at most 200 words, cut at section headers (HISTORY, MEDICATIONS, PLAN...), fit.
This follows CLI-RAG (2025), which chunks clinical notes by section. Each chunk is embedded with a short line in
front, "specialty | title | section", so it knows where it came from.

The security problem: whatever is retrieved goes into the prompt. So *who may retrieve what* matters.

### 3.2 Encryption basics

- **Symmetric encryption (AES):** one secret key locks and unlocks. Very fast. Problem: how do you share the key
  with exactly the right people?
- **MAC (message authentication code):** a tag that proves data wasn't changed. We use AES + HMAC (Charm's
  `AuthenticatedCryptoAbstraction`). We also feed in **associated data** `note_id:chunk_no:policy`: it is not
  encrypted, but the tag covers it, so a chunk moved to another place fails the check.
- **Public-key encryption:** anyone encrypts with a public key; only the matching private key decrypts.
- **Hybrid encryption (KEM/DEM):** the slow public-key scheme locks a short random key; AES locks the data. That's
  exactly our design: BSW07 locks one note key, AES locks every chunk of that note.

### 3.3 Access control: software vs cryptographic

- **Software access control (RBAC/ABAC):** a program checks "is this user a doctor?" and hands over the data,
  which is stored readable. If the program is bypassed or the database stolen, everything leaks. Our "baseline"
  table is this.
- **Cryptographic access control:** data is stored encrypted, and only the right *key* opens it. A stolen database
  is random-looking bytes.

### 3.4 The ABE family

- **IBE:** your identity (e.g. email) is your public key.
- **ABE:** you have *attributes* (DOCTOR, SURGERY) and encryption uses a *policy* (a boolean formula).
  - **KP-ABE (Key-Policy):** policy in the *key*, attributes on the ciphertext. (SecureRAG uses this, and so
    does your professor's Batched ABE.)
  - **CP-ABE (Ciphertext-Policy):** policy on the *ciphertext*, attributes in the key. **We use CP-ABE (BSW07)**:
    the data owner decides who may read each note.
- **Key authority:** holds the master secret and issues keys. It could decrypt everything ("key escrow").
  Registered ABE (your professor's work) removes this.

### 3.5 The maths you need (just enough)

- **Group and generator:** `g^a` is easy to compute; getting `a` back is believed impossible (the **discrete log
  problem**). Secrets live in exponents.
- **Elliptic curve:** a group whose elements are points on a curve. **BN254** is the pairing curve we use (via
  Charm and the PBC library), about 100-bit security today. BLS12-381 (~128-bit) would be the production choice.
- **Pairing `e(·,·)`:** `e(g^a, h^b) = e(g, h)^(a·b)`. It lets two hidden exponents multiply. Ours is asymmetric
  (G1 × G2); BSW07's paper used a symmetric one; Charm adapts it.
- **Hash to curve `H(attr)`:** turns "SURGERY" into a curve point whose discrete log nobody knows, so keys can't
  be forged.

### 3.6 Shamir secret sharing (how AND/OR work)

To split a secret `s` so that **all `n`** pieces are needed: pick a random polynomial `q(x)` of degree `n−1` with
`q(0) = s`, give piece `i` the value `q(i)`. All `n` points rebuild `q(0) = s` (**Lagrange interpolation**).
- **AND gate with n children** = n-of-n sharing. **OR gate** = every child gets the same `s`.

### 3.7 BSW07 step by step

1. **`setup()`** (authority): secret `α, β`. Public: `h = g^β`, `e(g,g)^α`. Master key: `α, β`.
2. **`keygen(attrs)`** (authority, per agent): fresh random `r`. `D = g^((α + r)/β)`; for each attribute `j`:
   `D_j = g^r · H(j)^(r_j)`, `D'_j = g^(r_j)`.
3. **`seal(policy)`** = BSW07 encrypt of a random element `K`: random `s`; `C̃ = K · e(g,g)^(αs)`, `C = h^s`;
   share `s` down the policy tree; each leaf with share `q` gets `C_y = g^q`, `C'_y = H(attr)^q`. The note key is
   `hash(K)`.
4. **`unseal`** = BSW07 decrypt: each matching leaf gives `e(C_y, D_j) / e(D'_j, C'_y) = e(g,g)^(r·q)`; combine up
   the tree → `e(g,g)^(rs)`; `e(C, D) = e(g,g)^(αs) · e(g,g)^(rs)`; divide → `e(g,g)^(αs)`; `C̃ / that = K`.
   That's **2 pairings per attribute used + 1**: at 15–34 ms per pairing on BN254 (idle vs busy machine), one header takes about 60–180 ms.

**Why collusion fails:** each agent's key has its own `r`; shares under different `r` don't combine, so `K` comes
out wrong. Raw BSW07 then returns a *wrong* value instead of an error, so each header also stores a public
fingerprint of the right key (`check`), and `unseal` rejects anything else. `test_collusion_fails` checks this.

### 3.8 Tour of the code

| File | What to know |
|---|---|
| `crypto.py` | `seal` / `unseal` (BSW07 locks a note key), `lock` / `unlock` (AES+HMAC on a chunk, bound to its place), `to_json` / `from_json` (safe storage, never pickle). |
| `chunking.py` | Cuts a note at its ALL-CAPS headers into chunks of ≤ 200 words. |
| `policies.py` | Specialty → attribute → policy; the six agents' attributes. |
| `db.py` | Tables: `notes` (policy + header), `chunks` (ciphertext + embedding), `baseline_chunks` (plaintext), `audit`. |
| `ingest.py` | Key authority, then in batches of 256 notes: chunk → embed → seal + lock (4 worker processes) → store. |
| `rag.py` | `ask`: embed → search the agent's policies → unseal headers (parallel, cached) → unlock chunks → audit → LLM. `baseline_ask`: the plaintext comparison. |
| `app.py` | The Streamlit demo. |
| `bench.py`, `eval.py` | The numbers in the Benchmarks tab. |
| `teaching/abe.py` | Our own from-scratch BSW07 in pure Python, for reading the maths in code. Not used by the app. |

### 3.9 Your professor's research (one line each)

Dr. Ramprasad Sarkar works on provably secure encryption, mostly with Mriganka Mandal and Shayeef Murshid:
- **Batched ABE** (ProvSec 2026, ePrint 2026/1454, in `papers/`): key-policy. Each ciphertext carries an attribute
  set and a batch label, fixed at encryption. A public `Digest` hashes the label, the batch size and every
  ciphertext's attribute set; `BatchKeyGen` makes one key bound to a policy, the label and that digest; `BatchDec`
  recomputes the digest from the presented batch and opens exactly the ciphertexts that satisfy the policy. Key
  size doesn't grow with the batch. Pairings, DBDH, random oracle model. The motivating use is encrypted mempools:
  one key per finalised block. A **threshold** version splits the master secret among L authorities; any T issue
  the key. **Our next step:** batch label = ingest period, so keys are scoped to a period and expire with it.
  (Per-query batches don't fit directly: labels are fixed at ingest and the digest covers the whole batch.)
- **Registered ABE with certified deletion** (2026): users register their own keys, so no master secret can
  decrypt everything, and deletion of data can be proven.
- Broadcast encryption, trace-and-revoke, sum-product ABE, post-quantum (lattice) schemes.

### 3.10 Questions he may ask, with answers

1. **Why CP-ABE and not KP-ABE?** The data owner decides who reads each note, so the policy belongs on the data.
   (Batched ABE is key-policy, so moving to it means attributes on chunks and policies in keys.)
2. **Why one ABE header per note, not per chunk?** All chunks of a note share its policy. Per-chunk ABE costs
   about 3.2× the ABE time and storage for no extra security (see the granularity benchmark).
3. **What is BSW07's security assumption?** Generic bilinear group model. Waters 2011 has standard-assumption
   proofs. Ours is CPA-secure; the AES+HMAC layer adds integrity; CCA would use Fujisaki–Okamoto, as BSW07 notes.
4. **Is the policy hidden?** No, BSW07 stores it in clear. That's also why filtering the search by policy reveals
   nothing new.
5. **Why is it slow?** The PBC library's BN254 pairing takes 15–34 ms. The mcl library does the same pairing in
   ~0.36 ms (we measured), 40–90× faster. Switching schemes (FAME, Waters 2011) wouldn't help for our 1–2
   attribute policies. We open headers in parallel processes and cache note keys.
6. **What if the server ignores your filter?** It can return any chunk, but the agent's key can't open the header.
   Attack 2 in the demo.
7. **What if the server swaps chunks?** The MAC covers `note_id:chunk_no:policy`; it fails. Attack 3.
8. **What still leaks?** Embeddings are plaintext; Vec2Text (2023) shows text can be recovered from them.
   Fix: encrypted search (FHE, as in SecureRAG). Also: which rows are fetched, and a server can *hide* results.
9. **How is this different from SecureRAG?** SecureRAG uses key-policy ABE on whole documents plus FHE search. We
   use ciphertext-policy ABE at chunk level with a per-note key, chunk binding, and a measured cost analysis.
10. **How do you revoke an agent?** Not yet. Batched ABE with period labels makes keys expire with their period
    (stop issuing the next one); trace-and-revoke is another route.
11. **Does this stop prompt injection?** It limits a tricked agent to what its key opens. It doesn't stop it
    leaking what it *can* read. Also, Groq sees the chunks it is given; a real system would use a local LLM.
12. **Is BN254 quantum-safe?** No. Post-quantum ABE needs lattices (LWE), like his succinct-LWE papers.

**If you don't know an answer:** "I'm not sure, sir, I'll read up on it and get back to you."

### 3.11 Glossary

| Term | Meaning |
|---|---|
| Attribute | A label in a key, e.g. `SURGERY` |
| Policy | Boolean rule over attributes on a ciphertext |
| Header | The BSW07 ciphertext that locks one note's key |
| Chunk | A ≤ 200-word piece of a note, cut at a section header |
| Embedding | A vector of numbers capturing meaning, used for search |
| pgvector / HNSW | Vector search in Postgres / the graph index that makes it fast |
| Pairing | Map with e(g^a, h^b) = e(g,h)^(ab) |
| Shamir sharing | Split a secret with a polynomial; need enough pieces to rebuild |
| Collusion | Users combining keys to get more access |
| KEM/DEM | Public-key scheme locks a short key; AES locks the data |
| MAC / associated data | Tamper-check tag / extra data the tag covers but doesn't encrypt |
| Key escrow | Authority can decrypt everything |
| FHE | Computing on encrypted data without decrypting |
