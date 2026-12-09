# Papers

Only the papers CryptoRAG is built on. Open-access copies; titles and authors checked against each PDF.

## What we build on

| File | Paper | What we take from it |
|---|---|---|
| sarkar_2026_registered-abe-certified-deletion.pdf | Murshid, **Sarkar**, Mandal. *Registered ABE with Publicly Verifiable Certified Deletion, Everlasting Security, and More.* arXiv 2603.07646 (2026) | The supervisor's ABE work. Removes the key authority that can open everything, and makes deleting records provable: the "next step" for our keys and revocation. |
| sarkar_2026_batched-abe.pdf | **Sarkar**, Murshid, Mandal. *Batched Attribute-Based Encryption from Bilinear Pairings.* ePrint 2026/1454, ProvSec 2026 | The supervisor's ABE work. Key-policy: ciphertexts carry attributes and a batch label set at encryption; one short key, bound to a policy and a digest of the whole batch, opens exactly that batch's ciphertexts that satisfy the policy. Fits **time-scoped access** (label chunks by ingest period, so a key expires with its period); a threshold variant removes the single key authority. |
| ref_2007_cp-abe-bsw.pdf | Bethencourt, Sahai, Waters. *Ciphertext-Policy Attribute-Based Encryption.* IEEE S&P 2007 | **The scheme we run** (via Charm): policy in the ciphertext, attributes in the agent's key, collusion-resistant. Our benchmarks follow its evaluation (cost against number of attributes). |
| ref_2025_securerag.pdf | Bassit, Boddeti. *SecureRAG: End-to-End Secure Retrieval-Augmented Generation.* NeurIPS 2025 GenAI4Health workshop | Closest prior work: ABE (key-policy) on whole documents plus encrypted search. We differ: CP-ABE per chunk. Also names the leak we don't fix (plaintext embeddings). |
| ref_2025_cli-rag-clinical-chunking.pdf | Keerthana, Gupta. *CLI-RAG.* arXiv 2507.06715 (2025) | Splitting clinical notes by their section headers, which is how we cut notes into chunks. |

## other/

Background reading only, not used in the build: the ABE family history (Fuzzy IBE, KP-ABE, registered ABE),
RAG and HNSW originals, the BGE embedding paper, RAG privacy/attack papers (Vec2Text, extraction attacks,
geometric access control), related systems (AgentGuard, AgentCrypt, Privacy-Aware RAG, GoldenRetriever,
Permissioned LLMs), a RAG security survey, and the supervisor's LC-MUME cryptanalysis (not about ABE).
