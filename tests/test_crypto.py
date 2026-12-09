"""
# test_crypto.py - checks the CP-ABE layer on its own (no database)

- Headers: seal/unseal round trip (also through JSON), wrong attributes, collusion, relabelled policy.
- Chunks: lock/unlock round trip, and a chunk moved to another slot is rejected.
- Also checks the plain software policy check used by the baseline and the search filter.
"""
import json

import pytest

import crypto

POLICY = "(DOCTOR and CARDIOVASCULAR) or ADMIN"


# One key authority shared by all tests in this file (setup is the slow part).
@pytest.fixture(scope="module")
def auth():
    return crypto.setup()


# A key with the right attributes gets the note key back, also after key and header go through JSON.
def test_seal_unseal_and_json(auth):
    pk, msk = auth
    agent = crypto.keygen(pk, msk, ["DOCTOR", "CARDIOVASCULAR"])
    note_key, header = crypto.seal(pk, POLICY)
    assert crypto.unseal(pk, agent, header, POLICY) == note_key
    header2, agent2 = crypto.from_json(crypto.to_json(header)), crypto.from_json(crypto.to_json(agent))
    assert crypto.unseal(pk, agent2, header2, POLICY) == note_key


# A key whose attributes don't satisfy the policy gets None.
def test_wrong_attributes(auth):
    pk, msk = auth
    _, header = crypto.seal(pk, POLICY)
    assert crypto.unseal(pk, crypto.keygen(pk, msk, ["DOCTOR", "SURGERY"]), header, POLICY) is None
    assert crypto.unseal(pk, crypto.keygen(pk, msk, ["NURSE", "CARDIOVASCULAR"]), header, POLICY) is None


# Two agents pooling key parts still can't open a note neither could open alone (each key has its own random r).
def test_collusion_fails(auth):
    pk, msk = auth
    doctor = crypto.keygen(pk, msk, ["DOCTOR", "SURGERY"])
    nurse = crypto.keygen(pk, msk, ["NURSE", "CARDIOVASCULAR"])
    pooled = crypto.from_json(crypto.to_json(doctor))  # deep copy (pairing elements cannot be deep-copied)
    pooled["Dj"]["CARDIOVASCULAR"] = nurse["Dj"]["CARDIOVASCULAR"]
    pooled["Djp"]["CARDIOVASCULAR"] = nurse["Djp"]["CARDIOVASCULAR"]
    pooled["S"].append("CARDIOVASCULAR")
    _, header = crypto.seal(pk, "DOCTOR and CARDIOVASCULAR")
    assert crypto.unseal(pk, pooled, header, "DOCTOR and CARDIOVASCULAR") is None


# A row whose policy column was changed doesn't open, even for an agent who could open the real policy.
def test_relabelled_policy(auth):
    pk, msk = auth
    _, header = crypto.seal(pk, POLICY)
    assert crypto.unseal(pk, crypto.keygen(pk, msk, ["ADMIN"]), header, "ADMIN") is None


# A chunk opens in its own slot only; moved to another note or position, or tried with another key, it is rejected.
def test_chunk_bound_to_slot(auth):
    pk, _ = auth
    note_key, _ = crypto.seal(pk, POLICY)
    ct = json.loads(json.dumps(crypto.lock(note_key, b"chest pain", crypto.bound(7, 0, POLICY))))
    assert crypto.unlock(note_key, ct, crypto.bound(7, 0, POLICY)) == b"chest pain"
    assert crypto.unlock(note_key, ct, crypto.bound(7, 1, POLICY)) is None
    assert crypto.unlock(note_key, ct, crypto.bound(8, 0, POLICY)) is None
    other_key, _ = crypto.seal(pk, POLICY)
    assert crypto.unlock(other_key, ct, crypto.bound(7, 0, POLICY)) is None


# The worker-process versions give the same results through JSON text.
def test_json_jobs(auth):
    pk, msk = auth
    pk_json = crypto.to_json(pk)
    agent_json = crypto.to_json(crypto.keygen(pk, msk, ["ADMIN"]))
    items = [(crypto.bound(1, 0, POLICY), b"a"), (crypto.bound(1, 1, POLICY), b"b")]
    header_json, cts = crypto.seal_note(pk_json, POLICY, items)
    note_key, _ = crypto.unseal_json(pk_json, agent_json, header_json, POLICY)
    opened = [crypto.unlock(note_key, json.loads(c), crypto.bound(1, i, POLICY)) for i, c in enumerate(cts)]
    assert opened == [b"a", b"b"]


# The software policy check agrees with the boolean formula.
def test_satisfies():
    assert crypto.satisfies(POLICY, ["DOCTOR", "CARDIOVASCULAR"])
    assert crypto.satisfies(POLICY, ["ADMIN"])
    assert not crypto.satisfies(POLICY, ["DOCTOR", "SURGERY"])
    assert not crypto.satisfies(POLICY, ["RESEARCHER"])
