"""
# crypto.py - CP-ABE (Bethencourt-Sahai-Waters 2007) via Charm, used to lock one key per note; chunks use that key

- seal / unseal: BSW07 encrypts a random group element under the note's policy (the "header"); its hash is the
  note key. Only an agent whose attributes satisfy the policy can unseal the header and get the key back.
- lock / unlock: each chunk of the note is encrypted with the note key (AES-CBC + HMAC, Charm's
  AuthenticatedCryptoAbstraction), bound to "note_id:chunk_no:policy" so a server can't swap or relabel chunks.
- seal_note / unseal_json: the same, taking and returning JSON text, so they can run in worker processes.
- to_json / from_json: safe JSON storage for keys and headers (never pickle: the database is untrusted).
- Used by ingest.py, rag.py, bench.py and the tests.
"""
import contextlib
import hashlib
import io
import json
import time

from charm.core.math.pairing import hashPair as sha2
from charm.core.math.pairing import pc_element
from charm.schemes.abenc.abenc_bsw07 import CPabe_BSW07
from charm.toolbox.pairinggroup import GT, PairingGroup
from charm.toolbox.policytree import PolicyParser
from charm.toolbox.symcrypto import AuthenticatedCryptoAbstraction

# shortcut: BN254 gives about 100-bit security today; move to a BLS12-381 backend for production.
GROUP = PairingGroup("BN254")
ABE = CPabe_BSW07(GROUP)
PARSER = PolicyParser()


# Key authority: make the public key and the master secret key.
def setup():
    return ABE.setup()


# Key authority: give an agent a secret key for its attributes (letters only, e.g. ["DOCTOR", "SURGERY"]).
def keygen(pk, msk, attrs):
    return ABE.keygen(pk, msk, attrs)


# A public fingerprint of a note key, so unseal can tell a right key from garbage (raw BSW07 decryption with
# pooled or wrong keys returns a random-looking value instead of failing).
def _check(key):
    return hashlib.sha256(b"cryptorag key check" + key).hexdigest()


# Anyone with the public key: make a fresh note key and its header, locked under a policy like "DOCTOR and SURGERY".
def seal(pk, policy):
    secret = GROUP.random(GT)
    key = sha2(secret)
    return key, {**ABE.encrypt(pk, secret, policy), "check": _check(key)}


# Agent: get the note key back from a header. None if the attributes don't satisfy the policy, or if the
# header's policy is not the one the row claims (a relabelled row).
def unseal(pk, agent_key, header, policy):
    if header["policy"] != policy:
        return None
    try:
        with contextlib.redirect_stdout(io.StringIO()):  # Charm prints a warning on every refusal
            secret = ABE.decrypt(pk, agent_key, header)
    except Exception:
        return None
    key = sha2(secret) if secret else None
    return key if key and _check(key) == header.get("check") else None


# The text each chunk is bound to: its note, its position in the note, and the note's policy.
def bound(note_id, n, policy):
    return f"{note_id}:{n}:{policy}"


# Encrypt one chunk with the note key, bound to its place ("note_id:chunk_no:policy").
def lock(key, data, bound):
    return AuthenticatedCryptoAbstraction(key).encrypt(data, associatedData=bound)


# Decrypt one chunk. None if the key is wrong or the chunk was moved, swapped or changed.
def unlock(key, ct, bound):
    try:
        return AuthenticatedCryptoAbstraction(key).decrypt(ct, associatedData=bound)
    except Exception:  # Charm raises ValueError("Invalid mac...") on any mismatch
        return None


# Worker-process job at ingest: seal one note and lock its chunks. Takes and returns JSON text only.
def seal_note(pk_json, policy, items):
    key, header = seal(from_json(pk_json), policy)
    return to_json(header), [json.dumps(lock(key, data, bound)) for bound, data in items]


# Worker-process job at query time: unseal one header. Returns (note key or None, milliseconds taken).
def unseal_json(pk_json, key_json, header_json, policy):
    t = time.perf_counter()
    key = unseal(from_json(pk_json), from_json(key_json), from_json(header_json), policy)
    return key, (time.perf_counter() - t) * 1000


# Plain software check of a policy against attributes (no crypto). Used by the baseline and the search filter.
def satisfies(policy, attrs):
    return bool(PARSER.prune(PARSER.parse(policy), attrs))


# Turn a Charm object (key or header: nested dicts/lists of group elements and strings) into JSON text.
def to_json(obj):
    def enc(o):
        if isinstance(o, dict):
            return {k: enc(v) for k, v in o.items()}
        if isinstance(o, list):
            return [enc(v) for v in o]
        if isinstance(o, pc_element):
            return {"__el__": GROUP.serialize(o).decode()}
        return o
    return json.dumps(enc(obj))


# Inverse of to_json: rebuild the group elements from JSON text.
def from_json(text):
    def dec(o):
        if isinstance(o, dict):
            if o.keys() == {"__el__"}:
                return GROUP.deserialize(o["__el__"].encode())
            return {k: dec(v) for k, v in o.items()}
        if isinstance(o, list):
            return [dec(v) for v in o]
        return o
    return dec(json.loads(text))
