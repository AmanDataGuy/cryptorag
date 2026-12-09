"""
# abe.py - Ciphertext-Policy Attribute-Based Encryption (Bethencourt-Sahai-Waters 2007)

- Four functions: setup, keygen, encrypt, decrypt. Built on the BLS12-381 pairing curve (py_ecc, pure Python).
- Policies are boolean formulas over attributes: "role:doctor and (dept:cardiology or dept:surgery)".
- Hybrid encryption: ABE locks a random group element K, and K's hash is the AES key (Fernet) for the document.
- Standalone teaching code (not used by the app): not audited, and slow (~0.5 s per pairing).
- Run its tests: python -m venv .venv && .venv/bin/pip install py_ecc cryptography pytest && .venv/bin/pytest -q teaching
"""
import base64
import hashlib
import re
import secrets

from cryptography.fernet import Fernet, InvalidToken
from py_ecc.bls.hash_to_curve import hash_to_G2
from py_ecc.optimized_bls12_381 import G1, G2, add, curve_order as R, multiply, pairing


# Map an attribute string to a point on the curve (standard hash-to-curve, nobody knows its discrete log).
def H(attr):
    return hash_to_G2(attr.encode(), b"CPABE-BSW07-DEMO", hashlib.sha256)


# Pick a random non-zero number mod the group order.
def rand():
    return secrets.randbelow(R - 1) + 1


# Turn the AES key out of a target-group element K.
def fernet_key(K):
    return base64.urlsafe_b64encode(hashlib.sha256(str(K.coeffs).encode()).digest())


# Parse "a and (b or c)" into a tree: ("and", [...]) / ("or", [...]) / "attribute". "and" binds tighter than "or".
def parse(policy):
    tokens = re.findall(r"\(|\)|[^\s()]+", policy.lower())

    def level(i, op, sub):
        node, i = sub(i)
        kids = [node]
        while i < len(tokens) and tokens[i] == op:
            node, i = sub(i + 1)
            kids.append(node)
        return ((op, kids) if len(kids) > 1 else kids[0]), i

    def atom(i):
        if tokens[i] == "(":
            node, i = level(i + 1, "or", lambda j: level(j, "and", atom))
            if tokens[i] != ")":
                raise ValueError
            return node, i + 1
        if tokens[i] in ("and", "or", ")"):
            raise ValueError
        return tokens[i], i + 1

    try:
        tree, i = level(0, "or", lambda j: level(j, "and", atom))
    except (IndexError, ValueError):
        raise ValueError(f"bad policy: {policy!r}") from None
    if i != len(tokens):
        raise ValueError(f"bad policy: {policy!r}")
    return tree


# Authority creates the public key (shared with everyone) and the master secret key (kept by the authority).
def setup():
    alpha, beta = rand(), rand()
    pk = {"h": multiply(G1, beta), "egg_alpha": pairing(G2, G1) ** alpha}
    return pk, {"alpha": alpha, "beta": beta}


# Authority gives an agent a key for its attributes; fresh randomness r ties the parts together so agents can't pool keys.
def keygen(pk, msk, attrs):
    r = rand()
    key = {"D": multiply(G2, (msk["alpha"] + r) * pow(msk["beta"], -1, R) % R), "attrs": {}}
    for a in attrs:
        rj = rand()
        key["attrs"][a.lower()] = (add(multiply(G2, r), multiply(H(a.lower()), rj)), multiply(G1, rj))
    return key


# Split secret s down the policy tree: OR gives every child s, AND gives child i the share q(i) of a random polynomial with q(0)=s.
def share(node, s):
    if isinstance(node, str):
        return ("leaf", node, multiply(G1, s), multiply(H(node), s))
    op, kids = node
    if op == "or":
        return (op, [share(k, s) for k in kids])
    coeffs = [s] + [rand() for _ in kids[1:]]
    return (op, [share(k, sum(c * pow(i, j, R) for j, c in enumerate(coeffs)) % R) for i, k in enumerate(kids, 1)])


# Anyone with the public key encrypts data under a policy. Only K = e(g1,g2)^(alpha*s) unlocks the AES layer.
def encrypt(pk, data, policy):
    s = rand()
    K = pk["egg_alpha"] ** s
    return {
        "policy": policy,
        "C": multiply(pk["h"], s),
        "tree": share(parse(policy), s),
        "data": Fernet(fernet_key(K)).encrypt(data),
    }


# Do this agent's attributes satisfy this (ciphertext) policy tree?
def satisfied(node, attrs):
    if node[0] == "leaf":
        return node[1] in attrs
    return (all if node[0] == "and" else any)(satisfied(k, attrs) for k in node[1])


# Walk the tree with the key and rebuild e(g1,g2)^(r*s); AND nodes combine children with Lagrange coefficients at 0.
def recover(node, key):
    if node[0] == "leaf":
        Dj, Dj2 = key["attrs"][node[1]]
        return pairing(Dj, node[2]) / pairing(node[3], Dj2)
    if node[0] == "or":
        return recover(next(k for k in node[1] if satisfied(k, key["attrs"])), key)
    n = len(node[1])
    result = None
    for i, kid in enumerate(node[1], 1):
        lam = 1
        for j in range(1, n + 1):
            if j != i:
                lam = lam * j * pow(j - i, -1, R) % R
        part = recover(kid, key) ** lam
        result = part if result is None else result * part
    return result


# Agent tries to open a ciphertext: returns the plaintext bytes, or None if its attributes don't satisfy the policy.
def decrypt(pk, key, ct):
    if not satisfied(ct["tree"], key["attrs"]):
        return None
    K = pairing(key["D"], ct["C"]) / recover(ct["tree"], key)
    try:
        return Fernet(fernet_key(K)).decrypt(ct["data"])
    except InvalidToken:
        return None
