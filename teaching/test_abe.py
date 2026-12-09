"""
# test_abe.py - checks that the CP-ABE scheme in abe.py is correct and collusion-resistant

- Run: .venv/bin/python -m pytest test_abe.py -q   (about 15 s, pairings are pure Python)
"""
import pytest

import abe

pk, msk = abe.setup()
POLICY = "role:doctor and (dept:cardiology or dept:surgery)"


# A key whose attributes satisfy the policy gets the plaintext back.
def test_right_attributes_decrypt():
    key = abe.keygen(pk, msk, ["role:doctor", "dept:surgery"])
    assert abe.decrypt(pk, key, abe.encrypt(pk, b"secret", POLICY)) == b"secret"


# A key whose attributes don't satisfy the policy gets nothing.
def test_wrong_attributes_fail():
    key = abe.keygen(pk, msk, ["role:researcher", "dept:cardiology"])
    assert abe.decrypt(pk, key, abe.encrypt(pk, b"secret", POLICY)) is None


# Two agents pooling their key parts (doctor from one, cardiology from the other) still cannot decrypt.
def test_collusion_fails():
    doctor = abe.keygen(pk, msk, ["role:doctor", "dept:surgery"])
    cardio = abe.keygen(pk, msk, ["role:nurse", "dept:cardiology"])
    pooled = {"D": doctor["D"], "attrs": {"role:doctor": doctor["attrs"]["role:doctor"],
                                          "dept:cardiology": cardio["attrs"]["dept:cardiology"]}}
    ct = abe.encrypt(pk, b"secret", "role:doctor and dept:cardiology")
    assert abe.decrypt(pk, pooled, ct) is None


# Broken policy strings are rejected instead of silently encrypting under the wrong rule.
@pytest.mark.parametrize("bad", ["", "role:a and", "(role:a or role:b", "role:a role:b", "and role:a"])
def test_bad_policy_rejected(bad):
    with pytest.raises(ValueError):
        abe.parse(bad)
