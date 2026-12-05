"""Public tests for DANE TLSA records."""

from __future__ import annotations

import hashlib

import pytest

from danetlsa import (
    STAGES,
    canonical_tlsa,
    check_association,
    check_records,
    digest_of,
    judge_policy,
    parse_owner,
    profile,
    run_tlsa,
)

CERT = {
    "cert_sha256": "a" * 64,
    "cert_sha512": "c" * 128,
    "spki_sha256": "b" * 64,
    "spki_sha512": "d" * 128,
}
DIGEST = {0: {1: "a" * 64, 2: "c" * 128}, 1: {1: "b" * 64, 2: "d" * 128}}


def record(usage=3, selector=1, matching=1, data=None):
    value = DIGEST[selector][matching] if data is None else data
    return {"usage": usage, "selector": selector, "matching": matching, "data": value}


def document(owner="_443._tcp.example.com", records=None, cert=None, chain=None):
    return {
        "owner": owner,
        "records": [record()] if records is None else list(records),
        "cert": dict(CERT) if cert is None else dict(cert),
        "chain": ["Acme Root"] if chain is None else list(chain),
    }


def checked(raw):
    return check_records(parse_owner(raw))


def associated(raw):
    return check_association(check_records(parse_owner(raw)))


def test_profile_canonical_bytes_and_digest():
    front = profile()
    assert front["stages"] == list(STAGES)
    assert front["usages"] == [0, 1, 2, 3]
    assert front["dane_usages"] == [2, 3]
    assert front["max_records"] == 4
    assert canonical_tlsa({"b": 1, "a": 2}) == b'{"a":2,"b":1}'
    parsed = parse_owner(document())
    assert parsed["state"] == "owner" and parsed["stages"] == ["owner"]
    assert parsed["port"] == 443 and parsed["proto"] == "tcp"
    assert digest_of(document()) == hashlib.sha256(canonical_tlsa(document())).hexdigest()
    with pytest.raises(ValueError):
        profile("lax")


def test_owner_and_record_fields():
    with pytest.raises(ValueError):
        parse_owner(document(owner="_0._tcp.example.com"))
    with pytest.raises(ValueError):
        parse_owner(document(owner="_70000._tcp.example.com"))
    with pytest.raises(ValueError):
        parse_owner(document(owner="_443._sctp.example.com"))
    with pytest.raises(ValueError):
        parse_owner(document(owner="443._tcp.example.com"))
    with pytest.raises(ValueError):
        parse_owner(document(owner="_443._tcp.example.com."))

    with pytest.raises(ValueError):
        checked(document(records=[record(matching=2, data="b" * 64)]))
    with pytest.raises(ValueError):
        checked(document(records=[record(data="B" * 64)]))
    with pytest.raises(ValueError):
        checked(document(records=[record(), record()]))
    with pytest.raises(ValueError):
        checked(document(records=[record(usage=0, selector=0), record(usage=1, selector=0), record(usage=2, selector=0), record(usage=3), record(usage=3, selector=0, matching=2, data="c" * 128)]))

    kept = checked(document(records=[record(usage=3, matching=2, data="d" * 128)]))
    assert kept["state"] == "record" and kept["stages"] == list(STAGES[:2])


def test_association_between_selector_and_digest():
    good = associated(document(records=[record(usage=3, selector=1, matching=1)]))
    assert good["state"] == "associated" and good["usages"] == [3]
    assert good["stages"] == list(STAGES[:3])

    full = associated(document(records=[record(usage=0, selector=0, matching=1)]))
    assert full["usages"] == [0]

    with pytest.raises(ValueError):
        check_association(
            check_records(
                parse_owner(document(records=[record(usage=3, selector=0, matching=1, data="b" * 64)]))
            )
        )
    with pytest.raises(ValueError):
        check_association(
            check_records(
                parse_owner(document(records=[record(usage=3, selector=1, matching=2, data="c" * 128)]))
            )
        )


def test_policy_uniformity_and_dane_anchor():
    mixed = document(records=[record(usage=3), record(usage=1)])
    with pytest.raises(ValueError):
        judge_policy(associated(mixed), "strict")
    soft = judge_policy(associated(mixed), "relaxed")
    assert soft["weak"] is True and soft["usages"] == [1, 3]

    pkix_only = document(records=[record(usage=1)])
    with pytest.raises(ValueError):
        judge_policy(associated(pkix_only), "strict")
    assert judge_policy(associated(pkix_only), "relaxed")["weak"] is True

    dane = judge_policy(associated(document()), "strict")
    assert dane["weak"] is False and dane["stages"] == list(STAGES[:4])


def test_run_stages_and_refusal_slices():
    out = run_tlsa(document(owner="_0._tcp.example.com"), "relaxed")
    assert out["stage"] == "owner" and out["stages"] == ["owner"]

    out = run_tlsa(document(records=[record(matching=2, data="b" * 64)]), "relaxed")
    assert out["stage"] == "record" and out["stages"] == list(STAGES[:2])

    out = run_tlsa(document(records=[record(selector=0, data="b" * 64)]), "relaxed")
    assert out["stage"] == "association" and out["stages"] == list(STAGES[:3])

    out = run_tlsa(document(records=[record(usage=1)]), "strict")
    assert out["stage"] == "policy" and out["stages"] == list(STAGES[:4])
    assert out["domain"] == "" and out["usages"] == []

    good = run_tlsa(document(), "strict")
    assert good["state"] == "accepted" and good["stages"] == list(STAGES)
    assert good["port"] == 443 and good["usages"] == [3]
    assert good["weak"] is False