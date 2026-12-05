"""DANE TLSA records: owner names, record fields, associations and policy."""

from __future__ import annotations

import hashlib
import json

ERROR = "tlsa refused"
STAGES = ("owner", "record", "association", "policy", "verdict")
POLICIES = ("strict", "relaxed")
DEFAULT_POLICY = "strict"
USAGES = (0, 1, 2, 3)
DANE_USAGES = (2, 3)
PKIX_USAGES = (0, 1)
SELECTORS = (0, 1)
MATCHING = (1, 2)
PROTOS = ("tcp", "udp")
MAX_RECORDS = 4
MAX_CHAIN = 3
DIGEST_LENGTH = {1: 64, 2: 128}
DIGEST_FIELD = {1: "sha256", 2: "sha512"}
CERT_FIELDS = ("cert_sha256", "cert_sha512", "spki_sha256", "spki_sha512")


def _text(value, limit):
    if not isinstance(value, str) or not value.isascii():
        raise ValueError(ERROR)
    if not 1 <= len(value) <= limit:
        raise ValueError(ERROR)
    return value


def _int(value, low, high):
    if not isinstance(value, int) or isinstance(value, bool):
        raise ValueError(ERROR)
    if not low <= value <= high:
        raise ValueError(ERROR)
    return value


def _digest(value, length):
    text = _text(value, length)
    if len(text) != length:
        raise ValueError(ERROR)
    if any(char not in "0123456789abcdef" for char in text):
        raise ValueError(ERROR)
    return text


def canonical_tlsa(raw):
    """Serialize a TLSA input into the bytes a resolver cache compares."""
    return json.dumps(
        raw, ensure_ascii=True, sort_keys=True, separators=(",", ":")
    ).encode("ascii")


def digest_of(raw):
    """Derive the lowercase hexadecimal digest of a TLSA input."""
    return hashlib.sha256(canonical_tlsa(raw)).hexdigest()


def profile(policy=DEFAULT_POLICY):
    """Report the TLSA vocabulary and the record budgets."""
    if policy not in POLICIES:
        raise ValueError(ERROR)
    return {
        "policy": policy,
        "policies": list(POLICIES),
        "usages": list(USAGES),
        "dane_usages": list(DANE_USAGES),
        "selectors": list(SELECTORS),
        "matching": list(MATCHING),
        "protos": list(PROTOS),
        "max_records": MAX_RECORDS,
        "max_chain": MAX_CHAIN,
        "stages": list(STAGES),
    }


def parse_owner(raw):
    """Validate the owner name, the certificate digests and the chain."""
    if not isinstance(raw, dict) or set(raw) != {"owner", "records", "cert", "chain"}:
        raise ValueError(ERROR)
    owner = _text(raw["owner"], 96)
    if owner.endswith("."):
        raise ValueError(ERROR)
    labels = owner.split(".")
    if len(labels) < 4 or not labels[0].startswith("_"):
        raise ValueError(ERROR)
    port = labels[0][1:]
    if not port.isdigit():
        raise ValueError(ERROR)
    _int(int(port), 1, 65535)
    proto = labels[1]
    if not proto.startswith("_"):
        raise ValueError(ERROR)
    if proto[1:] not in PROTOS:
        raise ValueError(ERROR)
    domain = ".".join(labels[2:])
    if domain != domain.lower() or domain.count(".") < 1:
        raise ValueError(ERROR)
    cert = raw["cert"]
    if not isinstance(cert, dict) or set(cert) != set(CERT_FIELDS):
        raise ValueError(ERROR)
    cleaned_cert = {}
    for name in CERT_FIELDS:
        cleaned_cert[name] = _digest(cert[name], 64 if name.endswith("sha256") else 128)
    chain = raw["chain"]
    if not isinstance(chain, list) or not 1 <= len(chain) <= MAX_CHAIN:
        raise ValueError(ERROR)
    for item in chain:
        _text(item, 64)
    records = raw["records"]
    if not isinstance(records, list):
        raise ValueError(ERROR)
    return {
        "state": "owner",
        "stage": "owner",
        "stages": list(STAGES[:1]),
        "port": int(port),
        "proto": proto[1:],
        "domain": domain,
        "source": raw,
        "cert": cleaned_cert,
        "chain": list(chain),
        "records": [],
        "usages": [],
        "weak": False,
        "policy": DEFAULT_POLICY,
    }


def check_records(state):
    """Check the TLSA record fields, digests and uniqueness."""
    if state.get("state") != "owner":
        return state
    raw = state["source"]["records"]
    if not 1 <= len(raw) <= MAX_RECORDS:
        raise ValueError(ERROR)
    records = []
    seen = []
    for item in raw:
        if not isinstance(item, dict) or set(item) != {"usage", "selector", "matching", "data"}:
            raise ValueError(ERROR)
        usage = _int(item["usage"], 0, 3)
        selector = _int(item["selector"], 0, 1)
        matching = _int(item["matching"], 1, 2)
        data = _digest(item["data"], DIGEST_LENGTH[matching])
        key = (usage, selector, matching, data)
        if key in seen:
            raise ValueError(ERROR)
        seen.append(key)
        records.append(
            {"usage": usage, "selector": selector, "matching": matching, "data": data}
        )
    out = dict(state)
    out["records"] = sorted(
        records, key=lambda entry: (entry["usage"], entry["selector"], entry["matching"])
    )
    out["state"] = "record"
    out["stage"] = "record"
    out["stages"] = list(STAGES[:2])
    return out


def check_association(state):
    """Check every record digest against the certificate material."""
    if state.get("state") != "record":
        return state
    for item in state["records"]:
        side = "cert" if item["selector"] == 0 else "spki"
        field = "%s_%s" % (side, DIGEST_FIELD[item["matching"]])
        if item["data"] != state["cert"][field]:
            raise ValueError(ERROR)
    out = dict(state)
    out["usages"] = sorted({item["usage"] for item in state["records"]})
    out["state"] = "associated"
    out["stage"] = "association"
    out["stages"] = list(STAGES[:3])
    return out


def judge_policy(state, policy=DEFAULT_POLICY):
    """Judge usage uniformity, the DANE anchor and the weak flag."""
    if policy not in POLICIES:
        raise ValueError(ERROR)
    if state.get("state") != "associated":
        return state
    usages = state["usages"]
    if policy == "strict":
        # Strict mode: every record must share one usage, and that usage must
        # be one of the two DANE usages (DANE-TA=2, DANE-EE=3). Pure PKIX
        # usages (0, 1) and mixed usage sets are refused.
        if len(usages) != 1 or usages[0] not in DANE_USAGES:
            raise ValueError(ERROR)
    weak = len(usages) != 1 or not any(usage == 3 for usage in usages)
    out = dict(state)
    out["weak"] = weak
    out["policy"] = policy
    out["state"] = "judged"
    out["stage"] = "policy"
    out["stages"] = list(STAGES[:4])
    return out


def _refuse(stage, reason):
    return {
        "state": "rejected",
        "stage": stage,
        "reason": reason,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "domain": "",
        "usages": [],
        "weak": False,
    }


def run_tlsa(raw, policy=DEFAULT_POLICY):
    """Walk owner, record, association, policy and verdict."""
    if policy not in POLICIES:
        raise ValueError(ERROR)
    try:
        parsed = parse_owner(raw)
    except ValueError:
        return _refuse("owner", "owner_malformed")
    try:
        checked = check_records(parsed)
    except ValueError:
        return _refuse("record", "record_refused")
    try:
        associated = check_association(checked)
    except ValueError:
        return _refuse("association", "association_refused")
    try:
        judged = judge_policy(associated, policy)
    except ValueError:
        return _refuse("policy", "policy_denied")
    return {
        "state": "accepted",
        "stage": "verdict",
        "reason": "",
        "stages": list(STAGES),
        "domain": judged["domain"],
        "port": judged["port"],
        "usages": list(judged["usages"]),
        "weak": judged["weak"],
        "policy": policy,
    }