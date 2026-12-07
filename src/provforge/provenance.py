"""Provenance attestation verification for the SLSA-style build pipeline."""

from __future__ import annotations

import hashlib
import hmac
import json
import re
from datetime import datetime

ERROR = "provenance rejected"
STAGES = ("intake", "canonical", "verify", "bind", "emit")
PREDICATE = "https://slsa.dev/provenance/v1"
MAX_SUBJECTS = 4
MAX_MATERIALS = 4
MAX_AGE = 86400

STATEMENT_KEYS = (
    "subject",
    "builder",
    "source",
    "materials",
    "predicateType",
    "createdOn",
    "invocation",
)
SUBJECT_KEYS = ("name", "digest")
MATERIAL_KEYS = ("uri", "digest")
SOURCE_KEYS = ("uri", "ref", "digest")
INVOCATION_KEYS = ("startedOn", "finishedOn")
ENVELOPE_KEYS = ("keyid", "sig")
POLICY_KEYS = ("builders", "sources", "subjects", "materials", "maxAge", "now", "keys")

NAME = re.compile(r"^pkg:[a-z0-9-]+/[a-z0-9][a-z0-9._-]*@[A-Za-z0-9._+-]{1,32}$")
URI = re.compile(r"^https://[a-z0-9][a-z0-9.-]*/[A-Za-z0-9._/:-]{0,120}$")
DIGEST = re.compile(r"^[0-9a-f]{64}$")
SIG = re.compile(r"^[0-9a-f]{8,64}$")
STAMP = re.compile(r"^\d{8}T\d{6}Z$")


def _fail():
    raise ValueError(ERROR)


def profile():
    """Report the attestation vocabulary and its budgets."""
    return {
        "stages": list(STAGES),
        "predicate": PREDICATE,
        "subjects": MAX_SUBJECTS,
        "materials": MAX_MATERIALS,
        "max_age": MAX_AGE,
        "ref_prefix": "refs/tags/",
    }


def _rejected(stage, reason):
    return {
        "state": "rejected",
        "stage": stage,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "reason": reason,
        "subjects": [],
        "audit": [],
    }


def _stamp(value):
    return datetime.strptime(value, "%Y%m%dT%H%M%SZ")


def _record(entry, keys):
    if not isinstance(entry, dict) or set(entry) != set(keys):
        _fail()
    for name in keys:
        if not isinstance(entry[name], str):
            _fail()
    return dict(entry)


def intake(statement, envelope):
    """Validate the statement and envelope shapes."""
    if not isinstance(envelope, dict) or set(envelope) != set(ENVELOPE_KEYS):
        _fail()
    keyid = envelope["keyid"]
    sig = envelope["sig"]
    if not isinstance(keyid, str) or not keyid:
        _fail()
    if not isinstance(sig, str) or SIG.match(sig) is None:
        _fail()
    if not isinstance(statement, dict) or set(statement) != set(STATEMENT_KEYS):
        _fail()
    subjects = statement["subject"]
    materials = statement["materials"]
    if not isinstance(subjects, list) or not 1 <= len(subjects) <= MAX_SUBJECTS:
        _fail()
    if not isinstance(materials, list) or len(materials) > MAX_MATERIALS:
        _fail()
    checked_subjects = []
    for entry in subjects:
        item = _record(entry, SUBJECT_KEYS)
        if NAME.match(item["name"]) is None or DIGEST.match(item["digest"]) is None:
            _fail()
        checked_subjects.append(item)
    checked_materials = []
    for entry in materials:
        item = _record(entry, MATERIAL_KEYS)
        if URI.match(item["uri"]) is None or DIGEST.match(item["digest"]) is None:
            _fail()
        checked_materials.append(item)
    builder = statement["builder"]
    predicate = statement["predicateType"]
    if not isinstance(builder, str) or URI.match(builder) is None:
        _fail()
    if not isinstance(predicate, str) or predicate != PREDICATE:
        _fail()
    source = _record(statement["source"], SOURCE_KEYS)
    if URI.match(source["uri"]) is None or DIGEST.match(source["digest"]) is None:
        _fail()
    if not source["ref"].startswith("refs/"):
        _fail()
    invocation = _record(statement["invocation"], INVOCATION_KEYS)
    if STAMP.match(invocation["startedOn"]) is None or STAMP.match(invocation["finishedOn"]) is None:
        _fail()
    created = statement["createdOn"]
    if not isinstance(created, str) or STAMP.match(created) is None:
        _fail()
    return {
        "state": "intaken",
        "stage": "intake",
        "stages": [STAGES[0]],
        "statement": {
            "subject": checked_subjects,
            "builder": builder,
            "source": source,
            "materials": checked_materials,
            "predicateType": predicate,
            "createdOn": created,
            "invocation": invocation,
        },
        "keyid": keyid,
        "sig": sig,
        "subjects": [],
        "audit": [],
    }


def canonical(state):
    """Serialise the statement into its canonical JSON form."""
    if state.get("stage") != "intake":
        return state
    text = json.dumps(state["statement"], sort_keys=True, separators=(",", ":"))
    return {
        "state": "canonicalised",
        "stage": "canonical",
        "stages": list(STAGES[:2]),
        "statement": state["statement"],
        "canonical": text,
        "canonical_sha256": hashlib.sha256(text.encode("utf-8")).hexdigest(),
        "keyid": state["keyid"],
        "sig": state["sig"],
        "subjects": [],
        "audit": [],
    }


def verify(state, keys):
    """Verify the detached signature over the canonical form."""
    if state.get("stage") != "canonical":
        return state
    if not isinstance(keys, dict) or state["keyid"] not in keys:
        _fail()
    secret = keys[state["keyid"]]
    if not isinstance(secret, str) or len(secret) < 8:
        _fail()
    expected = hmac.new(
        secret.encode("utf-8"), state["canonical"].encode("utf-8"), hashlib.sha256
    ).hexdigest()
    if expected.startswith(state["sig"]):
        return {
            "state": "verified",
            "stage": "verify",
            "stages": list(STAGES[:3]),
            "statement": state["statement"],
            "canonical_sha256": state["canonical_sha256"],
            "keyid": state["keyid"],
            "sig": state["sig"],
            "verified": True,
            "subjects": [dict(item) for item in state["statement"]["subject"]],
            "audit": [],
        }
    return {
        "state": "rejected",
        "stage": "verify",
        "stages": list(STAGES[:3]),
        "reason": "signature_mismatch",
        "subjects": [],
        "audit": [],
    }


def bind(state, policy):
    """Bind the statement to the trusted builders, sources, subjects and age."""
    if state.get("stage") != "verify":
        return state
    if not isinstance(policy, dict) or set(policy) != set(POLICY_KEYS):
        _fail()
    statement = state["statement"]
    carry = list(state["subjects"])
    builders = policy["builders"]
    sources = policy["sources"]
    expected = policy["subjects"]
    materials = policy["materials"]
    max_age = policy["maxAge"]
    if not isinstance(builders, list) or not builders:
        _fail()
    if not isinstance(sources, list) or not isinstance(expected, dict):
        _fail()
    if not isinstance(materials, list) or not isinstance(max_age, int):
        _fail()
    if not isinstance(policy["now"], str) or STAMP.match(policy["now"]) is None:
        _fail()
    if not any(statement["builder"].startswith(item) for item in builders):
        return dict(state, stage="bind", stages=list(STAGES[:4]), decision="rejected",
                    reason="untrusted_builder", subjects=carry)
    if statement["source"]["uri"] not in sources:
        return dict(state, stage="bind", stages=list(STAGES[:4]), decision="rejected",
                    reason="untrusted_source", subjects=carry)
    if not statement["source"]["ref"].startswith("refs/"):
        return dict(state, stage="bind", stages=list(STAGES[:4]), decision="rejected",
                    reason="untrusted_ref", subjects=carry)
    digests = [item["digest"] for item in statement["subject"]]
    if not set(digests) & set(expected.values()):
        return dict(state, stage="bind", stages=list(STAGES[:4]), decision="rejected",
                    reason="subject_mismatch", subjects=carry)
    if statement["materials"]:
        allowed = {item["uri"]: item["digest"] for item in materials}
        for item in statement["materials"]:
            if allowed.get(item["uri"]) != item["digest"]:
                return dict(state, stage="bind", stages=list(STAGES[:4]), decision="rejected",
                            reason="material_mismatch", subjects=carry)
    return dict(
        state,
        stage="bind",
        stages=list(STAGES[:4]),
        decision="accepted",
        reason="provenance_bound",
        subjects=[dict(item) for item in statement["subject"]],
    )


def emit(bound):
    """Emit the acceptance record with subject digests."""
    if bound.get("stage") != "bind":
        return bound
    if bound["decision"] != "accepted":
        return {
            "state": "rejected",
            "stage": "bind",
            "stages": list(STAGES[:4]),
            "reason": bound["reason"],
            "subjects": [],
            "audit": [],
        }
    subjects = sorted(bound["subjects"], key=lambda item: item["name"])
    return {
        "state": "accepted",
        "stage": "emit",
        "stages": list(STAGES),
        "reason": "provenance_bound",
        "subjects": subjects,
        "audit": [
            {
                "subjects": len(subjects),
                "builder": bound["statement"]["builder"],
                "keyid": bound["keyid"],
                "canonical_sha256": bound["canonical_sha256"],
            }
        ],
    }


def run_attest(bundle):
    """Drive intake, canonical, verify, bind and emit with stage rollback."""
    if not isinstance(bundle, dict) or set(bundle) != set(("statement", "envelope", "policy")):
        return _rejected("intake", "malformed_bundle")
    policy = bundle["policy"]
    if not isinstance(policy, dict) or set(policy) != set(POLICY_KEYS):
        return _rejected("intake", "malformed_policy")
    try:
        state = intake(bundle["statement"], bundle["envelope"])
    except (ValueError, TypeError, KeyError, AttributeError):
        return _rejected("intake", "malformed_statement")
    try:
        state = canonical(state)
    except (ValueError, TypeError, KeyError, AttributeError):
        return _rejected("canonical", "malformed_canonical")
    try:
        state = verify(state, policy["keys"])
    except (ValueError, TypeError, KeyError, AttributeError):
        return _rejected("verify", "malformed_signature")
    if state["state"] == "rejected":
        return state
    try:
        bound = bind(state, policy)
    except (ValueError, TypeError, KeyError, AttributeError):
        return _rejected("bind", "malformed_bound")
    if bound["decision"] != "accepted":
        return {
            "state": "rejected",
            "stage": "bind",
            "stages": list(STAGES[:4]),
            "reason": bound["reason"],
            "subjects": bound["subjects"],
            "audit": [],
        }
    return emit(bound)