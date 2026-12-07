"""Public acceptance tests for the provenance exercise (surface level)."""

from __future__ import annotations

import hashlib
import hmac
import json

from provforge import STAGES, canonical, intake, profile, run_attest, verify

KEYID = "build-key-1"
SECRET = "build-secret-0001"
S1 = "11" * 32
S2 = "22" * 32
S3 = "33" * 32
BUILDER = "https://ci.example.com/build"
SOURCE = "https://git.example.com/acme/app"
MATERIAL = "https://git.example.com/acme/lib"
NOW = "20261119T101500Z"
PREDICATE = "https://slsa.dev/provenance/v1"


def statement(
    subject=None,
    builder=BUILDER,
    ref="refs/tags/v1.4.2",
    materials=None,
    created="20261119T100000Z",
    started="20261119T095000Z",
    finished="20261119T100000Z",
):
    return {
        "subject": subject or [{"name": "pkg:pypi/acme-app@1.4.2", "digest": S1}],
        "builder": builder,
        "source": {"uri": SOURCE, "ref": ref, "digest": S3},
        "materials": [{"uri": MATERIAL, "digest": S2}] if materials is None else materials,
        "predicateType": PREDICATE,
        "createdOn": created,
        "invocation": {"startedOn": started, "finishedOn": finished},
    }


def policy(**over):
    base = {
        "builders": [BUILDER],
        "sources": [SOURCE],
        "subjects": {"pkg:pypi/acme-app@1.4.2": S1},
        "materials": [{"uri": MATERIAL, "digest": S2}],
        "maxAge": 86400,
        "now": NOW,
        "keys": {KEYID: SECRET},
    }
    base.update(over)
    return base


def bundle(stmt=None, **over):
    stmt = statement() if stmt is None else stmt
    text = json.dumps(stmt, sort_keys=True, separators=(",", ":"))
    sig = hmac.new(SECRET.encode(), text.encode(), hashlib.sha256).hexdigest()
    return {"statement": stmt, "envelope": {"keyid": KEYID, "sig": sig}, "policy": policy(**over)}


def test_profile_and_builder_identity():
    front = profile()
    assert front["stages"] == list(STAGES)
    assert front["predicate"] == PREDICATE
    assert front["max_age"] == 86400
    assert front["ref_prefix"] == "refs/tags/"

    good = run_attest(bundle())
    assert good["state"] == "accepted" and good["stage"] == "emit"
    assert good["stages"] == list(STAGES)
    assert good["subjects"][0]["digest"] == S1

    evil = run_attest(bundle(statement(builder=BUILDER + "-evil")))
    assert evil["state"] == "rejected" and evil["stage"] == "bind"
    assert evil["reason"] == "untrusted_builder"
    assert evil["subjects"] == []


def test_branch_ref_is_refused():
    out = run_attest(bundle(statement(ref="refs/heads/main")))
    assert out["state"] == "rejected" and out["stage"] == "bind"
    assert out["reason"] == "untrusted_ref"


def test_duplicate_subject_names_are_refused():
    subject = [
        {"name": "pkg:pypi/acme-app@1.4.2", "digest": S1},
        {"name": "pkg:pypi/acme-app@1.4.2", "digest": S2},
    ]
    out = run_attest(bundle(statement(subject=subject)))
    assert out["state"] == "rejected" and out["stage"] == "bind"
    assert out["reason"] == "duplicate_subject"


def test_stale_provenance_is_refused():
    out = run_attest(
        bundle(statement(created="20261117T100000Z", started="20261117T095000Z", finished="20261117T100000Z"))
    )
    assert out["state"] == "rejected" and out["stage"] == "bind"
    assert out["reason"] == "stale_provenance"


def test_subject_name_must_match_its_digest():
    subject = [{"name": "pkg:pypi/acme-other@9.9.9", "digest": S1}]
    out = run_attest(bundle(statement(subject=subject)))
    assert out["state"] == "rejected" and out["stage"] == "bind"
    assert out["reason"] == "subject_mismatch"
    assert out["subjects"] == [] and out["audit"] == []