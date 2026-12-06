import json
import os
import random
import tempfile

from resiliencemonitor import (compare, fingerprint, ks_test, log_decision,
                               oversight_summary, psi, verify)


def _sample(mu, n=3000, seed=0):
    r = random.Random(seed)
    return [r.gauss(mu, 1.0) for _ in range(n)]


def test_psi_is_small_for_same_distribution_and_large_for_shift():
    ref = _sample(0, seed=1)
    assert psi(ref, _sample(0, seed=2)) < 0.02
    assert psi(ref, _sample(1.0, seed=3)) > 0.25


def test_ks_test():
    same = ks_test(_sample(0, seed=1), _sample(0, seed=2))
    moved = ks_test(_sample(0, seed=1), _sample(0.5, seed=3))
    assert same["p_value"] > 0.01 and same["statistic"] < 0.05
    assert moved["p_value"] < 1e-6 and moved["statistic"] > 0.15
    assert ks_test([1, 2, 3], [1, 2, 3])["statistic"] == 0.0
    assert ks_test([1, 2, 3], [10, 11, 12])["statistic"] == 1.0


def test_compare_flags_only_the_drifted_feature():
    ref = {"stable": _sample(0, seed=1), "shifted": _sample(0, seed=4)}
    cur = {"stable": _sample(0, seed=2), "shifted": _sample(1.5, seed=5)}
    report = compare(ref, cur)
    status = {f["feature"]: f["status"] for f in report["features"]}
    assert status == {"stable": "ok", "shifted": "drift"}
    assert report["status"] == "drift"
    assert report["features"][0]["feature"] == "shifted"


def _log(path, key=None):
    log_decision(path, "credit-v3", "deny", {"income": 41000}, "days_overdue raised risk", key=key)
    log_decision(path, "credit-v3", "deny", {"income": 52000}, reviewer="a.khan",
                 override="approve", note="documents verified", key=key)
    log_decision(path, "credit-v3", "approve", {"income": 90000}, key=key)


def test_chain_verifies_and_never_stores_raw_input():
    path = os.path.join(tempfile.mkdtemp(), "log.jsonl")
    _log(path)
    result = verify(path)
    assert result["ok"] and result["entries"] == 3
    text = open(path, encoding="utf-8").read()
    assert "41000" not in text and fingerprint({"income": 41000}) in text
    assert oversight_summary(path) == {
        "credit-v3": {"decisions": 3, "reviewed": 1, "overridden": 1}}


def test_tampering_is_detected():
    path = os.path.join(tempfile.mkdtemp(), "log.jsonl")
    _log(path)
    lines = open(path, encoding="utf-8").read().splitlines()

    edited = json.loads(lines[0])
    edited["record"]["decision"] = "approve"
    with open(path, "w", encoding="utf-8") as fh:
        fh.write("\n".join([json.dumps(edited)] + lines[1:]) + "\n")
    assert not verify(path)["ok"]

    with open(path, "w", encoding="utf-8") as fh:  # delete the middle entry
        fh.write("\n".join([lines[0], lines[2]]) + "\n")
    assert not verify(path)["ok"]


def test_hmac_key_is_required_to_verify():
    path = os.path.join(tempfile.mkdtemp(), "log.jsonl")
    _log(path, key=b"secret")
    assert verify(path, key=b"secret")["ok"]
    assert not verify(path, key=b"other")["ok"]
    assert not verify(path)["ok"]


def test_override_requires_reviewer():
    path = os.path.join(tempfile.mkdtemp(), "log.jsonl")
    try:
        log_decision(path, "m", "deny", override="approve")
    except ValueError:
        return
    raise AssertionError("expected ValueError")
