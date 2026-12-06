"""auditchain - tamper-evident log of AI-assisted decisions and human oversight.

Each entry records which model decided what, a fingerprint of the input (not
the input itself), the explanation given, and any human review or override.
Entries are chained by hash: every entry commits to the one before it, so
editing, deleting or reordering past entries is detected by ``verify``.

With a secret key (environment variable AUDITCHAIN_KEY) the chain uses
HMAC-SHA256, so someone without the key cannot rewrite the log and recompute
the hashes. Without a key the chain detects accidental or casual modification
only. Truncation of the newest entries is not detectable from the file alone:
record the latest hash somewhere else (a ticket, another system) periodically.
"""
from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
import sys
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

GENESIS = "0" * 64


def _canonical(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def fingerprint(obj: Any) -> str:
    """SHA-256 of the canonical JSON of ``obj``; lets the log reference an
    input without storing personal or confidential data."""
    return hashlib.sha256(_canonical(obj)).hexdigest()


def _digest(body: Dict, key: Optional[bytes]) -> str:
    data = _canonical(body)
    return hmac.new(key, data, hashlib.sha256).hexdigest() if key else hashlib.sha256(data).hexdigest()


def read_entries(path: str) -> List[Dict]:
    if not os.path.exists(path):
        return []
    with open(path, encoding="utf-8") as fh:
        return [json.loads(line) for line in fh if line.strip()]


def append(path: str, record: Dict, key: Optional[bytes] = None,
           timestamp: Optional[str] = None) -> Dict:
    """Append ``record`` to the log at ``path`` and return the full entry."""
    entries = read_entries(path)
    body = {
        "index": len(entries),
        "timestamp": timestamp or datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "prev_hash": entries[-1]["hash"] if entries else GENESIS,
        "record": record,
    }
    entry = {**body, "hash": _digest(body, key)}
    with open(path, "a", encoding="utf-8") as fh:
        fh.write(json.dumps(entry, sort_keys=True, ensure_ascii=False) + "\n")
    return entry


def log_decision(path: str, model: str, decision: str, model_input: Any = None,
                 explanation: Optional[str] = None, reviewer: Optional[str] = None,
                 override: Optional[str] = None, note: Optional[str] = None,
                 key: Optional[bytes] = None) -> Dict:
    """Record one decision. ``override`` is the final outcome when a human
    reviewer changed the model's decision."""
    if override and not reviewer:
        raise ValueError("an override must name the reviewer who made it")
    record: Dict[str, Any] = {"model": model, "decision": decision}
    if model_input is not None:
        record["input_sha256"] = fingerprint(model_input)
    if explanation:
        record["explanation"] = explanation
    if reviewer:
        record["human_review"] = {"reviewer": reviewer, "override": override, "note": note}
    return append(path, record, key)


def verify(path: str, key: Optional[bytes] = None) -> Dict:
    """Check every hash and link. Returns ``{"ok", "entries", "problems"}``."""
    problems: List[str] = []
    prev = GENESIS
    count = 0
    try:
        entries = read_entries(path)
    except json.JSONDecodeError as exc:
        return {"ok": False, "entries": 0, "problems": [f"unreadable line: {exc}"]}
    for pos, entry in enumerate(entries):
        count += 1
        body = {k: entry.get(k) for k in ("index", "timestamp", "prev_hash", "record")}
        if entry.get("index") != pos:
            problems.append(f"entry {pos}: index is {entry.get('index')} (missing or reordered entry)")
        if entry.get("prev_hash") != prev:
            problems.append(f"entry {pos}: does not link to the previous entry")
        if not hmac.compare_digest(str(entry.get("hash")), _digest(body, key)):
            problems.append(f"entry {pos}: content does not match its hash (modified, or wrong key)")
        prev = entry.get("hash")
    return {"ok": not problems, "entries": count, "problems": problems,
            "head": prev if count else None}


def oversight_summary(path: str) -> Dict:
    """How often humans reviewed and overrode the model, per model."""
    out: Dict[str, Dict[str, int]] = {}
    for e in read_entries(path):
        r = e["record"]
        s = out.setdefault(r.get("model", "?"), {"decisions": 0, "reviewed": 0, "overridden": 0})
        s["decisions"] += 1
        review = r.get("human_review")
        if review:
            s["reviewed"] += 1
            s["overridden"] += bool(review.get("override"))
    return out


def _key() -> Optional[bytes]:
    value = os.environ.get("AUDITCHAIN_KEY")
    return value.encode("utf-8") if value else None


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="auditchain", description=__doc__.split("\n\n")[0])
    sub = p.add_subparsers(dest="cmd", required=True)

    lg = sub.add_parser("log", help="append a decision")
    lg.add_argument("--file", required=True)
    lg.add_argument("--model", required=True, help="model name and version")
    lg.add_argument("--decision", required=True)
    lg.add_argument("--input-file", help="JSON file with the model input (only its hash is stored)")
    lg.add_argument("--explanation")
    lg.add_argument("--reviewer", help="person who reviewed the decision")
    lg.add_argument("--override", help="final outcome if the reviewer changed the decision")
    lg.add_argument("--note")

    for name, text in (("verify", "check the integrity of a log"),
                       ("summary", "human oversight statistics per model"),
                       ("show", "print the entries")):
        s = sub.add_parser(name, help=text)
        s.add_argument("--file", required=True)

    args = p.parse_args(argv)
    try:
        if args.cmd == "log":
            model_input = None
            if args.input_file:
                with open(args.input_file, encoding="utf-8") as fh:
                    model_input = json.load(fh)
            e = log_decision(args.file, args.model, args.decision, model_input,
                             args.explanation, args.reviewer, args.override, args.note, _key())
            print(f"entry {e['index']} appended, hash {e['hash'][:16]}...")
        elif args.cmd == "verify":
            if not os.path.exists(args.file):
                raise ValueError(f"{args.file} does not exist")
            result = verify(args.file, _key())
            if result["ok"]:
                print(f"OK: {result['entries']} entries, chain intact"
                      f"{' (HMAC verified)' if _key() else ''}")
                if result["head"]:
                    print(f"head hash: {result['head']}")
                return 0
            print(f"FAILED: {len(result['problems'])} problem(s)")
            for prob in result["problems"]:
                print(f"  {prob}")
            return 1
        elif args.cmd == "summary":
            for model, s in oversight_summary(args.file).items():
                print(f"{model}: {s['decisions']} decisions, {s['reviewed']} reviewed by a human, "
                      f"{s['overridden']} overridden")
        else:
            for e in read_entries(args.file):
                print(json.dumps(e, ensure_ascii=False))
    except (ValueError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
