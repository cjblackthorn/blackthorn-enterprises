#!/usr/bin/env python3
"""Fail-closed classification of one privately verified public analytics identifier.

No rule is disabled. Only redacted scanner records with exact verified source
evidence are exempted. Never emit raw records, file names, or source text.
"""
import argparse
import hashlib
import json
import pathlib
import re
import subprocess

FIELD_NOTES = "cjblackthorn.github.io"

def digest(value):
    return hashlib.sha256(value.encode("utf-8")).hexdigest()

def relative_path(raw, root, mode):
    if not isinstance(raw, str) or not raw:
        raise ValueError("invalid path")
    if raw.startswith("/repo/"):
        raw = raw[len("/repo/"):]
    elif mode == "dir" and raw.startswith(root.name + "/"):
        raw = raw[len(root.name) + 1:]
    path = pathlib.PurePosixPath(raw)
    if path.is_absolute() or ".." in path.parts or "." in path.parts or "\\" in raw:
        raise ValueError("invalid path")
    return path.as_posix()

def classified(record, root, mode, repo, policy):
    if not isinstance(record, dict) or repo != FIELD_NOTES or record.get("RuleID") != "generic-api-key":
        return False
    try:
        relative = relative_path(record["File"], root, mode)
        if digest(relative) != policy["file_sha256"]:
            return False
        start, end = record["StartLine"], record["EndLine"]
        first, last = record["StartColumn"], record["EndColumn"]
        if any(type(n) is not int or n < 1 for n in (start, end, first, last)) or start != end or first > last:
            return False
        if mode == "git":
            commit = record["Commit"]
            if not isinstance(commit, str) or not re.fullmatch(r"[0-9a-f]{40}", commit):
                return False
            data = subprocess.check_output(["git", "-C", str(root), "show", commit + ":" + relative], stderr=subprocess.DEVNULL)
        else:
            p = (root / relative).resolve(strict=True)
            if not p.is_relative_to(root) or not p.is_file():
                return False
            data = p.read_bytes()
        line = data.decode("utf-8").splitlines()[start - 1]
        if last > len(line) or "data-cf-beacon" not in line:
            return False
        return digest(line[first-1:last]) == policy["match_sha256"]
    except (OSError, ValueError, KeyError, TypeError, IndexError, subprocess.SubprocessError):
        return False

def evaluate(code, report, root, mode, repo, policy):
    if code not in (0, 1):
        return 2, 0, 0
    try:
        if not report.is_file():
            return (2, 0, 0) if code == 1 else (0, 0, 0)
        records = json.loads(report.read_text(encoding="utf-8"))
        if records is None:
            records = []
        if not isinstance(records, list) or any(not isinstance(r, dict) for r in records):
            return 2, 0, 0
        if bool(records) != (code == 1):
            return 2, 0, 0
        if not all(isinstance(policy.get(k), str) and re.fullmatch(r"[0-9a-f]{64}", policy[k]) for k in ("file_sha256", "match_sha256")):
            return 2, 0, 0
        accepted = sum(classified(r, root, mode, repo, policy) for r in records)
        remaining = len(records) - accepted
        return (1 if remaining else 0), accepted, remaining
    except (OSError, ValueError, TypeError):
        return 2, 0, 0

def main():
    p = argparse.ArgumentParser()
    p.add_argument("--code", type=int, required=True)
    p.add_argument("--report", type=pathlib.Path, required=True)
    p.add_argument("--root", type=pathlib.Path, required=True)
    p.add_argument("--mode", choices=("dir", "git"), required=True)
    p.add_argument("--repo", required=True)
    args = p.parse_args()
    try:
        policy = json.loads(pathlib.Path(__file__).with_name("verified-analytics.json").read_text())
        result, accepted, remaining = evaluate(args.code, args.report, args.root.resolve(strict=True), args.mode, args.repo, policy)
    except (OSError, ValueError, TypeError):
        result, accepted, remaining = 2, 0, 0
    if result == 2:
        print("::error title=Secret scan incomplete::Scanner or classification evidence invalid. No clean claim can be made.")
    elif result == 1:
        print(f"::error title=Unclassified findings::Verified benign observations: {accepted}; unresolved findings: {remaining}. Review privately.")
    else:
        print(f"PASS: Gitleaks default rules; verified benign observations: {accepted}; unresolved findings: 0.")
    return result

if __name__ == "__main__":
    raise SystemExit(main())
