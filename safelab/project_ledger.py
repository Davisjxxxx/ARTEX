"""Local operator ledger: URL enrollment and integrity observation comparison.

No network, agent invocation, execution authorization or remote IAM. Imported
reports are unverified operator-supplied data, not proof of system integrity.
"""
import argparse
import hashlib
import json
import os
import re
import sqlite3
import stat
import sys
import time
from pathlib import Path

from url_check import HEADERS, parse_target

MODE = "MANUAL_PUBLIC_HTTPS_HEAD"
LIMIT = 16384
SCHEMA = "safelab-ledger-v1"


def digest(url):
    return hashlib.sha256(url.encode("ascii")).hexdigest()


def project_id(value):
    if not isinstance(value, str) or not re.fullmatch(r"[a-z][a-z0-9-]{0,63}", value):
        raise ValueError("invalid project identifier")
    return value


def clean_label(value):
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9 ._:/-]{1,100}", value):
        raise ValueError("invalid non-sensitive label")
    return value


def unique_keys(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON key")
        result[key] = value
    return result


def read_report(stream):
    raw = stream.read(LIMIT + 1)
    if len(raw) > LIMIT:
        raise ValueError("report too large")
    return json.loads(raw, object_pairs_hook=unique_keys)


def validate_report(report, url):
    common = {"mode", "release_authorized", "integrity_verified", "verdict", "target_sha256"}
    if (type(report) is not dict or report.get("mode") != MODE
            or report.get("release_authorized") is not False
            or report.get("integrity_verified") is not False
            or report.get("target_sha256") != digest(url)):
        raise ValueError("invalid or mismatched observation")
    if report.get("verdict") == "HOLD":
        if set(report) != common | {"reason"} or report["reason"] != "target_rejected_or_connection_failed":
            raise ValueError("invalid HOLD observation")
    elif report.get("verdict") == "OBSERVED_ONLY":
        if (set(report) != common | {"tls", "http_status", "headers", "redirect_followed"}
                or report["tls"] != "certificate_and_hostname_validated"
                or report["redirect_followed"] is not False
                or type(report["http_status"]) is not int or not 100 <= report["http_status"] <= 599
                or type(report["headers"]) is not dict or set(report["headers"]) != set(HEADERS)
                or any(type(v) is not str or v not in ("present", "missing") for v in report["headers"].values())):
            raise ValueError("invalid HTTPS observation")
    else:
        raise ValueError("unknown verdict")
    return json.dumps(report, sort_keys=True, separators=(",", ":"))


def open_ledger(directory):
    directory = Path(directory).expanduser()
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    info = directory.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise ValueError("state directory must be private and owned by the local user")
    path = directory / "ledger.sqlite3"
    try:
        fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
        os.close(fd)
    except FileExistsError:
        pass
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077 or info.st_nlink != 1:
        raise ValueError("invalid local ledger file")
    db = sqlite3.connect(path, timeout=5)
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA foreign_keys=ON")
    db.executescript("""
        CREATE TABLE IF NOT EXISTS projects (
            id TEXT PRIMARY KEY, url TEXT NOT NULL, revision INTEGER NOT NULL,
            expiry INTEGER NOT NULL, revoked INTEGER NOT NULL CHECK(revoked IN (0,1)),
            reference TEXT NOT NULL, baseline INTEGER);
        CREATE TABLE IF NOT EXISTS observations (
            id INTEGER PRIMARY KEY, project TEXT NOT NULL REFERENCES projects(id),
            imported INTEGER NOT NULL, revision INTEGER NOT NULL, grant_state TEXT NOT NULL,
            deployment TEXT NOT NULL, report TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS events (
            id INTEGER PRIMARY KEY, project TEXT NOT NULL REFERENCES projects(id),
            at INTEGER NOT NULL, kind TEXT NOT NULL, details TEXT NOT NULL);
    """)
    return db


def grant_state(row, now):
    return "REVOKED" if row["revoked"] else ("EXPIRED" if now >= row["expiry"] else "SELF_ATTESTED_ACTIVE")


def get_project(db, key):
    row = db.execute("SELECT * FROM projects WHERE id=?", (project_id(key),)).fetchone()
    if row is None:
        raise ValueError("unknown project")
    return row


def audit(db, key, now, kind, details):
    db.execute("INSERT INTO events(project,at,kind,details) VALUES(?,?,?,?)",
               (key, now, kind, json.dumps(details, sort_keys=True)))


def register(db, key, url, days, reference, now, confirmed):
    project_id(key)
    parse_target(url)
    if confirmed is not True or type(days) is not int or not 1 <= days <= 90:
        raise ValueError("explicit ownership acknowledgment and 1-90 days required")
    reference = clean_label(reference)
    with db:
        db.execute("INSERT INTO projects VALUES(?,?,1,?,0,?,NULL)", (key, url, now + days * 86400, reference))
        audit(db, key, now, "ENROLL", {"revision": 1, "reference": reference, "expiry": now + days * 86400})


def revise(db, key, days, reference, now, confirmed, revoke=False):
    if confirmed is not True or (not revoke and (type(days) is not int or not 1 <= days <= 90)):
        raise ValueError("explicit operator acknowledgment and valid duration required")
    reference = clean_label(reference)
    with db:
        db.execute("BEGIN IMMEDIATE")
        previous = get_project(db, key)
        revision = previous["revision"] + 1
        expiry = now if revoke else now + days * 86400
        db.execute("UPDATE projects SET revision=?,expiry=?,revoked=?,reference=? WHERE id=?",
                   (revision, expiry, int(revoke), reference, key))
        audit(db, key, now, "REVOKE" if revoke else "RENEW", {
            "old_revision": previous["revision"], "old_expiry": previous["expiry"],
            "old_revoked": bool(previous["revoked"]), "old_reference": previous["reference"],
            "revision": revision, "expiry": expiry, "reference": reference})


def record(db, key, report, deployment, now):
    deployment = clean_label(deployment)
    with db:
        db.execute("BEGIN IMMEDIATE")
        row = get_project(db, key)
        payload = validate_report(report, row["url"])
        cur = db.execute("INSERT INTO observations(project,imported,revision,grant_state,deployment,report) VALUES(?,?,?,?,?,?)",
                         (key, now, row["revision"], grant_state(row, now), deployment, payload))
        audit(db, key, now, "IMPORT_UNVERIFIED", {"observation": cur.lastrowid})
        return cur.lastrowid


def observation(db, key, number):
    row = db.execute("SELECT * FROM observations WHERE project=? AND id=?", (key, number)).fetchone()
    if row is None:
        raise ValueError("unknown observation for project")
    return row


def set_baseline(db, key, number, now, confirmed):
    if confirmed is not True:
        raise ValueError("explicit baseline selection required")
    with db:
        db.execute("BEGIN IMMEDIATE")
        project = get_project(db, key)
        row = observation(db, key, number)
        payload = json.loads(row["report"])
        validate_report(payload, project["url"])
        if payload["verdict"] != "OBSERVED_ONLY" or row["grant_state"] == "CHANGED_DURING_CHECK":
            raise ValueError("cannot select incomplete observation")
        db.execute("UPDATE projects SET baseline=? WHERE id=?", (number, key))
        audit(db, key, now, "BASELINE_SELECTED", {"old": project["baseline"], "new": number})


def compare(db, key, number):
    project = get_project(db, key)
    result = {"schema": SCHEMA, "verdict": "HOLD", "provenance": "UNVERIFIED_OPERATOR_IMPORT",
              "integrity_verified": False, "release_authorized": False, "execution_authorized": False,
              "baseline": project["baseline"], "observation": number, "changes": []}
    current = observation(db, key, number)
    if project["baseline"] is None:
        return result
    base = observation(db, key, project["baseline"])
    old, new = (json.loads(row["report"]) for row in (base, current))
    for payload in (old, new):
        validate_report(payload, project["url"])
    if (old["verdict"] != "OBSERVED_ONLY" or new["verdict"] != "OBSERVED_ONLY"
            or current["id"] <= base["id"] or any(row["grant_state"] == "CHANGED_DURING_CHECK" for row in (base, current))):
        return result
    result.update(baseline_deployment=base["deployment"], observation_deployment=current["deployment"],
                  baseline_policy_revision=base["revision"], observation_policy_revision=current["revision"])
    for field in ("http_status", "tls", *HEADERS):
        before, after = ((old[field], new[field]) if field in ("http_status", "tls")
                         else (old["headers"][field], new["headers"][field]))
        if before != after:
            result["changes"].append({"field": field, "before": before, "after": after})
    result["verdict"] = "OBSERVATION_CHANGED" if result["changes"] else "NO_OBSERVED_CHANGE"
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--state-dir", default="~/.local/share/artex-safelab")
    sub = parser.add_subparsers(dest="action", required=True)
    for action in ("register", "renew", "revoke", "record", "baseline", "compare", "history", "observations", "show", "list"):
        cmd = sub.add_parser(action)
        if action != "list":
            cmd.add_argument("project")
        if action == "register":
            cmd.add_argument("url")
        if action in ("register", "renew", "revoke"):
            cmd.add_argument("--reference", required=True)
            cmd.add_argument("--owner-acknowledged", action="store_true")
        if action in ("register", "renew"):
            cmd.add_argument("--days", type=int, default=30)
        if action == "record":
            cmd.add_argument("--deployment", default="unknown")
        if action in ("baseline", "compare", "show"):
            cmd.add_argument("observation", type=int)
        if action == "baseline":
            cmd.add_argument("--operator-selected", action="store_true")
    args = parser.parse_args()
    now = int(time.time())
    db = None
    try:
        db = open_ledger(args.state_dir)
        key = getattr(args, "project", None)
        if args.action == "register":
            register(db, key, args.url, args.days, args.reference, now, args.owner_acknowledged)
        elif args.action in ("renew", "revoke"):
            revise(db, key, getattr(args, "days", None), args.reference, now, args.owner_acknowledged, args.action == "revoke")
        elif args.action == "record":
            print(json.dumps({"observation": record(db, key, read_report(sys.stdin.buffer), args.deployment, now),
                              "provenance": "UNVERIFIED_OPERATOR_IMPORT"}))
        elif args.action == "baseline":
            set_baseline(db, key, args.observation, now, args.operator_selected)
        elif args.action == "compare":
            print(json.dumps(compare(db, key, args.observation), indent=2))
        elif args.action == "show":
            row = dict(observation(db, key, args.observation))
            row["report"] = json.loads(row["report"])
            row["provenance"] = "UNVERIFIED_OPERATOR_IMPORT"
            print(json.dumps(row, indent=2))
        elif args.action == "observations":
            get_project(db, key)
            print(json.dumps([dict(r) for r in db.execute("SELECT id,imported,revision,grant_state,deployment FROM observations WHERE project=? ORDER BY id", (key,))], indent=2))
        elif args.action == "history":
            get_project(db, key)
            print(json.dumps([dict(r) for r in db.execute("SELECT * FROM events WHERE project=? ORDER BY id", (key,))], indent=2))
        else:
            print(json.dumps([dict(r, grant_state=grant_state(r, now)) for r in db.execute("SELECT * FROM projects ORDER BY id")], indent=2))
        return 0
    except (ValueError, TypeError, RecursionError, OSError, sqlite3.Error):
        print("Ledger request rejected or local storage unavailable.", file=sys.stderr)
        return 1
    finally:
        if db is not None:
            db.close()


if __name__ == "__main__":
    raise SystemExit(main())
