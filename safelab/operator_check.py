"""Human-invoked, one-request URL diagnostic and local evidence import.

Not IAM, Cortex, a server, a scheduler or a general execution interface.
Use only for an explicitly authorized side-effect-free HEAD endpoint.
"""
import argparse
import json
import sqlite3
import subprocess
import sys
import time
from pathlib import Path

import project_ledger as ledger

TIMEOUT_SECONDS = 15


def collect(url):
    """Invoke only the fixed local diagnostic; no shell or arbitrary executable."""
    held = {"mode": ledger.MODE, "release_authorized": False,
            "integrity_verified": False, "verdict": "HOLD",
            "target_sha256": ledger.digest(url),
            "reason": "target_rejected_or_connection_failed"}
    try:
        cmd = [sys.executable, "-I", str(Path(__file__).resolve().with_name("url_check.py")),
               "--url", url, "--owner-authorized"]
        result = subprocess.run(cmd, stdin=subprocess.DEVNULL, capture_output=True,
                                timeout=TIMEOUT_SECONDS, check=False, shell=False)
        if result.returncode not in (0, 1) or len(result.stdout) > ledger.LIMIT:
            return held
        parsed = json.loads(result.stdout, object_pairs_hook=ledger.unique_keys)
        ledger.validate_report(parsed, url)
        if (result.returncode == 0) != (parsed["verdict"] == "OBSERVED_ONLY"):
            return held
        return parsed
    except (ValueError, TypeError, RecursionError, OSError, subprocess.TimeoutExpired):
        return held


def observe(db, key, deployment, confirmed, clock=time.time):
    if confirmed is not True:
        raise ValueError("explicit owner acknowledgment required")
    deployment = ledger.clean_label(deployment)
    with db:
        db.execute("BEGIN IMMEDIATE")
        now = int(clock())
        project = ledger.get_project(db, key)
        if ledger.grant_state(project, now) != "SELF_ATTESTED_ACTIVE":
            raise ValueError("local enrollment is not active")
        ledger.parse_target(project["url"])
        request_id = db.execute(
            "INSERT INTO events(project,at,kind,details) VALUES(?,?,?,?)",
            (key, now, "MANUAL_CHECK_REQUESTED", json.dumps({
                "revision": project["revision"], "deployment": deployment}, sort_keys=True))).lastrowid
    report = collect(project["url"])
    with db:
        db.execute("BEGIN IMMEDIATE")
        now = int(clock())
        current = ledger.get_project(db, key)
        state = ledger.grant_state(current, now)
        same = (current["revision"] == project["revision"]
                and current["url"] == project["url"] and state == "SELF_ATTESTED_ACTIVE")
        payload = ledger.validate_report(report, project["url"])
        number = db.execute(
            "INSERT INTO observations(project,imported,revision,grant_state,deployment,report) VALUES(?,?,?,?,?,?)",
            (key, now, project["revision"], "SELF_ATTESTED_ACTIVE" if same else "CHANGED_DURING_CHECK",
             deployment, payload)).lastrowid
        ledger.audit(db, key, now, "MANUAL_CHECK_FINISHED", {"request": request_id,
                     "observation": number, "unchanged_enrollment": same, "completion_state": state})
    return {"observation": number, "verdict": report["verdict"] if same else "HOLD",
            "provenance": "LOCAL_MANUAL_DIAGNOSTIC_UNVERIFIED", "enrollment_unchanged": same,
            "integrity_verified": False, "execution_authorized": False, "release_authorized": False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--state-dir", default="~/.local/share/artex-safelab")
    parser.add_argument("project")
    parser.add_argument("--deployment", default="unknown")
    parser.add_argument("--owner-acknowledged", action="store_true")
    args = parser.parse_args()
    db = None
    try:
        if not args.owner_acknowledged:
            raise ValueError("explicit owner acknowledgment required")
        db = ledger.open_ledger(args.state_dir)
        result = observe(db, args.project, args.deployment, args.owner_acknowledged)
        print(json.dumps(result, indent=2))
        return 0 if result["verdict"] == "OBSERVED_ONLY" else 1
    except (ValueError, TypeError, OSError, sqlite3.Error):
        print("Manual check rejected or local storage unavailable.", file=sys.stderr)
        return 1
    finally:
        if db is not None:
            db.close()


if __name__ == "__main__":
    raise SystemExit(main())
