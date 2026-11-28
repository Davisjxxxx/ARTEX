# ARTEX SafeLab — S01 offline prototype

Status: **HOLD for application testing and release.** Synthetic fixtures only.

## Source assessment

- Architectural reference: [ARTEX at 486845c](https://github.com/Davisjxxxx/ARTEX/tree/486845c60db21e2a7ffa7eccbb9fa54d4758c6b5). Its security policy explicitly states process isolation is not a sandbox; the README documents a disabled-by-default target gate. The Compose file builds from source and sets no-new-privileges. These are not sufficient to authorize execution.
- Defensive reference: [artex-global at 06b36d7](https://github.com/Davisjxxxx/artex-global/tree/06b36d7219244c5e2b6467394f60eca160c785cf). Its defensive guide, detection rules and triage materials are candidates for future source-checked defensive tests. Its default Compose image tag is mutable.
- Review is limited to retrieved source documentation, dependency declarations, Compose and CI configuration. No full clone, binary inspection, dependency scan, runtime test or independent audit was performed.

## S01 deliverables

Two standalone Python standard-library modules:
- gate.py: strict, immutable, fixed synthetic proposal contract; rejects unknown or changed fields; no execution authorization is ever issued.
- safelab.py: evaluates a fixed catalog of fabricated observations; rejects incomplete, duplicate, malformed or unknown records; reports PASS_FIXTURE_ONLY or FAIL_FIXTURE or HOLD. No project validation or release authorization is possible.

These modules are independent prototypes, not integrated with the ARTEX engine. The synthetic observations are constructed from the catalog; passing the baseline tests contract handling, not whether a project actually implements those controls.

From the repository root, run only the two offline modules with Python 3:
```sh
python3 -I safelab/gate.py
python3 -I safelab/safelab.py
```

Locally observed: 9 unittest methods passed, including subtests for all 56 wrong permitted-enum observations, malformed batches, unexpected fields, invalid objects and order independence. This does not qualify either upstream runtime.

Do not start the upstream server, Compose stack, scanners, browser capture, or agent workers to run S01. No network, model, shell execution, production data, or real credentials are needed. Do not put private project information in this public repository.

## Next gates

1. S02: integrate gate and evaluator, define versioned observation and evidence provenance contracts, implement bounded offline report verification, and add negative tests for stale/replayed or untrusted evidence.
2. S03: independently verify a dedicated disposable, credential-free offline environment; use mock applications and synthetic data only. No upstream execution engine or arbitrary command interfaces.
3. S04: add deterministic adapters for project-owned test artifacts and compare expected and observed results. Missing or unverifiable evidence is HOLD, never PASS.
4. S05: independent safety review and owner acceptance of a pinned candidate before any broader testing. Any change in scope requires a separate review.

No production, API, model, scoring, ingestion, database, or deployment changes are included. Existing upstream code is unmodified. No upstream release is authorized.
