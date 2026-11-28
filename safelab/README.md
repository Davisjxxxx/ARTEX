# ARTEX SafeLab — S01 offline prototype

Status: **HOLD for application testing and release.** S01 is a synthetic fixture unit-test scaffold, not the target product. The target is functional defensive security testing of explicitly authorized, isolated project instances.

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

The S01 suite contains 9 unittest methods, including subtests for all 56 incorrect permitted-enum observations, malformed batches, unexpected fields, invalid objects and order independence. These tests do not qualify either upstream runtime.

Do not start the upstream server, Compose stack, scanners, browser capture, or agent workers to run S01. No network, model, shell execution, production data, or real credentials are needed. Do not put private project information in this public repository.

## Target architecture: external authorization and containment

Preserve functional defensive testing and evidence collection against actual application test instances, not merely fabricated observations. Use a separately qualified authorization gateway for governance; this document does not assert that any existing gateway or upstream tool is qualified.

- Planning is separate from authority. An agent proposal is untrusted until a deterministic, independently enforced policy accepts it.
- The gateway must authorize the specific project, test instance, allowed effect, execution identity, bounded scope, validity interval and policy version. Unknown or unqualified routes are denied.
- Authorization is not isolation. The disposable execution environment must independently enforce filesystem and network boundaries, resource limits and separation from production credentials, infrastructure and other projects.
- Test instances may use real application code, actual authentication and authorization logic, APIs, UI flows and isolated databases populated with non-sensitive test data. Negative tests and permitted state changes must be verifiable against expected state. No production or third-party target access is implicit.
- Evidence is collected from actual test behavior and independently verified. Missing, stale, unbound or unverifiable evidence produces HOLD. An agent cannot approve its own actions or declare the release safe.

## Revised next gates

1. S02: review the upstream execution surfaces and the external authorization gateway's actual supported contract; establish a route inventory, qualification matrix and evidence schema. Retain S01 as regression fixtures.
2. S03: independently qualify the disposable lab boundary and gateway enforcement, including default-deny, replay, expiry, loss of authorization, and containment checks. Use a deliberately controlled local test instance before onboarding a project.
3. S04: onboard actual project test builds; implement functional defensive checks for authentication, authorization, tenant separation, input handling, configuration, dependencies, file ownership and state integrity. Verify expected and observed results using non-sensitive test data.
4. S05: exercise representative real test routes, evidence verification, remediation and retesting; require an independent review before accepting the pinned candidate.
5. S06: expand project coverage only after the prior gate passes; report untested surfaces and distinguish observed findings from unverified hypotheses.

No integration, application runtime qualification, production deployment or upstream release is authorized by S01. Existing upstream code is unmodified. The eventual lab must support real project security testing, subject to verified containment and explicit authorization.
