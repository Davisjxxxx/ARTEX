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

## Live URL integrity and incident response

Target requirements are not limited to isolated instances: explicitly owner-authorized deployed project URLs need low-impact integrity verification. Production incidents need evidence preservation, known-good deployment comparison, and separately approved read-only log and infrastructure access. Use an isolated deployed-code replica for invasive tests or destructive scenarios. A successful HTTP check alone never proves integrity.

The manual prototype `url_check.py` accepts one exact public HTTPS URL on port 443, requires an operator authorization acknowledgment, validates DNS results and pins the connection address, verifies the server certificate and hostname, requests HEAD once, and reports HTTP status and the presence of five security headers. It follows no redirects and sends no credentials or request body; it retains no raw response headers or body. Results are OBSERVED_ONLY or HOLD, never a release approval. This is a standalone human-operated diagnostic, not a Cortex-authorized route or an autonomous agent tool. The acknowledgment is not independently verified ownership. Do not expose this module as a service or register it as an agent capability.

```sh
python3 -I safelab/url_check.py --url https://app.example.com/health --owner-authorized
python3 -m unittest discover -s safelab -p test_url_check.py -v
```

Replace the illustrative URL only with a specific URL you own or are explicitly authorized to test. Prefer an endpoint documented as side-effect-free and compatible with HEAD. The prototype has seven passing local mocked-transport unit tests; both source files were verified against the committed Git blob hashes. Real DNS, TLS, egress isolation, total wall-clock bounds (DNS resolution and slow responses), and application behavior are not qualified. No live target was contacted. Header presence does not establish header correctness, and redirects are observations, not failures or further authorized destinations.

Future integrity baselines must bind the project, deployment identifier, approved endpoint inventory, test-account scope, requirements version and timestamp. Compare current evidence with the known-good baseline and retain change history. Missing or unverifiable evidence produces HOLD. A separately qualified Cortex route must be required for automated execution; do not grant agents access to this standalone prototype. For incident response, preserve relevant evidence before making changes, and treat reports as triage rather than attribution.

## Owner-managed target registry and standing authorization

GitHub, a source repository, CI integration and a deployment commit identifier are optional. Register an owned or explicitly authorized deployed URL as a first-class project target, even if source access is unavailable. Local applications, private services, and source repositories are additional target types. Record available provenance (for example observed deployment version, configuration inventory, or an owner-supplied release identifier); missing source evidence limits coverage rather than blocking the entire assessment.

Target enrollment records the accountable owner, ownership or delegated authorization evidence, exact approved destinations, allowed checks, impact class, resource bounds, validity interval, and policy revision. Use a host-control challenge or appropriate administrative evidence for enrollment when feasible. For services hosted by another provider, authorization must respect the provider's applicable testing rules and exclude shared infrastructure or other tenants.

Standing authorization allows repeated low-impact integrity checks on enrolled targets without repeated operator prompts. A dedicated authenticated human Owner role can register targets, adjust scope and testing budgets, approve a previously denied discretionary policy decision, revoke standing authority, and stop a run. Require fresh authentication for policy changes and incident-specific elevation; bind any elevation to an exact target, operation class, reason, and expiry. Record the old and new policy, actor, authorization reference and resulting run. Never interpret owner authority as proof that an arbitrary third-party target is authorized.

Non-discretionary boundaries remain independently enforced: destination ownership/scope, separation of unrelated systems and production secrets, auditability, resource containment, and fail-closed behavior on malformed or unverifiable authorization. An owner approval changes policy through the authenticated control plane; it does not bypass enforcement or grant an agent unrestricted execution. Agents cannot elevate their own authority. During a gateway outage, do not silently bypass it; retain separately scoped manual operator diagnostics with their own explicit limits.

Acceptance requires URL-only onboarding without any GitHub integration, repeated checks under standing authorization, owner-approved scope changes, rejection of agent self-elevation and expired approvals, revocation, verifiable audit events, and truthful coverage gaps for unavailable source or deployment evidence. These are design requirements, not implemented IAM or runtime guarantees.
