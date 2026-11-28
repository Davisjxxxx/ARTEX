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

## S02 local operator milestone — implemented

This section supersedes the earlier prototype-only description for the local operator workflow. The upstream ARTEX runtime remains unmodified and unqualified. This is a local, human-invoked integrity observation component, not a full penetration-testing platform.

### Implemented

- URL-only project enrollment with an explicit owner acknowledgment and a non-sensitive authorization reference; no GitHub, source access, or deployment identifier required.
- Time-limited self-attested enrollment records, renewal and revocation, revision history, and local SQLite storage. An enrollment is not independently verified ownership or a Cortex authorization.
- A manually invoked, one-request HTTPS HEAD observation for the registered endpoint. The wrapper uses the fixed diagnostic program, no shell, a 15-second child-process timeout, and no redirects or credentials. The local enrollment must be active at the precheck. The start event is committed before the request. If enrollment changes during the operation, the result is retained but marked HOLD.
- Strict, bounded observation import, project/URL binding, separate deployment labels, owner-selected baseline, change comparison, observation history, and local event history.
- Unknown or incomplete evidence is HOLD; an unchanged observation is NO_OBSERVED_CHANGE, not proof of integrity. The diagnostic never grants release approval or agent execution authority.

### Operator workflow (Linux/WSL, Python 3)

Run from the repository root. Use an exact public HTTPS URL only if you own it or are explicitly authorized to test it and its HEAD behavior is documented as side-effect-free. The URL below is illustrative and should be replaced with that endpoint; no example endpoint needs to be contacted to run unit tests.

```sh
python3 -m unittest discover -s safelab -p 'test_*.py' -v
python3 -I safelab/gate.py
python3 -I safelab/safelab.py

python3 safelab/project_ledger.py register my-app https://app.example.com/health --reference owner-attestation --days 30 --owner-acknowledged
python3 safelab/operator_check.py my-app --deployment first-observation --owner-acknowledged
python3 safelab/project_ledger.py observations my-app
# Replace the number below with the observation ID that you reviewed and selected.
python3 safelab/project_ledger.py baseline my-app 1 --operator-selected
python3 safelab/operator_check.py my-app --deployment later-observation --owner-acknowledged
# Replace 2 with the later observation ID.
python3 safelab/project_ledger.py compare my-app 2
python3 safelab/project_ledger.py history my-app
python3 safelab/project_ledger.py revoke my-app --reference owner-stop --owner-acknowledged
```

Local data defaults to ~/.local/share/artex-safelab. Do not put the ledger, real URLs, incident data, authorization records, or credentials in this public repository. Use a trusted local user and private state directory. The CLI can also import a bounded report from stdin using the record command; all imported evidence is unverified.

### Verification and known limits

Local verification on Python 3.13.5: 33 unittest methods passed (including the previous 16 and the new 17), plus a separate subprocess CLI smoke test for registration, import, baseline selection, comparison, observation retrieval, revocation, and event history. Tests use fabricated observations and mocked transport/child process calls. Eight Python source blobs matched the local tested files at commit 5adeaf1c462492941b17d5037fa6d3d130de78ec.

The standalone URL checker and local operator route have not been exercised against a live target. DNS/TLS behavior, operating-system egress containment, resource bounds, and host isolation still require runtime qualification. The owner acknowledgment is self-attested, not real authentication or proof of ownership. The local database and audit history are not tamper-resistant against the local user or code running as that user. Imports can be replayed and their actual collection times are unverified. The comparison detects differences in observed status and header presence, not changes in header values, hidden application state, or full security posture. Revocation blocks a new local precheck and invalidates a result if changed during collection; it does not cancel an in-flight request or control the independent manual checker. There is no distributed concurrency limit, scheduler, remote service, authenticated project-testing capability, or Cortex integration.

### CLI handoff priorities

1. Reproduce the pinned Python regressions and review the branch diff. Independently review the local ledger, file permissions, interruption handling, result provenance, precheck-to-request race, and false-negative risk.
2. Qualify the bounded manual HTTPS diagnostic on a disposable owned endpoint, including real certificate validation, timeout, DNS behavior, and no redirect following. Confirm the outcome is an observation rather than a security verdict.
3. Review the actual available Cortex authorization contract and its current runtime evidence without altering protected evaluation material. Treat Cortex integration as a separate qualification step. A gateway must not be the sole network or execution isolation control.
4. Build the authenticated owner control plane, URL ownership/scope verification, standing authorization lifecycle, actual cancellation and independent audit evidence. Prioritize non-destructive deployed-URL checks; retain explicit coverage limitations and isolated project replicas for deeper testing.
5. Add validated header-policy assessment, authenticated read-only project-specific checks with designated test accounts, incident evidence intake, and a project dashboard. Keep source integration optional. Require independent safety acceptance before enabling automated routes.

**Current release verdict: HOLD.** No production deployment or upstream engine execution is approved. Do not use this prototype as an unattended agent tool or make it available as a remote service.
