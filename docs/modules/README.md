# Module Specifications

Create one folder per business module. Use `../technical/MODULE_SPECIFICATION_TEMPLATE.md` as the starting point.

Suggested module specification order:

1. Identity and authentication.
2. Tenant and workspace management.
3. Roles, permissions and groups.
4. Subscription and entitlements.
5. Repository integrations.
6. Pipeline configuration and triggers.
7. Pipeline execution and concurrency.
8. Repository and dependency analysis.
9. Scan orchestration and engine adapters.
10. Finding intelligence and lifecycle.
11. Security review and approvals.
12. Remediation and verification.
13. Policies and governance.
14. Notifications and comments.
15. Dashboards and reporting.
16. Root Console administration.

`reporting-dashboards` (item 15, Dashboards and reporting): `SPEC.md` plus the as-built notes of Parts A0, A, B, C, D, AM and E (`AS_BUILT_*.md`), `MUTATION_BACKLOG.md` and `LIVE_TEST_PLAN.md` (what only the owner's machine can prove); built, everything OFF behind `REPORTING_ENABLED=false`.

Specifications written so far (folders in this directory): `access-management`, `repositories-github`, `pipelines-triggers`, `user-preferences` (per-user interface preferences such as the accent colour; not part of the order above), `executions` (items 7 and 9 of the order above: pipeline execution lifecycle and scan orchestration, with T-28 and T-29 and the pipeline Executions tab; **Approved, 2026-11-16**, nothing implemented; T-30 manual DAST/Asset Discovery scans are out of it and belong to a separate manual-scan module later).

`scan-decisioning` (the Analysis and Scan Decisioning stage, workflow steps 4 and 5, inserted into the Executions `preparing` state; deterministic floor plus an optional LLM agent that can only add scans; with `SCREENS.md` for the T-29 section; **Approved 2026-11-17**, implementation in parts A to G; the LLM layer is ADR-013, Approved).

`scan-engines` (production ensemble scan engines replacing the SBOM-lite engine: pinned containerised tools per scan type, normalized finding schema proposal, dedup and provenance, evidence, offline vulnerability-DB mirror, T-29 tool list; with `SCREENS.md` and ADR-014; **Draft for owner review, 2026-11-19**, nothing implemented; the runtime and isolation choice is the owner's Open decision).

`identity-access-admin` (Identity and Access Administration for the tenant app: local invitations behind an identity-provider seam, groups, custom roles, and four tenant policy domains (Approval and segregation of duties, Access, Scan, Data and retention) over code-defined floors; spans items 1 to 3 and part of 13 of the order above for the tenant app; with `SCREENS.md`; **Draft for owner review, 2026-11-26**, nothing implemented; SSO and SCIM are designed, not built).

Do not create empty specifications for every module in advance. Complete each specification before implementing that module.
