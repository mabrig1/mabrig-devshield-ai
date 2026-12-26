# Changelog

## [3.3.0] - 2026-12-26

### Added
- **Vibe-Coded App Shield** — a dependency-free static pass for the security gaps that most often ship in AI-assisted applications. Advisory by default; `vibe-shield: enforce` opts a repository into the merge gate.
- Row level security checks: `vibe-rls-disabled`, `vibe-table-without-rls`, `vibe-rls-policy-allows-all`, and `vibe-service-role-in-client` for service-role credentials reachable from browser code.
- Object storage exposure checks: `vibe-storage-bucket-public`, `vibe-storage-public-acl`, and `vibe-storage-public-url-sensitive` for permanent public URLs over identity or financial documents.
- Ownership checks: `vibe-idor-unscoped-read`, `vibe-idor-unscoped-write`, and `vibe-mass-assignment` for records addressed by a client-supplied identifier with no owner or tenant predicate.
- Payment integrity checks: `vibe-client-trusted-amount`, `vibe-order-total-from-client`, and `vibe-client-trusted-discount` for monetary values taken from the request instead of server-side pricing.
- AI cost-control checks: `vibe-ai-call-no-token-cap`, `vibe-ai-route-unauthenticated`, and `vibe-ai-route-no-rate-limit`.
- Offline slopsquatting detection: `vibe-dependency-unresolved`, `vibe-dependency-likely-hallucinated`, and `vibe-no-lockfile`, by reconciling `package.json` against committed npm, yarn or pnpm lockfiles. No registry call is made, so private dependency lists are never disclosed.
- `devshield-vibe` binary, `npm run vibe-shield`, JSON/Markdown/SARIF reports, job-summary integration, and six new action outputs.
- SQL dialect awareness: row level security findings require positive evidence of PostgreSQL, so SQLite (including Cloudflare D1), MySQL and SQL Server schemas are not reported.
- 28 unit tests covering every rule, both negative cases and exclusions.

### Changed
- The Vibe-Coded App Shield honours `excludePaths` from `.devshield.json`, matching the main scan's policy surface.
- `.devshield.json` gains `vibeShieldMode` and `vibeShieldFailOn`, and excludes `src/vibe-app-shield.mjs` from self-scanning for the same reason `src/rules.mjs` is excluded.

## [3.2.0] - 2026-10-04

### Added
- DevShield WAAP (Web Application & API Protection) layer on top of Runtime WAF.
- API endpoint inventory with privacy-minimized stable fingerprints and optional Workers KV persistence.
- Shadow/unknown API detection with observe or block policy.
- OpenAPI 3.x JSON to WAAP policy generation via `devshield-waap-policy`, `npm run waap:policy`, or `devshield --waap-policy`.
- Method-aware OpenAPI path-template routing such as `/api/orders/{id}`.
- Required header and request Content-Type enforcement.
- API version allowlists and per-route version requirements.
- Duplicate query parameter / parameter-pollution detection.
- JSON request contracts with required fields, allowed fields, unknown-field rejection, field type checks, string length limits, enum checks, and numeric bounds.
- GraphQL introspection, depth, alias/fan-out, and query-size controls.
- Repeated authentication-failure protection with hashed client identifiers and optional KV persistence.
- Response secret-leak inspection for small JSON responses plus configurable response-header stripping.
- Protected WAAP inventory endpoint requiring `WAAP_ADMIN_TOKEN`.
- WAAP health endpoint and edge integration tests.
- Dedicated WAAP operations guide and expanded policy example.

### Security
- WAAP remains observe-first; global block mode must still be enabled explicitly.
- Endpoint inventory omits query values, request bodies, Authorization data, cookies, and raw client IP addresses.
- Authentication-abuse keys hash client IPs before persistence.
- Response inspection never logs response bodies or secret values.
- API schema enforcement is additive and does not replace application-side authorization or business validation.


## [3.1.0] - 2026-10-04

### Added
- Deployable DevShield Runtime WAF for Cloudflare Workers.
- Safe `observe` default plus explicit `block` enforcement mode.
- Request scoring for SQLi/XSS/path-traversal/command-injection/template/null-byte signals.
- Scanner user-agent, origin allowlist, country policy, JWT `alg=none`, route method/auth, request-size, and rate-limit controls.
- Global and per-route rate limiting with optional Workers KV persistence.
- Generic HMAC webhook verification with SHA-256/SHA-512 and hex/base64 encodings.
- Paystack-style SHA-512 webhook policy example.
- Fixed-upstream reverse proxy with `ORIGIN_SHARED_SECRET` support to prevent direct-origin bypass.
- Privacy-safe structured WAF logs that exclude bodies, Authorization data, IP addresses, and secret values.
- Manual GitHub Actions deployment workflow for Cloudflare.
- Dedicated Runtime WAF regression suite and Worker syntax validation.

### Safety
- Runtime WAF starts in observe mode to reduce false-positive deployment risk.
- Interactive Cloudflare Managed Challenge is not emulated in Worker code; v3.1 implements deterministic observe/block only.
- Runtime WAF is additive and does not replace application authorization, managed WAF rules, DDoS controls, or origin/network restrictions.


## [3.0.0] - 2026-10-04

### Added
- API & Agent Trust Shield for modern API backends, payment flows, webhooks, JWT boundaries, SSRF exposure, and agent/tool authority.
- Deterministic checks for credentialed wildcard CORS, client/public secret namespaces, JWT none/hard-coded signing secrets, unsigned webhook handlers, unauthenticated-looking admin routes, user-controlled outbound requests, missing idempotency signals, payment secrets in browser code, disabled human approval, wildcard tool authority, and model-output-to-shell execution.
- Standalone `devshield-api-trust` CLI plus `npm run api-trust` and `devshield --api-trust` routing.
- Advisory-by-default and explicit enforcement modes with configurable severity threshold.
- JSON, Markdown, and SARIF 2.1.0 evidence artifacts plus GitHub Action outputs.
- Dedicated API/agent trust regression tests in the smoke suite.

### Safety
- The new shield is static and heuristic; findings do not claim exploitability or compromise.
- Advisory mode is the default so the v3 upgrade does not unexpectedly block existing consumers.
- Agentic findings focus on observable authority and execution patterns rather than trying to infer model intent.



All notable changes to **MABRIG DevShield AI** are documented here.

## Unreleased

## [2.9.0] - 2026-10-02

### Added
- Unified Legal & Compliance Shield in the normal DevShield Action and local CLI.
- Safe-by-default `advisory` mode that reports legal/compliance signals without changing merge-gate risk.
- Explicit `enforce` mode for teams that deliberately choose to include legal/compliance signals in the existing `fail-on` gate.
- Dedicated `devshield-legal-compliance.json` and Markdown evidence artifacts.
- Action outputs for legal/compliance state, total findings, high-severity signals, and report path.
- Policy-as-code support through `legalComplianceMode` in `.devshield.json`.
- Legal/compliance unit tests are now included in the full smoke regression suite.

### Safety
- Legal/compliance output remains automated risk spotting, not legal advice or a determination of compliance.
- Advisory mode is the default so existing DevShield customers are not unexpectedly blocked.
- Enforcement is explicit and continues to use the same transparent severity/fail-on mechanics as deterministic DevShield gates.


## [2.8.0] - 2026-09-25

### Added
- DNS-pinned Runtime Guard transport for normal Action/CLI runtime probes.
- Per-request DNS resolution and private/non-routable address validation immediately before connection.
- Custom Node HTTP(S) lookup that forces the socket to the validated IP while preserving the original hostname for HTTP Host/TLS SNI.
- Fresh connections with agent reuse disabled for runtime probes.
- Socket remote-address verification against the validated DNS result.
- Regression tests for public-to-private DNS rebinding and validated-address pinning.

### Security
- Closes the validation-to-request DNS re-resolution gap that could otherwise permit DNS-rebinding/TOCTOU behavior.
- Redirects remain disabled.
- Private targets still require explicit opt-in.
- Custom injected fetch functions remain available for tests/integrators and are clearly reported as not DNS-pinned.

## [2.7.0] - 2026-09-25

### Added
- Structured MCP OAuth endpoint auditing for issuer, authorization, token, registration, and JWKS URLs.
- Critical detection for hard-coded OAuth client secrets and literal bearer Authorization headers in MCP configuration.
- Medium compatibility detection for explicitly enabled Dynamic Client Registration, deprecated by MCP 2026-07-28 in favor of Client ID Metadata Documents.
- Medium compatibility detection for legacy HTTP+SSE MCP transport.
- Strict-mode detection for wildcard/admin/full-access OAuth scopes.

### Security
- Remote MCP authorization endpoints using plain HTTP are high-severity findings.
- Localhost development endpoints remain allowed.
- OAuth scope checks are strict-only because scope names are provider-specific and broad-looking names can be legitimate in controlled environments.
- Static checks do not claim RFC 9207 issuer validation is absent at runtime; they surface configuration evidence only.

## [2.6.0] - 2026-09-25

### Added
- Structured MCP configuration auditing for common `mcpServers` files and client configs.
- Critical detection for secret-looking literals embedded in MCP server environment blocks.
- Medium supply-chain detection for MCP servers launched through unpinned `npx` package references.
- High-severity detection for GitHub Actions `allow-unsafe-pr-checkout: true`.
- Critical contextual detection when `pull_request_target` checks out a contributor-controlled fork repository.
- Medium signal when npm publishing explicitly disables package provenance.
- Dedicated MCP config regression tests plus integration coverage in the full smoke suite.

### Security
- Remote MCP HTTP detection now understands structured `url` fields, not only named `server_url` patterns.
- The new MCP checks inspect configuration only; DevShield does not connect to MCP servers or execute their commands.
- npm provenance and unpinned MCP package findings are supply-chain hardening signals, not claims that compromise occurred.

## [2.5.0] - 2026-09-25

### Added
- Emerging Threat Shield coverage for current AI/MCP, GitHub Actions, npm publishing, and credential-exposure risks.
- Critical detection/redaction for GitLab token families and Supabase personal access tokens.
- High-severity detection for remote MCP servers configured over plain HTTP.
- Strict-mode MCP guardrails for globally disabled tool approval and wildcard tool allowlists.
- Contextual detection for npm publish workflows that depend on a long-lived repository secret via `NODE_AUTH_TOKEN`.
- High-severity detection for custom GitHub JavaScript Actions that still declare the retired Node 20 runtime.
- High-severity contextual detection when `pull_request_target` explicitly grants write/write-only Actions cache access.
- Regression coverage for the new 2026 threat rules.

### Changed
- Non-SHA third-party GitHub Action and reusable-workflow references are now medium findings in the balanced policy.
- Same-repository `$/` Action references are excluded from mutable-reference detection.
- Runtime Guard package/user-agent metadata aligned to v2.5.

### Safety
- MCP no-approval and wildcard-tool checks remain strict-only to avoid treating intentionally trusted/read-only configurations as proven vulnerabilities.
- Long-lived npm publishing credentials are reported as migration risk, not evidence of compromise.
- Static AI/MCP checks do not claim to prove prompt-injection exploitability.

## [2.4.0] - 2026-09-19

### Added
- Opt-in Runtime Guard `probe` mode for preview and staging URLs.
- Controlled, non-destructive XSS-shaped, SQLi-shaped, and traversal-shaped WAF coverage markers.
- HTTPS-by-default target validation with private/local/non-routable target rejection by default.
- Runtime JSON and SARIF evidence plus GitHub job-summary output.
- Optional enforcement through a configurable minimum block rate.
- Vercel Deployment Protection bypass-token and optional Authorization-header support.
- Dedicated `devshield-runtime` CLI entry point and six Runtime Guard unit tests.

### Security
- Runtime target reports strip credentials, query strings, and fragments.
- Redirects are not automatically followed during runtime probing.
- Runtime Guard is disabled by default and does not claim that a passed-through marker proves exploitability.

- Time-bound risk acceptance file with owner, rationale, review timestamp, expiry timestamp, and fingerprint/path scopes.
- Automatic expiry and configurable maximum acceptance duration from 1 to 365 days.
- Risk exceptions affect only the regression-policy view; deterministic findings, SARIF, annotations, graph/history evidence, and `fail-on` remain unchanged.
- Critical regression-policy exceptions are disabled by default and require an explicit opt-in.
- Compact exception lifecycle evidence in Security Graph History: introduced, renewed, lapsed, and scope changed.
- Exception history snapshots omit owner/rationale and store only scope hashes rather than raw fingerprints/path IDs.
- JSON/Markdown risk-exception artifacts plus Action/CLI inputs and outputs.
- Privacy-safe Cloud/AI integration exports only aggregate exception counts.

## [2.2.0] - 2026-09-19

### Added
- Policy-aware regression gate with explicit `off`, non-blocking `report`, and opt-in `enforce` modes.
- Configurable new-risk severity threshold from critical through low, plus `none`.
- Independent ignore/warn/block policy for expanded graph exposure.
- Ignore/warn policy for unchanged inherited debt.
- Blast-radius threshold with ignore, warn, block, or require-owner-approval actions.
- Narrow GitHub review verification for individual CODEOWNERS owners; team ownership is never inferred automatically.
- Regression policy JSON/Markdown artifacts and Action outputs.
- Privacy-safe Cloud policy telemetry excludes reviewer identities and ownership mappings.
- Existing deterministic `fail-on` gate remains independent and authoritative.

## [2.1.0] - 2026-09-19

### Added
- Tamper-evident Security Graph History with SHA-256 hash chaining.
- Optional HMAC-SHA256 entry signing through a secret input/environment key; signing keys are never written to reports or Cloud telemetry.
- Longitudinal classification for new risk, expanded exposure, reduced exposure, resolved risk, and unchanged inherited debt.
- Bounded risk-exposure snapshots for finding/advisory graph nodes.
- History integrity/signature validation before a committed history is trusted.
- Reviewed security-history candidate generation with configurable retention from 1 to 200 entries.
- Compact history/regression summary added to optional AI context and privacy-safe Cloud metadata.
- New Action/CLI controls and outputs for v2.1 security history.

## [2.0.0] - 2026-09-19

### Added
- Security Control Plane coordinating Repository Security Graph evidence into review workflows.
- Stable graph snapshot diffing with added/removed nodes, edges, paths, new finding nodes, and no-longer-observed finding nodes.
- Bounded changed-file blast-radius analysis with direct/contextual confidence preservation.
- Evidence-weighted review-priority propagation with deterministic decay; explicitly not CVSS or exploit probability.
- Best-effort CODEOWNERS ownership hints for impacted graph files.
- Remediation observation checks reporting `still-observed` or `not-observed-after-scan`.
- Reviewed graph baseline candidate generation for future graph-diff comparisons.
- Privacy-safe Cloud export adds only aggregate control-plane/diff metadata, not graph contents or ownership mappings.
- New Action/CLI controls and outputs for the v2.0 control plane.

## [1.9.0] - 2026-09-19

### Added
- Repository Security Graph with typed package, file, finding, and advisory nodes.
- Direct evidence edges for package imports, relative module imports, file findings, and package advisories.
- Contextual workflow-install edges that remain explicitly weaker than direct evidence.
- Bounded multi-hop path discovery with weakest-edge confidence propagation.
- Stable graph, node, edge, and path IDs for downstream audit/diffing.
- JSON, Markdown, and Graphviz DOT graph artifacts plus Action outputs for graph state, nodes, edges, and paths.
- Graph output stores no source snippets or secret values.
- Local staged scans disable working-tree graphing in `auto` mode to avoid mixed snapshots.

## [1.8.0] - 2026-09-19

### Added
- Agentic dependency intelligence mission correlating lockfile evidence, GitHub dependency-review findings, direct source references, lifecycle-script metadata, CI workflows, and deployment context.
- Evidence confidence labels distinguish evidence-linked, contextual, heuristic, and heuristic-elevated paths.
- Stable dependency mission reports and Action outputs for state, prioritized packages, candidate paths, and direct references.
- Root dependency relationship evidence (runtime, development, optional, peer) added to the offline inventory.
- Local staged scans disable working-tree dependency correlation in `auto` mode to avoid mixing snapshots.
- Optional AI review receives a compact dependency-mission summary while deterministic gates remain authoritative.
- Action/runtime version reporting aligned to v1.8.0.

## [1.7.0] - 2026-09-18

### Added
- Offline npm v2/v3 dependency evidence through `npm run inventory` or `npm run scan -- --inventory`.
- JSON and Markdown reports with package identities, license uncertainty, integrity metadata, source transport findings, lockfile hashes, and stable finding fingerprints.
- Explicit coverage limits: no vulnerability lookup, signature verification, package download, or artifact integrity validation.
- Regression tests for safe and unsafe metadata, credential omission, workspace links, gate behavior, malformed input, symlink refusal, and CLI routing.
- Contribution-specific AI assistance disclosure.

## [1.6.0] - 2026-09-18

### Added
- Approval-gated remediation proposal engine with exact source-line candidates for a deliberately small hardening allowlist.
- Local `devshield-remediate` CLI with mission-ID approval, dry-run validation, source-hash stale checks, path/symlink protection, and no automatic commit.
- New `remediation-mode` Action/config setting and remediation plan outputs.
- GitHub Action remains proposal-only and never mutates repository source.

## [1.5.0] - 2026-09-18

### Added
- Agentic security engine with observe → prioritize → attack-path → remediate → verify stages.
- Deterministic priority queue, file clusters, heuristic candidate attack paths, remediation tasks, and verification evidence.
- New `agentic-mode` Action/config setting plus JSON/Markdown agentic plan reports and Action outputs.
- Guardrails prohibit automatic repository mutation, merge-gate bypass, credential rotation, or execution of untrusted source instructions.

## [1.4.0] - 2026-09-13

### Added
- Opt-in DevShield Cloud export bridge for managed dashboards, analytics, usage metering, and paid entitlements.
- New `cloud-api-url`, `cloud-token`, and `cloud-required` Action inputs.
- New `cloud-export-status` output.
- Versioned Cloud ingestion payload with repository/revision metadata, scan summary, finding fingerprints, rule metadata, and dependency advisory metadata.

### Privacy and security
- Cloud export is disabled by default.
- Only HTTPS ingestion endpoints are accepted.
- Cloud credentials are sent only in the Authorization header and are never included in the payload.
- Source code, source snippets, and diff text are not included in the Cloud payload.
- Paid deployments can set `cloud-required: true` to fail closed when managed export is unavailable.

### Validation
- Smoke coverage captures the exact Cloud payload and verifies that source markers, Cloud tokens, and diff content are absent.
- Existing deterministic, dependency, baseline, CLI, and merge-gate regression coverage remains active.

## [1.3.0] - 2026-09-12

### Added
- Local dependency-free DevShield CLI.
- `npm run scan` developer workflow.
- `staged` scan scope for pre-commit/pre-push prevention.
- Example Git pre-commit hook.

### Security
- Staged scans read the Git index snapshot with `git show :path` rather than the mutable working-tree copy, preventing staged-content/working-tree divergence from bypassing local review.

### Validation
- Smoke coverage verifies risky staged code is blocked even if the working tree is changed to a safe version after staging.
- Safe staged changes pass the local CLI gate.

## [1.2.0] - 2026-09-12

### Added
- Native GitHub dependency-review integration for pull requests.
- Vulnerable dependency findings with package, ecosystem, version, license, GHSA, advisory URL, and advisory summary metadata.
- Dependency license deny policy.
- Configurable minimum dependency vulnerability severity.
- Graceful fallback when GitHub dependency review is unavailable.
- Finding baselines through `.devshield-baseline.json`.
- `new` versus `existing` finding state.
- `new-only`, `report`, and `off` baseline modes.
- Generated baseline candidate report for adopting DevShield on legacy repositories.
- New outputs for new findings, existing findings, dependency findings, dependency-review status, and baseline candidate path.

### Changed
- Merge gating and risk scoring can operate only on findings not present in the committed baseline.
- Existing baseline findings remain visible in JSON and SARIF reports.
- Deduplication now uses stable fingerprints, allowing multiple dependency advisories in the same manifest to remain distinct.
- Machine-readable report schema advanced to version 2.
- PR summaries now expose dependency-review and baseline status.

### Validation
- Smoke coverage now includes baseline adoption behavior and dependency-review fixtures in addition to the v1.1 security regression suite.

## [1.1.0] - 2026-09-12

### Added
- Diff-aware `changed-lines` scanning as the default PR review mode.
- `changed-files` and full `repository` scan scopes.
- 50+ deterministic checks spanning secrets, injection, deserialization, XSS, authentication, configuration, cryptography, GitHub Actions, supply chain, IaC, and containers.
- Repository policy-as-code through `.devshield.json`.
- `balanced`, `strict`, and `secrets-only` policies.
- Rule/category ignores and per-rule severity overrides.
- Inline `devshield:ignore` suppressions for non-critical findings.
- SARIF 2.1.0 output with CWE/category metadata and stable fingerprints.
- Structured JSON report for CI pipelines and commercial ingestion.
- Additional outputs: scanned files, ignored findings, report path, and SARIF path.
- Safer AI handoff with expanded secret redaction, excluded-path filtering, and explicit prompt-injection resistance.

### Changed
- Risk scoring now caps repeated rule/file hits so one noisy pattern does not dominate the score.
- Critical findings cannot be hidden with inline suppressions.
- PR comments include scan scope, active policy, category counts, suppression count, and report locations.
- Maximum default files scanned increased from 80 to 120.
- Package version advanced to 1.1.0.

### Validation
- Smoke coverage now validates diff-aware scanning, suppressions, policy configuration, JSON/SARIF generation, critical findings, and merge-gate behavior.

## [1.0.0] - 2026-08-31

### Added
- Deterministic pull request security scanner.
- Secret detection for private keys, GitHub tokens, AI-provider keys, AWS access keys, Stripe live keys, and tracked `.env` files.
- Risk checks for dynamic `eval`, shell execution, disabled TLS verification, wildcard CORS, request-built SQL, debug mode, floating dependencies, and moving GitHub Action refs.
- Pull request annotations, job summaries, risk score, risk level, and findings count outputs.
- Optional OpenRouter AI-assisted second-pass review with diff redaction.
- Configurable `fail-on`, `max-files`, `comment`, and `exclude-paths` inputs.
- GitHub-hosted smoke test and self-scan workflow.
- Marketplace listing copy, pricing plan, security policy, contribution guide, code of conduct, workflow example, and launch checklist.
- Stable `v1` compatibility ref for customer workflows.

### Changed
- CI upgraded to current GitHub Actions releases using `actions/checkout@v7` and `actions/setup-node@v7`.
- Self-scan supports fixture/generated-path exclusions so intentional security test strings do not fail the product's own release validation.

### Validation
- Pull request launch CI passed.
- Post-merge `main` CI passed.
