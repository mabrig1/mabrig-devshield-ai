# Vibe-Coded App Shield (v3.3)

AI-assisted development produces working applications quickly. The parts an
assistant is least likely to add unprompted are the parts that keep other
people's data out of reach: row level security, ownership predicates,
server-side pricing, spend ceilings. The Vibe-Coded App Shield looks for the
absence of those controls.

It is **advisory by default**. It reports, it does not fail the build, until a
repository opts in.

## What it checks

| Rule | Severity | What it means |
| --- | --- | --- |
| `vibe-rls-disabled` | critical | A migration turns row level security off on a table. |
| `vibe-table-without-rls` | high | A public-schema Postgres table is created with no `ENABLE ROW LEVEL SECURITY` in the same migration. |
| `vibe-rls-policy-allows-all` | high | A policy matches every row with `USING (true)` and nothing narrows it. |
| `vibe-service-role-in-client` | critical | A service-role credential is referenced from code that appears to run in the browser. The service-role key bypasses row level security entirely. |
| `vibe-storage-bucket-public` | high | An object storage bucket is created or updated as public. |
| `vibe-storage-public-acl` | high | An object is uploaded with a world-readable ACL. |
| `vibe-storage-public-url-sensitive` | high | A permanent public object URL is generated in a file that also handles identity or financial documents. |
| `vibe-idor-unscoped-read` | high | A record is read by a client-supplied identifier with no owner or tenant constraint. |
| `vibe-idor-unscoped-write` | critical | The same, but the statement updates or deletes. |
| `vibe-mass-assignment` | high | A request body is written straight into a record without field selection. |
| `vibe-client-trusted-amount` | critical | A payment amount comes from the request payload rather than server-side pricing. |
| `vibe-order-total-from-client` | high | An order total is persisted from a client-supplied value. |
| `vibe-client-trusted-discount` | high | A discount or coupon value is accepted without a server-side lookup. |
| `vibe-ai-call-no-token-cap` | medium | A model call carries no output-token ceiling or budget signal. |
| `vibe-ai-route-unauthenticated` | high | An endpoint that calls a paid model has neither authentication nor a rate limit. |
| `vibe-ai-route-no-rate-limit` | medium | An authenticated model endpoint still has no per-identity rate limit. |
| `vibe-dependency-unresolved` | medium | A declared dependency is absent from the lockfile. |
| `vibe-dependency-likely-hallucinated` | high | The same, and the name matches a shape common to model-invented packages. |
| `vibe-no-lockfile` | medium | Dependencies are declared with no lockfile to reconcile against. |

## Running it

```bash
npm run vibe-shield                      # advisory, current repository
npm run vibe-shield -- --enforce --fail-on high
npm run vibe-shield -- --no-dependencies # skip lockfile reconciliation
```

In CI, the shield runs as part of the action and is advisory unless asked
otherwise:

```yaml
- uses: mabrig1/mabrig-devshield-ai@main
  with:
    github-token: ${{ github.token }}
    vibe-shield: advisory        # default; use `enforce` to gate, `off` to skip
    vibe-shield-fail-on: high
```

Reports are written to `.devshield/devshield-vibe-app-shield.{json,md,sarif}`,
and the Markdown report is appended to the job summary.

## Dependency reconciliation

The slopsquatting check is deliberately offline. Rather than asking a registry
whether a package exists — which would mean a network call from a security
tool, and would leak the dependency list of private repositories — it
reconciles `package.json` against the committed lockfile.

A package that is declared but never appears in the lockfile was never
successfully resolved by an install. That is the observable signature of a name
an assistant invented: the developer added it, the install failed or was never
run, and the declaration stayed. It is also the window during which someone
else can register that name and publish into it.

`file:`, `link:`, `workspace:`, `portal:`, `git+`, `github:` and aliased
specifiers are exempt, because they legitimately resolve outside the registry
graph. npm, yarn and pnpm lockfiles are all read.

## What this shield does not do

- It does not execute the application, sign in, or send a request anywhere.
- It does not open a network connection.
- It does not prove that any finding is exploitable.
- A clean result is **not** evidence that an application is secure. These are
  text-level signals over the files the scan could read.

Several rules report a *missing signal in one file*. A reviewer may be able to
resolve the finding by pointing at middleware, a policy, or a check defined
elsewhere in the codebase. Those findings carry `confidence: medium` or lower,
and that is why the shield ships advisory.

## SQL dialect awareness

Row level security is a PostgreSQL feature. The shield requires positive
evidence of Postgres — a `supabase/` path, `CREATE POLICY`, `auth.uid()`,
`gen_random_uuid()`, `SERIAL`, `TIMESTAMPTZ`, `JSONB`, a `public.` schema
prefix — before reporting a missing `ENABLE ROW LEVEL SECURITY`. SQLite
(including Cloudflare D1), MySQL and SQL Server schemas are left alone, since
they have no equivalent control.

## Suppression

The shield honours `excludePaths` in `.devshield.json`, so fixture and test
directories can be excluded with the same policy surface the main scan uses:

```json
{
  "excludePaths": ["test/**", "fixtures/**"]
}
```
