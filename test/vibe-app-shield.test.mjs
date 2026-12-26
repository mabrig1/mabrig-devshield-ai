import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import {
  analyzeDependencyResolution,
  analyzeVibeAppFile,
  scanVibeApp,
  shouldFailVibeApp,
  vibeAppMarkdown,
  vibeAppSarif
} from '../src/vibe-app-shield.mjs';

function rules(findings) {
  return new Set(findings.map(item => item.rule));
}

function tempRepo(files) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'devshield-vibe-'));
  for (const [rel, content] of Object.entries(files)) {
    const abs = path.join(dir, rel);
    fs.mkdirSync(path.dirname(abs), { recursive: true });
    fs.writeFileSync(abs, content);
  }
  return dir;
}

// --- Database exposure ------------------------------------------------------

test('flags disabled row level security and all-row policies in migrations', () => {
  const sql = [
    'ALTER TABLE public.orders DISABLE ROW LEVEL SECURITY;',
    'CREATE POLICY "read all" ON public.guests FOR SELECT USING (true);'
  ].join('\n');

  const found = rules(analyzeVibeAppFile('supabase/migrations/001_init.sql', sql));
  assert.ok(found.has('vibe-rls-disabled'));
  assert.ok(found.has('vibe-rls-policy-allows-all'));
});

test('flags a public table created without row level security', () => {
  const sql = 'CREATE TABLE public.waitlist (id uuid primary key, phone text);';
  const found = rules(analyzeVibeAppFile('db/schema.sql', sql));
  assert.ok(found.has('vibe-table-without-rls'));
});

test('does not flag a table that enables row level security in the same migration', () => {
  const sql = [
    'CREATE TABLE public.waitlist (id uuid primary key, phone text);',
    'ALTER TABLE public.waitlist ENABLE ROW LEVEL SECURITY;',
    'CREATE POLICY "own rows" ON public.waitlist FOR SELECT USING (auth.uid() = user_id);'
  ].join('\n');

  const found = rules(analyzeVibeAppFile('db/schema.sql', sql));
  assert.ok(!found.has('vibe-table-without-rls'));
  assert.ok(!found.has('vibe-rls-policy-allows-all'));
});

test('flags a service-role credential referenced from client code', () => {
  const source = [
    '"use client";',
    'const admin = createClient(url, process.env.NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY);'
  ].join('\n');

  const found = rules(analyzeVibeAppFile('src/components/Admin.tsx', source));
  assert.ok(found.has('vibe-service-role-in-client'));
});

test('does not flag a service-role credential used server-side', () => {
  const source = 'const admin = createClient(url, process.env.SUPABASE_SERVICE_ROLE_KEY);';
  const found = rules(analyzeVibeAppFile('src/app/api/sync/route.ts', source));
  assert.ok(!found.has('vibe-service-role-in-client'));
});

// --- Public storage ---------------------------------------------------------

test('flags public buckets and world-readable upload ACLs', () => {
  const source = [
    'await supabase.storage.createBucket("ids", { public: true });',
    'await s3.putObject({ Bucket: "docs", Key: key, ACL: "public-read" });'
  ].join('\n');

  const found = rules(analyzeVibeAppFile('server/storage.js', source));
  assert.ok(found.has('vibe-storage-bucket-public'));
  assert.ok(found.has('vibe-storage-public-acl'));
});

test('flags permanent public URLs for identity documents', () => {
  const source = [
    'const { data } = supabase.storage.from("kyc").getPublicUrl(passportPath);',
    'return { passport: data.publicUrl };'
  ].join('\n');

  const found = rules(analyzeVibeAppFile('server/kyc.js', source));
  assert.ok(found.has('vibe-storage-public-url-sensitive'));
});

// --- Ownership gaps ---------------------------------------------------------

test('flags a record read by a client-supplied id with no owner constraint', () => {
  const source = [
    'export async function GET(req) {',
    '  const id = req.query.id;',
    '  const { data } = await supabase.from("orders").select("*").eq("id", req.query.id).single();',
    '  return Response.json(data);',
    '}'
  ].join('\n');

  const found = rules(analyzeVibeAppFile('src/app/api/orders/route.ts', source));
  assert.ok(found.has('vibe-idor-unscoped-read'));
});

test('does not flag a read that is scoped to the authenticated owner', () => {
  const source = [
    'export async function GET(req) {',
    '  const { data: { user } } = await supabase.auth.getUser();',
    '  const { data } = await supabase.from("orders").select("*")',
    '    .eq("id", req.query.id).eq("user_id", user.id).single();',
    '  return Response.json(data);',
    '}'
  ].join('\n');

  const found = rules(analyzeVibeAppFile('src/app/api/orders/route.ts', source));
  assert.ok(!found.has('vibe-idor-unscoped-read'));
});

test('flags an unscoped destructive write as critical', () => {
  const source = [
    'export async function DELETE(req) {',
    '  await supabase.from("orders").delete().eq("id", req.params.id);',
    '}'
  ].join('\n');

  const findings = analyzeVibeAppFile('src/app/api/orders/route.ts', source);
  const write = findings.find(item => item.rule === 'vibe-idor-unscoped-write');
  assert.ok(write);
  assert.equal(write.severity, 'critical');
});

test('flags mass assignment of a request body', () => {
  const source = 'await supabase.from("profiles").update(req.body).eq("id", userId);';
  const found = rules(analyzeVibeAppFile('server/profile.js', source));
  assert.ok(found.has('vibe-mass-assignment'));
});

// --- Client-trusted pricing -------------------------------------------------

test('flags a payment amount taken from the request body', () => {
  const source = [
    'export async function POST(req) {',
    '  const body = await req.json();',
    '  const intent = await stripe.paymentIntents.create({',
    '    amount: req.body.amount,',
    '    currency: "usd"',
    '  });',
    '  return Response.json(intent);',
    '}'
  ].join('\n');

  const findings = analyzeVibeAppFile('src/app/api/checkout/route.ts', source);
  const amount = findings.find(item => item.rule === 'vibe-client-trusted-amount');
  assert.ok(amount);
  assert.equal(amount.severity, 'critical');
});

test('does not flag a payment amount recomputed from stored prices', () => {
  const source = [
    'export async function POST(req) {',
    '  const { productId } = await req.json();',
    '  const product = await prisma.product.findUnique({ where: { id: productId } });',
    '  const amount = product.price * 100;',
    '  await stripe.paymentIntents.create({ amount, currency: "usd" });',
    '}'
  ].join('\n');

  const found = rules(analyzeVibeAppFile('src/app/api/checkout/route.ts', source));
  assert.ok(!found.has('vibe-client-trusted-amount'));
});

test('flags a discount accepted from the request without a lookup', () => {
  const source = 'await db.orders.create({ discountAmount: req.body.discountAmount, total });';
  const found = rules(analyzeVibeAppFile('server/orders.js', source));
  assert.ok(found.has('vibe-client-trusted-discount'));
});

// --- AI spend control -------------------------------------------------------

test('flags an unauthenticated model endpoint with no cap or rate limit', () => {
  const source = [
    'export async function POST(req) {',
    '  const { prompt } = await req.json();',
    '  const result = await anthropic.messages.create({ model: "claude-opus-5", messages: [{ role: "user", content: prompt }] });',
    '  return Response.json(result);',
    '}'
  ].join('\n');

  const found = rules(analyzeVibeAppFile('src/app/api/chat/route.ts', source));
  assert.ok(found.has('vibe-ai-call-no-token-cap'));
  assert.ok(found.has('vibe-ai-route-unauthenticated'));
});

test('downgrades to a rate-limit finding when the model endpoint authenticates and caps tokens', () => {
  const source = [
    'export async function POST(req) {',
    '  const session = await getServerSession();',
    '  if (!session) return new Response("no", { status: 401 });',
    '  const result = await anthropic.messages.create({ max_tokens: 512, model: "claude-opus-5", messages });',
    '  return Response.json(result);',
    '}'
  ].join('\n');

  const found = rules(analyzeVibeAppFile('src/app/api/chat/route.ts', source));
  assert.ok(!found.has('vibe-ai-call-no-token-cap'));
  assert.ok(!found.has('vibe-ai-route-unauthenticated'));
  assert.ok(found.has('vibe-ai-route-no-rate-limit'));
});

test('stays silent on a fully controlled model endpoint', () => {
  const source = [
    'const ratelimit = new Ratelimit({ limiter: Ratelimit.slidingWindow(10, "60 s") });',
    'export async function POST(req) {',
    '  const session = await getServerSession();',
    '  await ratelimit.limit(session.user.id);',
    '  return Response.json(await anthropic.messages.create({ max_tokens: 512, messages }));',
    '}'
  ].join('\n');

  const findings = analyzeVibeAppFile('src/app/api/chat/route.ts', source);
  assert.equal(findings.filter(item => item.category === 'cost-control').length, 0);
});

// --- Dependency resolution --------------------------------------------------

test('flags a declared dependency that the lockfile never resolved', () => {
  const dir = tempRepo({
    'package.json': JSON.stringify({
      dependencies: { react: '18.0.0', 'react-supabase-auth-kit-pro': '^1.0.0' }
    }, null, 2),
    'package-lock.json': JSON.stringify({
      lockfileVersion: 3,
      packages: { '': {}, 'node_modules/react': { version: '18.0.0' } }
    }, null, 2)
  });

  const found = rules(analyzeDependencyResolution(dir));
  assert.ok(found.has('vibe-dependency-likely-hallucinated'));
  fs.rmSync(dir, { recursive: true, force: true });
});

test('does not flag dependencies that the lockfile resolved', () => {
  const dir = tempRepo({
    'package.json': JSON.stringify({ dependencies: { react: '18.0.0' } }, null, 2),
    'package-lock.json': JSON.stringify({
      lockfileVersion: 3,
      packages: { '': {}, 'node_modules/react': { version: '18.0.0' } }
    }, null, 2)
  });

  assert.equal(analyzeDependencyResolution(dir).length, 0);
  fs.rmSync(dir, { recursive: true, force: true });
});

test('reports a missing lockfile instead of flagging every dependency', () => {
  const dir = tempRepo({
    'package.json': JSON.stringify({ dependencies: { react: '18.0.0', next: '15.0.0' } }, null, 2)
  });

  const findings = analyzeDependencyResolution(dir);
  assert.equal(findings.length, 1);
  assert.equal(findings[0].rule, 'vibe-no-lockfile');
  fs.rmSync(dir, { recursive: true, force: true });
});

test('ignores file, workspace and git dependency specifiers', () => {
  const dir = tempRepo({
    'package.json': JSON.stringify({
      dependencies: {
        react: '18.0.0',
        '@local/ui': 'workspace:*',
        helper: 'file:../helper',
        patched: 'git+https://example.invalid/patched.git'
      }
    }, null, 2),
    'package-lock.json': JSON.stringify({
      lockfileVersion: 3,
      packages: { '': {}, 'node_modules/react': { version: '18.0.0' } }
    }, null, 2)
  });

  assert.equal(analyzeDependencyResolution(dir).length, 0);
  fs.rmSync(dir, { recursive: true, force: true });
});

// --- Scan, reporting and gating --------------------------------------------

test('scan walks a workspace and produces stable, deduplicated output', () => {
  const dir = tempRepo({
    'supabase/migrations/001.sql': 'ALTER TABLE public.orders DISABLE ROW LEVEL SECURITY;',
    'src/app/api/orders/route.ts': 'export async function DELETE(req) { await supabase.from("orders").delete().eq("id", req.params.id); }',
    'package.json': JSON.stringify({ dependencies: {} }, null, 2)
  });

  const report = scanVibeApp({ workspace: dir });
  const found = rules(report.findings);

  assert.ok(found.has('vibe-rls-disabled'));
  assert.ok(found.has('vibe-idor-unscoped-write'));
  assert.equal(report.highestSeverity, 'critical');
  assert.equal(report.engine, 'vibe-app-shield');

  const ids = report.findings.map(item => item.id);
  assert.equal(new Set(ids).size, ids.length);

  const again = scanVibeApp({ workspace: dir });
  assert.deepEqual(again.findings.map(item => item.id), ids);

  fs.rmSync(dir, { recursive: true, force: true });
});

test('markdown and SARIF reports are well formed', () => {
  const report = scanVibeApp({
    workspace: process.cwd(),
    files: [],
    dependencyResolution: false
  });

  const markdown = vibeAppMarkdown(report, 'advisory');
  assert.match(markdown, /DevShield Vibe-Coded App Shield/);
  assert.match(markdown, /not\*\* proof that the application is safe/);

  const sarif = vibeAppSarif(report);
  assert.equal(sarif.version, '2.1.0');
  assert.equal(sarif.runs.length, 1);
});

test('advisory findings only fail when the threshold is met', () => {
  const critical = { findings: [{ severity: 'critical' }] };
  const low = { findings: [{ severity: 'low' }] };

  assert.equal(shouldFailVibeApp(critical, 'high'), true);
  assert.equal(shouldFailVibeApp(low, 'high'), false);
  assert.equal(shouldFailVibeApp(critical, 'none'), false);
});

// --- Dialect awareness and exclusions ---------------------------------------

test('does not demand row level security from SQLite or D1 schemas', () => {
  const sql = [
    'PRAGMA foreign_keys = ON;',
    'CREATE TABLE IF NOT EXISTS tenants (id TEXT PRIMARY KEY, name TEXT NOT NULL);'
  ].join('\n');

  const found = rules(analyzeVibeAppFile('commercial-api/schema.sql', sql));
  assert.ok(!found.has('vibe-table-without-rls'));
});

test('does not demand row level security from MySQL schemas', () => {
  const sql = 'CREATE TABLE orders (id INT PRIMARY KEY) ENGINE=InnoDB;';
  assert.ok(!rules(analyzeVibeAppFile('db/mysql.sql', sql)).has('vibe-table-without-rls'));
});

test('still demands row level security from Postgres schemas', () => {
  const sql = 'CREATE TABLE public.orders (id uuid primary key DEFAULT gen_random_uuid(), total numeric);';
  assert.ok(rules(analyzeVibeAppFile('db/postgres.sql', sql)).has('vibe-table-without-rls'));
});

test('honours excludePaths from .devshield.json', () => {
  const dir = tempRepo({
    '.devshield.json': JSON.stringify({ excludePaths: ['fixtures/**'] }, null, 2),
    'fixtures/bad.sql': 'ALTER TABLE public.orders DISABLE ROW LEVEL SECURITY;',
    'db/bad.sql': 'ALTER TABLE public.guests DISABLE ROW LEVEL SECURITY;'
  });

  const report = scanVibeApp({ workspace: dir, dependencyResolution: false });
  const paths = report.findings.map(item => item.path);

  assert.ok(paths.includes('db/bad.sql'));
  assert.ok(!paths.some(p => p.startsWith('fixtures/')));

  fs.rmSync(dir, { recursive: true, force: true });
});
