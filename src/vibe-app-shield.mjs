// MABRIG DevShield Vibe-Coded App Shield (v3.3)
//
// Static, dependency-free heuristics for the security gaps that most often ship
// in AI-assisted ("vibe-coded") applications: open databases, public object
// storage, missing ownership checks, client-trusted pricing, uncapped AI spend,
// and dependencies that were never resolved from a registry.
//
// This module never executes target application code, never opens a network
// connection, and never proves exploitability. It reports observable signals.

import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';

const RANK = { low: 1, medium: 2, high: 3, critical: 4 };

const EXTENSIONS = new Set([
  '.js', '.mjs', '.cjs', '.ts', '.tsx', '.jsx', '.json', '.sql',
  '.yaml', '.yml', '.vue', '.svelte', '.py', '.go', '.rb', '.php', '.toml'
]);

const SKIP_DIRS = new Set([
  '.git', 'node_modules', '.devshield', 'dist', 'build', 'coverage',
  '.next', '.nuxt', '.svelte-kit', 'vendor', '.venv', '__pycache__'
]);

// Package names that are legitimately declared but resolved outside the npm
// lockfile graph, so absence from the lockfile is not evidence of invention.
const LOCKFILE_EXEMPT_PREFIXES = ['file:', 'link:', 'workspace:', 'portal:', 'git+', 'github:', 'npm:'];

function lineOf(content, index) {
  return content.slice(0, Math.max(0, index)).split('\n').length;
}

function stableId(rule, file, line) {
  return crypto.createHash('sha256').update(rule + '\0' + file + '\0' + line).digest('hex').slice(0, 20);
}

function makeFinding(rule, severity, category, file, content, index, message, recommendation, confidence = 'high') {
  const line = content === null ? Math.max(1, index) : lineOf(content, index);
  return { id: stableId(rule, file, line), rule, severity, category, confidence, path: file, line, message, recommendation };
}

function firstMatch(content, patterns) {
  let best = null;
  for (const pattern of patterns) {
    pattern.lastIndex = 0;
    const match = pattern.exec(content);
    pattern.lastIndex = 0;
    if (match && (!best || match.index < best.index)) best = match;
  }
  return best;
}

function hasAny(content, patterns) {
  return patterns.some(pattern => {
    pattern.lastIndex = 0;
    const ok = pattern.test(content);
    pattern.lastIndex = 0;
    return ok;
  });
}

function normalizePath(value) {
  return String(value || '').replace(/\\/g, '/');
}

// ---------------------------------------------------------------------------
// Shared signal helpers
// ---------------------------------------------------------------------------

// Evidence that a request is tied to an authenticated identity somewhere in the
// file. Deliberately broad: a missing signal is reported at reduced confidence
// rather than asserted as a vulnerability.
const AUTH_SIGNALS = [
  /\bauth\.uid\s*\(\s*\)/i,
  /\bgetUser\s*\(/,
  /\bgetSession\s*\(/,
  /\bgetServerSession\s*\(/,
  /\brequireAuth\b/i,
  /\brequireUser\b/i,
  /\bauthenticate\b/i,
  /\bauthori[sz]e\b/i,
  /\bcurrentUser\b/i,
  /\bsession\??\.(?:user|userId)\b/,
  /\bjwt\.verify\b/,
  /\bverifyJwt\b/i,
  /\bclerk\b/i,
  /\bwithApiAuth\b/i
];

// Evidence that a query is constrained to a resource the caller owns.
const OWNERSHIP_SIGNALS = [
  /\.eq\s*\(\s*["'`](?:user_id|userId|owner_id|ownerId|account_id|accountId|tenant_id|org_id)["'`]/i,
  /\b(?:user_id|userId|owner_id|ownerId|account_id|accountId|tenant_id)\s*[:=]\s*(?!req\.(?:body|query|params))/i,
  /\bwhere\s*:\s*\{[^}]*\b(?:user_id|userId|owner_id|ownerId|authorId)\b/is,
  /\bWHERE\b[^;]{0,200}\b(?:user_id|owner_id|account_id|tenant_id)\s*=/i,
  /\bauth\.uid\s*\(\s*\)/i
];

const REQUEST_ID_SOURCES = [
  /\breq\.(?:params|query|body)\.[A-Za-z_$][\w$]*/,
  /\brequest\.(?:params|query|body)\.[A-Za-z_$][\w$]*/,
  /\bparams\.(?:id|slug|orderId|userId)\b/,
  /\bsearchParams\.get\s*\(/,
  /\bctx\.params\b/
];

function likelyClientFile(file, content) {
  const rel = normalizePath(file).toLowerCase();
  if (/(^|\/)(?:app|src)\/api\//.test(rel)) return false;
  if (/(^|\/)(?:server|backend|api|functions|edge)(?:\/|$)/.test(rel)) return false;
  if (/\buse server\b/.test(content)) return false;
  return /(^|\/)(?:public|client|frontend|components|pages|app|views|screens)(\/|$)/.test(rel)
    || /["']use client["']/.test(content)
    || /\b(?:window|document|localStorage|sessionStorage)\b/.test(content);
}

function isSqlLike(file) {
  return /\.sql$/i.test(normalizePath(file));
}

// Row level security is a PostgreSQL feature. SQLite (including Cloudflare D1),
// MySQL and SQL Server have no equivalent, so a missing ENABLE statement there
// is not a finding. Require positive evidence of Postgres before reporting one.
function looksLikePostgres(file, content) {
  if (/\bPRAGMA\s+\w/i.test(content)) return false;              // SQLite
  if (/\bAUTOINCREMENT\b/i.test(content)) return false;          // SQLite
  if (/\bENGINE\s*=\s*InnoDB\b/i.test(content)) return false;    // MySQL
  if (/(^|\/)supabase\//i.test(normalizePath(file))) return true;

  return hasAny(content, [
    /\bROW\s+LEVEL\s+SECURITY\b/i,
    /\bCREATE\s+POLICY\b/i,
    /\bauth\.uid\s*\(/i,
    /\bgen_random_uuid\s*\(/i,
    /\buuid_generate_v4\s*\(/i,
    /\b(?:BIG)?SERIAL\b/i,
    /\bTIMESTAMPTZ\b/i,
    /\bJSONB\b/i,
    /\bCREATE\s+EXTENSION\b/i,
    /\bpublic\.\w+/
  ]);
}

export function globToRegExp(pattern) {
  const source = String(pattern || '').trim().replace(/\\/g, '/');
  let out = '^';
  for (let i = 0; i < source.length; i++) {
    const ch = source[i];
    if (ch === '*') {
      if (source[i + 1] === '*') { out += '.*'; i++; }
      else out += '[^/]*';
    } else if (ch === '?') {
      out += '[^/]';
    } else {
      out += ch.replace(/[\\^$.*+?()[\]{}|]/g, '\\$&');
    }
  }
  return new RegExp(out + '$');
}

// ---------------------------------------------------------------------------
// Gap 1 — Database left open (row level security)
// ---------------------------------------------------------------------------

function checkDatabaseExposure(file, content, findings) {
  if (isSqlLike(file)) {
    const disabled = firstMatch(content, [/\bDISABLE\s+ROW\s+LEVEL\s+SECURITY\b/gi]);
    if (disabled) {
      findings.push(makeFinding(
        'vibe-rls-disabled', 'critical', 'data-exposure', file, content, disabled.index,
        'A migration disables row level security on a table.',
        'Keep row level security enabled and express access rules as policies scoped to the authenticated user.'
      ));
    }

    // CREATE TABLE statements with no corresponding ENABLE ROW LEVEL SECURITY.
    const enabledTables = new Set();
    const enableRe = /ALTER\s+TABLE\s+(?:IF\s+EXISTS\s+)?["`]?(?:[\w]+\.)?["`]?([\w]+)["`]?\s+ENABLE\s+ROW\s+LEVEL\s+SECURITY/gi;
    let enableMatch;
    while ((enableMatch = enableRe.exec(content)) !== null) {
      enabledTables.add(enableMatch[1].toLowerCase());
    }

    const postgres = looksLikePostgres(file, content);
    const createRe = /CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?["`]?(?:(public|auth|storage)\.)?["`]?([\w]+)["`]?/gi;
    let createMatch;
    while (postgres && (createMatch = createRe.exec(content)) !== null) {
      const schema = (createMatch[1] || 'public').toLowerCase();
      const table = createMatch[2].toLowerCase();
      if (schema !== 'public') continue;
      if (enabledTables.has(table)) continue;
      findings.push(makeFinding(
        'vibe-table-without-rls', 'high', 'data-exposure', file, content, createMatch.index,
        'Table "' + table + '" is created in the public schema with no ENABLE ROW LEVEL SECURITY statement in the same migration.',
        'Add ALTER TABLE ' + table + ' ENABLE ROW LEVEL SECURITY and define explicit policies before exposing the table through an API.',
        'medium'
      ));
    }

    // Policies that admit every row.
    const policyRe = /CREATE\s+POLICY[\s\S]{0,400}?(?:USING|WITH\s+CHECK)\s*\(\s*(?:true|1\s*=\s*1)\s*\)/gi;
    let policyMatch;
    while ((policyMatch = policyRe.exec(content)) !== null) {
      const body = policyMatch[0];
      // A permissive read policy guarded by an explicit role restriction is a
      // deliberate pattern; only report when nothing narrows it.
      if (/\bauth\.uid\s*\(\s*\)/i.test(body)) continue;
      if (/\bTO\s+(?!public\b|anon\b)[\w"]+/i.test(body)) continue;
      findings.push(makeFinding(
        'vibe-rls-policy-allows-all', 'high', 'data-exposure', file, content, policyMatch.index,
        'A row level security policy matches every row with USING (true).',
        'Scope the policy to the requesting identity, for example USING (auth.uid() = user_id).'
      ));
    }
    return;
  }

  // The service-role key bypasses row level security entirely. In client code
  // it hands every row to every visitor.
  const serviceRole = firstMatch(content, [
    /\b(?:NEXT_PUBLIC|VITE|REACT_APP|PUBLIC|EXPO_PUBLIC)_[A-Z0-9_]*SERVICE_ROLE[A-Z0-9_]*\b/g,
    /\bservice_role\b/gi,
    /\bSUPABASE_SERVICE_ROLE_KEY\b/g
  ]);
  if (serviceRole && likelyClientFile(file, content)) {
    findings.push(makeFinding(
      'vibe-service-role-in-client', 'critical', 'data-exposure', file, content, serviceRole.index,
      'A Supabase service-role credential is referenced from code that appears to run in the browser.',
      'The service-role key bypasses row level security. Keep it server-side only, rotate it if it has shipped, and use the anon key with policies in the client.'
    ));
  }
}

// ---------------------------------------------------------------------------
// Gap 2 — Object storage left public
// ---------------------------------------------------------------------------

function checkPublicStorage(file, content, findings) {
  const publicBucket = firstMatch(content, [
    /createBucket\s*\([^)]{0,200}?\bpublic\s*:\s*true/gis,
    /updateBucket\s*\([^)]{0,200}?\bpublic\s*:\s*true/gis,
    /\bINSERT\s+INTO\s+storage\.buckets[\s\S]{0,300}?\btrue\b/gi
  ]);
  if (publicBucket) {
    findings.push(makeFinding(
      'vibe-storage-bucket-public', 'high', 'data-exposure', file, content, publicBucket.index,
      'An object storage bucket is created or updated as public.',
      'Make the bucket private and serve objects through signed URLs with a short expiry, or through an authenticated route.'
    ));
  }

  const publicAcl = firstMatch(content, [
    /\bACL\s*:\s*["'](?:public-read|public-read-write)["']/gi,
    /["']x-amz-acl["']\s*:\s*["']public-read/gi,
    /\bpredefinedAcl\s*:\s*["']publicRead["']/gi
  ]);
  if (publicAcl) {
    findings.push(makeFinding(
      'vibe-storage-public-acl', 'high', 'data-exposure', file, content, publicAcl.index,
      'An object is uploaded with a world-readable access control list.',
      'Upload objects privately and issue time-limited signed URLs to the people entitled to read them.'
    ));
  }

  // Uploading identity documents or similar to a public URL namespace.
  const publicUrl = firstMatch(content, [/\bgetPublicUrl\s*\(/g]);
  const sensitiveSubject = hasAny(content, [
    /\b(?:passport|national_?id|nin|bvn|licen[cs]e|id_?card|selfie|kyc|medical|invoice|statement)\b/i
  ]);
  if (publicUrl && sensitiveSubject) {
    findings.push(makeFinding(
      'vibe-storage-public-url-sensitive', 'high', 'data-exposure', file, content, publicUrl.index,
      'A permanent public object URL is generated in a file that also handles identity or financial documents.',
      'Use a signed URL with a short expiry for documents of this kind so the link cannot be shared or guessed indefinitely.',
      'medium'
    ));
  }
}

// ---------------------------------------------------------------------------
// Gap 3 — Missing ownership checks (IDOR)
// ---------------------------------------------------------------------------

function checkOwnershipGaps(file, content, findings) {
  if (likelyClientFile(file, content) && !/\buse server\b/.test(content)) return;

  const hasOwnership = hasAny(content, OWNERSHIP_SIGNALS);
  const hasAuth = hasAny(content, AUTH_SIGNALS);

  // Mass assignment does not depend on a request-supplied identifier: writing
  // the whole body is the problem, whatever addresses the record.
  const massAssign = firstMatch(content, [
    /\.(?:insert|update)\s*\(\s*(?:req|request)\.body\s*\)/g,
    /\bdata\s*:\s*(?:req|request)\.body\b/g,
    /\bnew\s+\w+\s*\(\s*(?:req|request)\.body\s*\)/g
  ]);
  if (massAssign) {
    findings.push(makeFinding(
      'vibe-mass-assignment', 'high', 'authorization', file, content, massAssign.index,
      'A request body is written directly into a record without field selection.',
      'Pick the fields explicitly, or validate the body against a schema, so a caller cannot set columns such as role, is_admin, balance or user_id.',
      'medium'
    ));
  }

  if (!hasAny(content, REQUEST_ID_SOURCES)) return;

  // Reads: select a record addressed by a request-supplied identifier.
  const scopedRead = firstMatch(content, [
    /\.from\s*\(\s*["'`][\w.]+["'`]\s*\)[\s\S]{0,200}?\.eq\s*\(\s*["'`]id["'`]\s*,\s*(?:req|request|params|searchParams|ctx)/g,
    /\bfindUnique\s*\(\s*\{\s*where\s*:\s*\{\s*id\s*:\s*(?:req|request|params|ctx|Number\s*\(\s*(?:req|params))/g,
    /\bfindById\s*\(\s*(?:req|request|params|ctx)\./g,
    /\bSELECT\b[^;]{0,200}\bWHERE\b\s+id\s*=\s*\$?\{?\s*(?:req|request|params)/gi
  ]);
  if (scopedRead && !hasOwnership) {
    findings.push(makeFinding(
      'vibe-idor-unscoped-read', 'high', 'authorization', file, content, scopedRead.index,
      'A record is fetched by a client-supplied identifier with no owner or tenant constraint in this file.',
      'Constrain the query to the authenticated caller, for example .eq("user_id", user.id) alongside the record identifier, so changing the number in the URL cannot read another customer\'s record.',
      hasAuth ? 'medium' : 'high'
    ));
  }

  // Writes: the same pattern, but destructive.
  const scopedWrite = firstMatch(content, [
    /\.(?:update|delete)\s*\([\s\S]{0,200}?\.eq\s*\(\s*["'`]id["'`]\s*,\s*(?:req|request|params|searchParams|ctx)/g,
    /\b(?:update|delete|deleteOne|findByIdAndUpdate|findByIdAndDelete)\s*\(\s*\{?\s*(?:where\s*:\s*\{\s*)?(?:_?id)\s*:?\s*(?:req|request|params|ctx)\./g,
    /\b(?:UPDATE\s+[\w."]+\s+SET|DELETE\s+FROM\s+[\w."]+)[^;]{0,200}\bWHERE\b\s+id\s*=\s*\$?\{?\s*(?:req|request|params)/gi
  ]);
  if (scopedWrite && !hasOwnership) {
    findings.push(makeFinding(
      'vibe-idor-unscoped-write', 'critical', 'authorization', file, content, scopedWrite.index,
      'A record is updated or deleted by a client-supplied identifier with no owner or tenant constraint in this file.',
      'Add the authenticated owner to the write predicate so a caller cannot modify or delete another account\'s records by changing the identifier.',
      hasAuth ? 'medium' : 'high'
    ));
  }
}

// ---------------------------------------------------------------------------
// Gap 4 — The browser sets the price
// ---------------------------------------------------------------------------

function checkClientTrustedPricing(file, content, findings) {
  const MONEY_FIELD = '(?:amount|price|total|subtotal|unit_amount|unitAmount|cost|fee|quantity)';

  // A monetary value taken from the request and handed to a payment provider.
  const chargeFromRequest = firstMatch(content, [
    new RegExp('(?:paymentIntents|charges|checkout\\.sessions|transaction)\\.create\\s*\\([\\s\\S]{0,400}?\\b' + MONEY_FIELD + '\\s*:\\s*(?:req|request|body|payload)\\.', 'gi'),
    new RegExp('\\b' + MONEY_FIELD + '\\s*:\\s*(?:req|request)\\.(?:body|query|params)\\.' + MONEY_FIELD, 'gi'),
    new RegExp('\\bconst\\s*\\{[^}]*\\b' + MONEY_FIELD + '\\b[^}]*\\}\\s*=\\s*(?:await\\s+)?(?:req|request)\\.(?:body|json\\s*\\(\\s*\\))', 'gi')
  ]);

  if (chargeFromRequest) {
    const recomputes = hasAny(content, [
      new RegExp('\\b' + MONEY_FIELD + '\\s*[:=][^;\\n]{0,80}\\b(?:product|item|plan|price|catalog|db|prisma|supabase)\\b', 'i'),
      /\bgetPrice\s*\(/i,
      /\bcalculateTotal\s*\(/i,
      /\brecalculate\b/i,
      /\bpriceFromDatabase\b/i,
      /\bz\.(?:number|coerce)\b[\s\S]{0,120}?\b(?:min|max|positive)\b/
    ]);
    if (!recomputes) {
      findings.push(makeFinding(
        'vibe-client-trusted-amount', 'critical', 'payments', file, content, chargeFromRequest.index,
        'A payment amount appears to come from the request payload rather than from server-side pricing.',
        'Look the price up on the server from the product or plan identifier and ignore any amount sent by the client. A browser can edit the request body before it is sent.'
      ));
    }
  }

  // Order totals persisted straight from the client.
  const totalFromClient = firstMatch(content, [
    new RegExp('\\.(?:insert|create|update)\\s*\\([\\s\\S]{0,300}?\\btotal\\s*:\\s*(?:req|request|body|payload)\\.', 'gi'),
    /\border\.total\s*=\s*(?:req|request|body)\./gi
  ]);
  if (totalFromClient && !chargeFromRequest) {
    findings.push(makeFinding(
      'vibe-order-total-from-client', 'high', 'payments', file, content, totalFromClient.index,
      'An order total is persisted from a client-supplied value.',
      'Compute the total on the server from stored line-item prices so the recorded amount cannot be edited in the browser.'
    ));
  }

  // Discounts and currency applied without server validation.
  const clientDiscount = firstMatch(content, [
    /\b(?:discount|coupon|promo|voucher)(?:Code|_code|Percent|Amount)?\s*:\s*(?:req|request|body)\./gi
  ]);
  if (clientDiscount && !hasAny(content, [/\bvalidateCoupon\b/i, /\bcoupons?\b[\s\S]{0,80}\b(?:findUnique|findFirst|select|from)\b/i])) {
    findings.push(makeFinding(
      'vibe-client-trusted-discount', 'high', 'payments', file, content, clientDiscount.index,
      'A discount or coupon value is accepted from the request without a server-side lookup.',
      'Resolve the coupon on the server and apply its stored value, rather than trusting a percentage or amount supplied by the client.',
      'medium'
    ));
  }
}

// ---------------------------------------------------------------------------
// Gap 5 — No cap on AI spend
// ---------------------------------------------------------------------------

const AI_CALL_PATTERNS = [
  /\b(?:openai|anthropic|client|ai)\.(?:chat\.completions|messages|responses|completions)\.(?:create|stream)\s*\(/g,
  /\bgenerateText\s*\(/g,
  /\bstreamText\s*\(/g,
  /\bgenerateObject\s*\(/g,
  /\bnew\s+(?:OpenAI|Anthropic|GoogleGenerativeAI)\s*\(/g,
  /\bapi\.anthropic\.com\b/g,
  /\bapi\.openai\.com\b/g
];

const SPEND_CONTROL_PATTERNS = [
  /\bmax_?[Tt]okens\b/,
  /\bmaxOutputTokens\b/,
  /\bmax_completion_tokens\b/,
  /\bbudget\b/i,
  /\bspend(?:Cap|Limit|_cap|_limit)\b/i,
  /\bquota\b/i,
  /\bcredits?\b/i,
  /\busageLimit\b/i
];

const RATE_LIMIT_PATTERNS = [
  /\bratelimit\b/i,
  /\brate_?limit/i,
  /\bthrottle\b/i,
  /\bupstash\b/i,
  /\bslidingWindow\b/i,
  /\bfixedWindow\b/i,
  /\bbottleneck\b/i,
  /\bp-limit\b/i
];

function checkAiSpendControls(file, content, findings) {
  const aiCall = firstMatch(content, AI_CALL_PATTERNS);
  if (!aiCall) return;

  const rel = normalizePath(file);
  const isRoute = /(?:^|\/)(?:app|src\/app|pages|src\/pages)\/api\//.test(rel)
    || /(?:^|\/)route\.(?:t|j)sx?$/.test(rel)
    || /(?:^|\/)(?:api|functions|handlers|routes)\//.test(rel)
    || hasAny(content, [/\bexport\s+(?:async\s+)?function\s+(?:POST|GET)\b/, /\b(?:app|router)\.(?:post|get)\s*\(/]);

  if (!hasAny(content, SPEND_CONTROL_PATTERNS)) {
    findings.push(makeFinding(
      'vibe-ai-call-no-token-cap', 'medium', 'cost-control', file, content, aiCall.index,
      'A model call is issued with no output-token ceiling or budget signal in this file.',
      'Set an explicit max_tokens / maxOutputTokens, and configure a monthly spend cap with the provider so one runaway caller cannot drain the account overnight.',
      'medium'
    ));
  }

  if (isRoute) {
    const hasAuth = hasAny(content, AUTH_SIGNALS);
    const hasRateLimit = hasAny(content, RATE_LIMIT_PATTERNS);

    if (!hasAuth && !hasRateLimit) {
      findings.push(makeFinding(
        'vibe-ai-route-unauthenticated', 'high', 'cost-control', file, content, aiCall.index,
        'An endpoint that calls a paid model has neither an authentication signal nor a rate limit in this file.',
        'Require an authenticated session and apply a per-identity rate limit. An open model endpoint is a billed resource that anyone who finds the URL can spend.',
        'medium'
      ));
    } else if (!hasRateLimit) {
      findings.push(makeFinding(
        'vibe-ai-route-no-rate-limit', 'medium', 'cost-control', file, content, aiCall.index,
        'An endpoint that calls a paid model has no rate limit in this file.',
        'Apply a per-identity rate limit so a single authenticated account cannot run the bill up without bound.',
        'low'
      ));
    }
  }
}

// ---------------------------------------------------------------------------
// Per-file entry point
// ---------------------------------------------------------------------------

export function analyzeVibeAppFile(file, content) {
  const findings = [];
  if (typeof content !== 'string' || !content) return findings;
  const normalized = normalizePath(file);

  checkDatabaseExposure(normalized, content, findings);

  if (!isSqlLike(normalized)) {
    checkPublicStorage(normalized, content, findings);
    checkOwnershipGaps(normalized, content, findings);
    checkClientTrustedPricing(normalized, content, findings);
    checkAiSpendControls(normalized, content, findings);
  }

  return findings;
}

// ---------------------------------------------------------------------------
// Gap 6 — Dependencies that were never resolved from a registry
// ---------------------------------------------------------------------------

// Naming shapes that recur in model-invented package names: a real ecosystem
// prefix welded to an aspirational suffix. Used only to raise severity for a
// package that is ALREADY unresolved, never on its own.
const INVENTED_NAME_SHAPES = [
  /-(?:kit|helper|helpers|utils|toolkit|wrapper|sdk|client|adapter)-(?:pro|plus|next|v2|ultra|advanced|enhanced)$/i,
  /^(?:react|next|vue|svelte|express|nest)-[\w-]+-(?:pro|plus|ultra|advanced|enhanced|official)$/i,
  /-(?:auth|payments?|storage|upload|email)-(?:kit|helper|manager|handler)(?:-pro)?$/i
];

function readJson(file) {
  try {
    return JSON.parse(fs.readFileSync(file, 'utf8'));
  } catch {
    return null;
  }
}

function collectLockedPackageNames(workspace) {
  const names = new Set();
  let lockfile = null;

  const npmLock = path.join(workspace, 'package-lock.json');
  if (fs.existsSync(npmLock)) {
    lockfile = 'package-lock.json';
    const data = readJson(npmLock);
    if (data) {
      for (const key of Object.keys(data.packages || {})) {
        const match = key.match(/node_modules\/((?:@[^/]+\/)?[^/]+)$/);
        if (match) names.add(match[1]);
      }
      for (const key of Object.keys(data.dependencies || {})) names.add(key);
    }
  }

  const shrinkwrap = path.join(workspace, 'npm-shrinkwrap.json');
  if (!lockfile && fs.existsSync(shrinkwrap)) {
    lockfile = 'npm-shrinkwrap.json';
    const data = readJson(shrinkwrap);
    if (data) for (const key of Object.keys(data.dependencies || {})) names.add(key);
  }

  const yarnLock = path.join(workspace, 'yarn.lock');
  if (!lockfile && fs.existsSync(yarnLock)) {
    lockfile = 'yarn.lock';
    try {
      const text = fs.readFileSync(yarnLock, 'utf8');
      const entryRe = /^"?((?:@[^/\s"]+\/)?[^@\s"][^@\s"]*)@/gm;
      let match;
      while ((match = entryRe.exec(text)) !== null) names.add(match[1]);
    } catch { /* unreadable lockfile is handled by the caller */ }
  }

  const pnpmLock = path.join(workspace, 'pnpm-lock.yaml');
  if (!lockfile && fs.existsSync(pnpmLock)) {
    lockfile = 'pnpm-lock.yaml';
    try {
      const text = fs.readFileSync(pnpmLock, 'utf8');
      const entryRe = /^\s{2,}\/?((?:@[^/\s]+\/)?[\w.-]+)[@/]\d/gm;
      let match;
      while ((match = entryRe.exec(text)) !== null) names.add(match[1]);
    } catch { /* unreadable lockfile is handled by the caller */ }
  }

  return { names, lockfile };
}

function isExemptSpecifier(spec) {
  const value = String(spec || '');
  return LOCKFILE_EXEMPT_PREFIXES.some(prefix => value.startsWith(prefix)) || value.includes('/');
}

export function analyzeDependencyResolution(workspace) {
  const findings = [];
  const manifestPath = path.join(workspace, 'package.json');
  if (!fs.existsSync(manifestPath)) return findings;

  const manifest = readJson(manifestPath);
  if (!manifest) return findings;

  const { names: locked, lockfile } = collectLockedPackageNames(workspace);

  // With no lockfile at all there is nothing to reconcile against, and saying
  // "every dependency is unresolved" would be noise rather than evidence.
  if (!lockfile || locked.size === 0) {
    if (Object.keys(manifest.dependencies || {}).length > 0) {
      findings.push(makeFinding(
        'vibe-no-lockfile', 'medium', 'supply-chain', 'package.json', null, 1,
        'Dependencies are declared with no lockfile committed, so installed package identity is not reproducible and cannot be reconciled.',
        'Commit the lockfile. Without it, DevShield cannot tell a real dependency from a name that no registry resolves, and installs are not reproducible.',
        'high'
      ));
    }
    return findings;
  }

  const declared = {
    ...(manifest.dependencies || {}),
    ...(manifest.devDependencies || {}),
    ...(manifest.optionalDependencies || {})
  };

  const workspaceNames = new Set(
    Array.isArray(manifest.workspaces)
      ? manifest.workspaces
      : Array.isArray(manifest.workspaces?.packages) ? manifest.workspaces.packages : []
  );

  const manifestText = (() => {
    try { return fs.readFileSync(manifestPath, 'utf8'); } catch { return ''; }
  })();

  for (const [name, spec] of Object.entries(declared)) {
    if (locked.has(name)) continue;
    if (isExemptSpecifier(spec)) continue;
    if (workspaceNames.has(name)) continue;

    const index = Math.max(0, manifestText.indexOf('"' + name + '"'));
    const invented = INVENTED_NAME_SHAPES.some(shape => shape.test(name));

    findings.push(makeFinding(
      invented ? 'vibe-dependency-likely-hallucinated' : 'vibe-dependency-unresolved',
      invented ? 'high' : 'medium',
      'supply-chain', 'package.json', manifestText || null, manifestText ? index : 1,
      invented
        ? 'Dependency "' + name + '" is absent from ' + lockfile + ' and its name matches a shape common to model-invented packages.'
        : 'Dependency "' + name + '" is declared but absent from ' + lockfile + '.',
      invented
        ? 'Confirm the package exists on the registry before installing. A name that no registry resolves is a slot an attacker can register and publish into. If it was suggested by an assistant, find the real package instead.'
        : 'Reinstall so the lockfile records this package, or remove the declaration. A dependency that never resolved is a name someone else can claim.',
      invented ? 'medium' : 'medium'
    ));
  }

  return findings;
}

// ---------------------------------------------------------------------------
// File discovery
// ---------------------------------------------------------------------------

function collectCandidateFiles(workspace, options = {}) {
  const maxFiles = Number.isFinite(options.maxFiles) ? options.maxFiles : 800;
  const maxFileBytes = Number.isFinite(options.maxFileBytes) ? options.maxFileBytes : 1500000;
  const files = [];

  function walk(dir) {
    if (files.length >= maxFiles) return;

    let entries;
    try { entries = fs.readdirSync(dir, { withFileTypes: true }); } catch { return; }

    for (const entry of entries) {
      if (files.length >= maxFiles) return;
      if (entry.isSymbolicLink()) continue;

      const abs = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        if (SKIP_DIRS.has(entry.name)) continue;
        walk(abs);
        continue;
      }
      if (!entry.isFile()) continue;

      const ext = path.extname(entry.name).toLowerCase();
      if (!EXTENSIONS.has(ext)) continue;

      let stat;
      try { stat = fs.statSync(abs); } catch { continue; }
      if (stat.size > maxFileBytes) continue;

      files.push(path.relative(workspace, abs).replace(/\\/g, '/'));
    }
  }

  walk(workspace);
  return files;
}

// ---------------------------------------------------------------------------
// Scan
// ---------------------------------------------------------------------------

// Honour the repository's own `.devshield.json` excludePaths so the shield
// respects the same policy surface as the main scan.
function loadExcludeMatchers(workspace, explicit) {
  const patterns = Array.isArray(explicit) ? [...explicit] : [];

  if (!Array.isArray(explicit)) {
    const configPath = path.join(workspace, '.devshield.json');
    const config = fs.existsSync(configPath) ? readJson(configPath) : null;
    if (config && Array.isArray(config.excludePaths)) {
      for (const pattern of config.excludePaths) {
        if (typeof pattern === 'string') patterns.push(pattern);
      }
    }
  }

  return patterns.map(globToRegExp);
}

export function scanVibeApp(options = {}) {
  const workspace = options.workspace || process.cwd();
  const excludeMatchers = loadExcludeMatchers(workspace, options.excludePaths);
  const isExcluded = rel => excludeMatchers.some(re => re.test(rel));

  const discovered = Array.isArray(options.files)
    ? options.files.map(normalizePath)
    : collectCandidateFiles(workspace, { maxFiles: options.maxFiles, maxFileBytes: options.maxFileBytes });

  const selected = discovered.filter(rel => !isExcluded(normalizePath(rel)));

  const findings = [];

  for (const rel of selected) {
    const normalized = normalizePath(rel);
    if (!normalized || normalized.includes('\0') || normalized.split('/').includes('..')) continue;

    const abs = path.join(workspace, normalized);
    let content;
    try {
      const stat = fs.lstatSync(abs);
      if (!stat.isFile() || stat.isSymbolicLink()) continue;
      content = fs.readFileSync(abs, 'utf8');
    } catch {
      continue;
    }

    findings.push(...analyzeVibeAppFile(normalized, content));
  }

  if (options.dependencyResolution !== false) {
    findings.push(...analyzeDependencyResolution(workspace));
  }

  const counts = { critical: 0, high: 0, medium: 0, low: 0 };
  for (const item of findings) counts[item.severity] = (counts[item.severity] || 0) + 1;

  let highestSeverity = 'none';
  for (const item of findings) {
    if (highestSeverity === 'none' || RANK[item.severity] > RANK[highestSeverity]) highestSeverity = item.severity;
  }

  const byCategory = {};
  for (const item of findings) byCategory[item.category] = (byCategory[item.category] || 0) + 1;

  return {
    schemaVersion: 1,
    engine: 'vibe-app-shield',
    generatedAt: new Date().toISOString(),
    scannedFiles: selected.length,
    findings,
    counts,
    byCategory,
    highestSeverity
  };
}

// ---------------------------------------------------------------------------
// Reporting
// ---------------------------------------------------------------------------

const CATEGORY_TITLES = {
  'data-exposure': 'Database and storage exposure',
  authorization: 'Ownership and access control',
  payments: 'Payment integrity',
  'cost-control': 'AI spend control',
  'supply-chain': 'Dependency resolution'
};

export function vibeAppMarkdown(report, mode = 'advisory') {
  const lines = [
    '# DevShield Vibe-Coded App Shield',
    '',
    'Mode: **' + mode + '**',
    'Scanned files: **' + report.scannedFiles + '**',
    'Findings: **' + report.findings.length + '** (critical ' + report.counts.critical + ', high ' + report.counts.high + ', medium ' + report.counts.medium + ', low ' + report.counts.low + ')',
    ''
  ];

  if (!report.findings.length) {
    lines.push(
      'No vibe-coded application signals were observed by this static heuristic pass.',
      '',
      'A clean result is **not** proof that the application is safe. These checks read source text only: they do not sign in, send a request, or inspect a running deployment.',
      ''
    );
  } else {
    const grouped = new Map();
    for (const item of report.findings) {
      if (!grouped.has(item.category)) grouped.set(item.category, []);
      grouped.get(item.category).push(item);
    }

    for (const [category, items] of grouped) {
      lines.push('## ' + (CATEGORY_TITLES[category] || category), '');
      for (const item of items) {
        lines.push(
          '- **' + item.severity.toUpperCase() + '** [' + item.rule + '] — ' + item.path + ':' + item.line,
          '  - ' + item.message,
          '  - Recommendation: ' + item.recommendation,
          '  - Confidence: ' + item.confidence
        );
      }
      lines.push('');
    }
  }

  lines.push(
    '## Scope',
    '',
    'This shield reports static signals in source text. It does not execute the application, reach the network, authenticate, or prove that any finding is exploitable. Medium-confidence findings in particular describe a missing signal in one file, which a reviewer may be able to resolve by pointing at middleware or a policy defined elsewhere.',
    ''
  );

  return lines.join('\n');
}

export function vibeAppSarif(report) {
  const ruleMap = new Map();

  for (const item of report.findings) {
    if (!ruleMap.has(item.rule)) {
      ruleMap.set(item.rule, {
        id: item.rule,
        name: item.rule,
        shortDescription: { text: item.message },
        help: { text: item.recommendation }
      });
    }
  }

  const level = severity => severity === 'critical' || severity === 'high'
    ? 'error'
    : severity === 'medium'
      ? 'warning'
      : 'note';

  return {
    version: '2.1.0',
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    runs: [{
      tool: {
        driver: {
          name: 'MABRIG DevShield Vibe-Coded App Shield',
          version: '3.3.0',
          rules: [...ruleMap.values()]
        }
      },
      results: report.findings.map(item => ({
        ruleId: item.rule,
        level: level(item.severity),
        message: { text: item.message },
        locations: [{
          physicalLocation: {
            artifactLocation: { uri: item.path },
            region: { startLine: item.line }
          }
        }],
        fingerprints: { 'devshield/vibe-app-shield': item.id }
      }))
    }]
  };
}

export function shouldFailVibeApp(report, failOn = 'high') {
  if (failOn === 'none') return false;
  const threshold = RANK[failOn] || RANK.high;
  return report.findings.some(item => RANK[item.severity] >= threshold);
}
