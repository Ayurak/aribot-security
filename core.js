'use strict';
// The Aribot gate for CI: sends changed file paths and line ranges (never file contents) to
// POST /aribot-api/v2/gates/decide/ and maps the server's decision to a pipeline result.
// No dependencies. Same rules as the aribot CLI (cli.py: parse_unified_diff, changed_files, check).
const { execFileSync } = require('node:child_process');

const VERSION = '1.0.5';
const DEFAULT_HOST = 'https://aribot.ayurak.com';
const TIMEOUT_MS = 120000;

class GateError extends Error {}

function git(args, cwd, { env, input } = {}) {
  try {
    return execFileSync('git', args, { cwd, input, env: env ? { ...process.env, ...env } : process.env, encoding: 'utf8', maxBuffer: 512 * 1024 * 1024, stdio: [input === undefined ? 'ignore' : 'pipe', 'pipe', 'pipe'] });
  } catch (e) {
    throw new GateError(`git ${args[0]} failed: ${String((e && e.stderr) || (e && e.message) || e).trim()}`);
  }
}

function parseDiff(diff) {
  const files = [];
  let cur = null;
  let header = false;
  // A deleted file, and the old path of a renamed one, go as the whole file (no line ranges): the
  // server reads an empty list as every line, so removing code is checked like changing it.
  for (const line of diff.split('\n')) {
    if (line.startsWith('diff --git ')) {
      header = true;
      const m = /^diff --git "?a\/(.*?)"? "?b\/(.*?)"?$/.exec(line);
      cur = m ? { path: m[2], changed_lines: [] } : null;
      if (cur) files.push(cur);
    } else if (header && line.startsWith('deleted file mode')) {
      if (cur) cur.deleted = true;
    } else if (header && line.startsWith('rename from ')) {
      let from = line.slice(12).replace(/[\t\r]+$/, '');
      if (from.startsWith('"') && from.endsWith('"')) from = from.slice(1, -1);
      if (from) files.push({ path: from, changed_lines: [], deleted: true });
    } else if (header && line.startsWith('+++ ')) {
      let t = line.slice(4).replace(/[\t\r]+$/, '');
      if (t.startsWith('"') && t.endsWith('"')) t = t.slice(1, -1);
      if (t === '/dev/null') { if (cur) cur.deleted = true; continue; }
      const path = t.startsWith('b/') ? t.slice(2) : t;
      if (cur) cur.path = path; else { cur = { path, changed_lines: [] }; files.push(cur); }
    } else if (line.startsWith('@@')) {
      header = false;
      const m = /^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@/.exec(line);
      if (!cur || !m || cur.deleted) continue;
      const start = Math.max(Number(m[1]), 1);
      const count = m[2] === undefined ? 1 : Number(m[2]);
      cur.changed_lines.push([start, count <= 0 ? start : start + count - 1]);
    }
  }
  const seen = new Set();
  return files.filter(f => f.path && !seen.has(f.path) && seen.add(f.path)).map(f => ({ path: f.path, changed_lines: f.changed_lines }));
}

function changedFiles(base, cwd) {
  if (!base || base.startsWith('-')) throw new GateError('no base to compare with. Set the base input, for example origin/main.');
  let since;
  try {
    since = git(['merge-base', base, 'HEAD'], cwd).trim();
  } catch (e) {
    throw new GateError(`cannot find where this change left "${base}". Check out the full history (fetch depth 0). ${e.message}`);
  }
  // --text: a .gitattributes entry in the change itself could otherwise mark a file as binary and hide its lines.
  return parseDiff(git(['-c', 'core.quotepath=off', 'diff', '--text', '--unified=0', '--no-color', '--no-ext-diff', '--no-textconv', since, 'HEAD', '--'], cwd));
}

function checkHost(raw) {
  let u;
  try { u = new URL(String(raw || '').trim() || DEFAULT_HOST); } catch { throw new GateError(`the Aribot URL must look like ${DEFAULT_HOST}`); }
  if (u.protocol !== 'https:') throw new GateError('the Aribot URL must use https');
  if (u.username || u.password || u.search || u.hash || !/^\/*$/.test(u.pathname)) throw new GateError(`the Aribot URL must be the host only, for example ${DEFAULT_HOST}`);
  return u.origin;
}

const KNOWN = { 401: 'the API key is missing, expired or revoked', 402: 'this needs a licence or credit in Aribot', 403: 'the API key has no access to this', 404: 'not found', 429: 'too many requests this hour' };
const REFUSED = { governed_capability: 'your company enforces agent governance, which does not allow this scan to start from here. Start it in Aribot', payment_required: 'there is not enough credit for this. Top up in Aribot, then run it again', quota_exceeded: 'your company has reached the limit of its licence. Ask your company admin to raise it in Aribot' };
const sleep = ms => new Promise(r => setTimeout(r, ms));

/** One call to Aribot. Only GET is retried; a POST may start work or cost credit, so it is sent once. */
async function call({ host, apiKey, fetchImpl = fetch, wait = sleep }, method, path, { json, form, query, timeoutMs = TIMEOUT_MS } = {}) {
  const origin = checkHost(host);
  if (!apiKey) throw new GateError('no API key. Pull requests from forks do not receive secrets.');
  const qs = query ? `?${new URLSearchParams(query)}` : '';
  const headers = { Accept: 'application/json', 'User-Agent': `aribot-ci/${VERSION}`, 'X-API-Key': apiKey };
  if (json !== undefined) headers['Content-Type'] = 'application/json';
  for (let attempt = 1; ; attempt++) {
    const last = method !== 'GET' || attempt >= 3;
    let res;
    let text;
    try {
      res = await fetchImpl(`${origin}/aribot-api${path}${qs}`, {
        method, redirect: 'manual', signal: AbortSignal.timeout(timeoutMs), headers,
        body: json !== undefined ? JSON.stringify(json) : form,
      });
      text = await res.text();
    } catch (e) {
      if (!last) { await wait(2000 * attempt); continue; }
      throw new GateError(`no answer from ${origin} (${(e && e.name) || 'error'})`);
    }
    if ([429, 502, 503, 504].includes(res.status) && !last) { await wait(5000 * attempt); continue; }
    let data = null;
    try { data = JSON.parse(text); } catch { /* handled below */ }
    if (!res.ok) {
      const feature = data && res.status === 402 && (data.feature || (Array.isArray(data.features) && data.features.join(' or ')));
      const why = data && (feature && data.error === 'license_required' && `your company has no licence for ${feature}. Ask your company admin, or request it in Aribot`) || data && (REFUSED[data.error] || data.detail || data.message || (data.error && data.error.message) || (typeof data.error === 'string' && data.error));
      const err = new GateError(`Aribot answered HTTP ${res.status}: ${why || KNOWN[res.status] || 'request refused'}`);
      err.status = res.status;
      throw err;
    }
    if (!data || typeof data !== 'object') throw new GateError('Aribot returned an answer that is not JSON');
    return data;
  }
}

async function decide({ body, ...conn }) {
  const data = await call(conn, 'POST', '/v2/gates/decide/', { json: body });
  if (!('outcome' in data)) throw new GateError('Aribot did not return a gate decision');
  return data;
}

// File names and server text are printed to a log that the CI system scans for commands.
const clean = s => String(s === null || s === undefined ? '' : s)
  .replace(/[\r\n\u2028\u2029]+/g, ' ').replace(/[\x00-\x1f\x7f]/g, '').replace(/##(?=vso|\[)/gi, '# #').replace(/::/g, ': :');

function report(data, gate) {
  const lines = [`Aribot gate (${clean(gate)}): ${clean(data.outcome).toUpperCase()}`];
  for (const r of data.reasons || []) lines.push(`  - ${clean(r)}`);
  for (const f of data.findings || []) {
    const where = f.file ? `${f.file}${f.line_start ? `:${f.line_start}` : ''}` : '(no file)';
    const fix = String(f.guidance || '').split('\n').map(x => x.trim()).find(x => x && !x.startsWith('Self-heal action:')) || 'no fix steps recorded';
    lines.push(clean(`  ${where}  ${String(f.severity || 'unrated').toUpperCase()}  ${f.threat_name || f.message || f.rule_key || 'finding'}  fix: ${fix}`));
  }
  const un = data.unmapped_files || [];
  if (un.length) {
    lines.push('Changed files not mapped to a diagram component:');
    for (const p of un.slice(0, 50)) lines.push(`  ${clean(p)}`);
    if (un.length > 50) lines.push(`  and ${un.length - 50} more`);
  }
  return lines;
}

const label = s => { const t = String(s || 'unrated'); return t[0].toUpperCase() + t.slice(1); };

/** 'pass' | 'warn' | 'fail'. Anything other than allow or warn fails. */
function result(outcome, strict) {
  if (outcome === 'allow') return 'pass';
  if (outcome === 'warn') return strict ? 'fail' : 'warn';
  return 'fail';
}

/** The commit to report. A given commit must be the checked-out one, or the PR head of a checked-out merge commit;
 * otherwise the files sent would not be the change being judged (pull_request_target, or a checkout of main). */
function checkedOut(headSha, cwd) {
  const here = git(['rev-parse', 'HEAD'], cwd).trim().toLowerCase();
  const want = String(headSha || '').trim().toLowerCase();
  if (!want || want === here) return here;
  let second = '';
  try { second = git(['rev-parse', '-q', '--verify', 'HEAD^2'], cwd).trim().toLowerCase(); } catch { /* not a merge commit */ }
  if (want === second) return want;
  throw new GateError(`the checked-out code (${here.slice(0, 12)}) is not the change being checked (${clean(want).slice(0, 12)}). Check out the pull request's code, then run the gate again.`);
}

/** owner/name of a repository address, also for Azure Repos (organization/project/_git/name). */
function repoPath(u) {
  let s = String(u || '').trim(); try { s = decodeURIComponent(s); } catch { /* keep as it is */ }
  return s.toLowerCase().replace(/^git@([^:]+):/, 'https://$1/').replace(/^https?:\/\/[^/]+\//, '').replace(/(^|\/)_git\//, '$1').replace(/(\.git)?\/*$/, '');
}
/** Is the gate configuration certainly of another repository? Only the last part is compared: hosts name the rest differently. */
function otherRepo(configured, repoUrl) {
  const name = u => repoPath(u).split('/').pop();
  return Boolean(name(configured) && name(repoUrl) && name(configured) !== name(repoUrl));
}

async function run({ host, apiKey, gateConfig, gate, base, headSha, strict, cwd, repoUrl, fetchImpl }) {
  if (!/^[1-9]\d*$/.test(String(gateConfig || '').trim())) throw new GateError('the gate configuration must be its number in Aribot');
  const files = changedFiles(base, cwd);
  const head = checkedOut(headSha, cwd);
  const data = await decide({ host, apiKey, fetchImpl, body: { gate_config_id: Number(gateConfig), gate, head_sha: head, files, dirty: false } });
  const found = data.findings || [];
  const other = otherRepo(data.repository, repoUrl) ? `Gate configuration ${Number(gateConfig)} is for ${clean(data.repository)}, not for this repository, so this result does not describe this code. Use the configuration of this repository.` : '';
  // An allow that was decided on another repository is not a pass.
  let status = result(data.outcome, strict); if (other && status === 'pass') status = strict ? 'fail' : 'warn';
  const lines = report(data, gate); if (other) lines.splice(1, 0, `  - ${other}`);
  return {
    lines, status, outcome: clean(data.outcome), data, title: 'Aribot Pipeline Security gate',
    reason: other || { pass: 'The change is allowed.', warn: 'The change is allowed, with warnings.', fail: data.outcome === 'block' ? 'The change is blocked.' : `The gate answered: ${clean(data.outcome)}.` }[status],
    tables: [{ title: 'Findings', head: ['Severity', 'Where', 'Finding', 'Next step'], rows: found.map(f => [label(f.severity), f.file ? `${f.file}${f.line_start ? `:${f.line_start}` : ''}` : '', f.threat_name || f.message || f.rule_key || 'finding', String(f.guidance || '').split('\n')[0]]) },
      { title: 'Changed files without a component in the threat model', head: ['File'], rows: (data.unmapped_files || []).map(p => [p]) }],
    // The list above already names these files.
    notes: (data.reasons || []).filter(n => !/^\d+ changed files? (is|are) not mapped/.test(n)),
    marks: found.map(f => ({ file: f.file, line: f.line_start, severity: f.severity || 'medium', text: f.threat_name || f.message || f.rule_key || 'finding' })),
  };
}

module.exports = { VERSION, DEFAULT_HOST, GateError, git, call, sleep, parseDiff, changedFiles, checkedOut, checkHost, decide, report, result, run, clean, label, otherRepo };
