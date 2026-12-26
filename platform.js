'use strict';
// The platform commands: model, scan, workbench, cloud, ai and heal. Each returns
// { lines, status: 'pass' | 'warn' | 'fail', outcome, outputs, data }.
const { execFile } = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { GateError, call: send, sleep, git, clean, label, run: gateRun } = require('./core.js');
const { readCode, drawio } = require('./iac.js');

const CR = '/v2/code-review';
/** VS Code passes its own transport as o.request; the pipelines use the one in core.js. */
const call = (o, method, path, opts) => (o.request ? o.request(method, path, opts || {}) : send(o, method, path, opts));

// One read per command that Aribot answers with 402 when the company holds no licence for it.
const LICENCE = {
  gate: '/v1/pipeline/security-gates/', model: '/v2/threat-modeling/diagrams/0/summary/', cloud: '/v2/connector/scan/0',
  scan: `${CR}/repositories/`, ai: `${CR}/repositories/`, heal: `${CR}/repositories/`,
};
/** Asks Aribot for the licence before any file, code or path is sent. Aribot checks it again on every call. */
async function checkLicence(o, command) {
  if (!LICENCE[command]) return;
  try { await call(o, 'GET', LICENCE[command]); } catch (e) {
    // 404: licensed, there is no object 0. 403: this key may not read that address, or the company's agent governance
    // refuses it; both are decided again on the command itself.
    if (![403, 404].includes(e.status)) throw e;
  }
}
const RANK = { info: 0, low: 1, medium: 2, high: 3, critical: 4 };
const LEVELS = ['critical', 'high', 'medium', 'low'];
const UUID = /^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i;
const id = (v, what) => { const s = String(v || '').trim(); if (!UUID.test(s) && !/^[1-9]\d*$/.test(s)) throw new GateError(`${what} is missing or not an id`); return s; };
const counts = o => LEVELS.map(l => `${Number((o || {})[l]) || 0} ${l}`).join(', ');
const levels = o => LEVELS.map(l => String(Number((o || {})[l]) || 0));
const list = d => (Array.isArray(d) ? d : (d && d.results) || []);

function threshold(v) {
  const s = String(v || 'critical').trim().toLowerCase();
  if (s !== 'none' && !(s in RANK)) throw new GateError('fail-on must be critical, high, medium, low or none');
  return s;
}
const over = (by, level) => level !== 'none' && LEVELS.some(l => RANK[l] >= RANK[level] && Number((by || {})[l]) > 0);

/** For example: "4 critical and 7 high findings reach your limit (high)." */
const limit = (by, level, what) => {
  if (!over(by, level)) return '';
  const n = LEVELS.filter(l => RANK[l] >= RANK[level] && Number(by[l]) > 0).map(l => `${Number(by[l])} ${l}`);
  const one = n.length === 1 && /^1 /.test(n[0]);
  return `${n.length > 1 ? `${n.slice(0, -1).join(', ')} and ${n.at(-1)}` : n[0]} ${one ? what.replace(/s$/, '') : what} ${one ? 'reaches' : 'reach'} your limit (${level}).`;
};

async function poll(o, get, state, every = 10000) {
  const end = Date.now() + (Number(o.timeoutMinutes) || 30) * 60000;
  for (;;) {
    const d = await get();
    const s = state(d);
    if (s === 'done') return d;
    if (s === 'failed') throw new GateError('the analysis failed on the Aribot side. Open Aribot for the reason.');
    if (Date.now() > end) throw new GateError('the analysis did not finish in time. It continues in Aribot.');
    await (o.wait || sleep)(every);
  }
}
const scanDone = o => scanId => poll(o, () => call(o, 'GET', `${CR}/scans/${scanId}/`), d => (d.status === 'completed' ? 'done' : d.status === 'failed' ? 'failed' : ''));

/** A missing count is not a count of zero. */
function counted(t) {
  if (!t.open_by_severity || typeof t.open_by_severity !== 'object') throw new GateError('Aribot has not counted the open threats of this threat model yet. Run this again in a few minutes.');
}

async function workbenchLines(o, diagram) {
  const d = await call(o, 'GET', `/v2/threat-modeling/diagrams/${diagram}/summary/`);
  const t = d.threat_summary || {};
  return { d, t, tables: [{ title: 'Threats', head: ['', 'Critical', 'High', 'Medium', 'Low'], rows: [['All', ...levels(t)], ['Still open', ...levels(t.open_by_severity)]] }],
    notes: [`Security requirements: ${Number(t.requirements_total) || 0}. Controls: ${Number(t.controls_total) || 0}.`], lines: [`Threats: ${Number(t.total) || 0} (${counts(t)})`, `Still open: ${counts(t.open_by_severity)}`, `Security requirements: ${Number(t.requirements_total) || 0}. Controls: ${Number(t.controls_total) || 0}`] };
}
const link = (o, diagram) => `${new URL(o.host || 'https://aribot.ayurak.com').origin}/threat-modeling/diagrams/${diagram}/`;

async function model(o) {
  const found = readCode(o.cwd);
  const file = drawio(found);
  const name = `${clean(o.repoName || 'repository').replace(/[^\w.-]+/g, '-')}-from-code.drawio`;
  const form = new FormData();
  form.append('file', new Blob([file]), name); form.append('filename', name);
  const up = await call(o, 'POST', '/v2/threat-modeling/diagrams/upload-and-analyze/', { form, timeoutMs: 180000 });
  const diagram = id(up.id, 'the new diagram');
  let review = false;
  await poll(o, () => call(o, 'GET', `/v2/threat-modeling/diagrams/${diagram}/processing-status/`), s => {
    const v = String(s.status || '').toLowerCase(); review = v === 'review';
    return v === 'completed' || review ? 'done' : v === 'failed' ? 'failed' : '';
  });
  const w = await workbenchLines(o, diagram);
  // Zero components means nothing was modelled. Zero threats must never read as a safe design.
  if (!Number((w.d.diagram_summary || {}).components_total)) throw new GateError(`Aribot could not read the diagram, so there is no threat model yet. Open ${link(o, diagram)} for the reason.`);
  const none = !Number(w.t.total); if (!none) counted(w.t);
  const read = `Threat model from code: ${found.resources} ${found.resources === 1 ? 'resource' : 'resources'} in ${found.files} ${found.files === 1 ? 'file' : 'files'}, ${found.nodes.length} component types, ${found.edges.length} connections`;
  const wait = 'No threats are listed yet. A person has to confirm the component types in Aribot first.';
  const some = 'Some components need a person to confirm their type in Aribot before their threats appear.';
  const lines = [read, ...(none ? [wait] : w.lines), `Open it: ${link(o, diagram)}`];
  if (review && !none) lines.push(some);
  return { lines, status: review || none ? 'warn' : 'pass', outcome: 'modelled', outputs: { diagram }, data: w.d, title: 'Aribot Threat Modeling from code', word: review || none ? '' : 'Created',
    tables: none ? [] : w.tables, notes: [read, ...(none ? [wait] : w.notes), ...(review && !none ? [some] : [])], link: link(o, diagram) };
}

async function workbench(o) {
  const diagram = id(o.diagram, 'diagram'); const w = await workbenchLines(o, diagram); counted(w.t);
  const unrated = Number(w.t.open_by_severity.unknown) || 0;
  if (unrated) { const m = `${unrated} open threats have no severity yet, so no limit applies to them.`; w.lines.push(m); w.notes.push(m); }
  return { lines: ['Threat workbench', ...w.lines, `Open it: ${link(o, diagram)}`], status: over(w.t.open_by_severity, threshold(o.failOn)) ? 'fail' : unrated ? 'warn' : 'pass', outcome: 'read', outputs: { diagram }, data: w.d, title: 'Aribot Threat Workbench', word: threshold(o.failOn) === 'none' ? 'Read' : '', reason: limit(w.t.open_by_severity, threshold(o.failOn), 'open threats'), tables: w.tables, notes: w.notes, link: link(o, diagram) };
}

const sameRepo = u => String(u || '').trim().toLowerCase().replace(/^git@([^:]+):/, 'https://$1/').replace(/^https?:\/\/([^@/]*@)?/, '').replace(/(\.git)?\/*$/, '');
/**
 * The tracked files of the checked-out commit: untracked files and local secrets stay behind.
 * git leaves out what .gitattributes marks export-ignore, so a change could hide its own file from the
 * scan. The archive is therefore made from a copy of the tree without .gitattributes, in a temporary index.
 * Files Aribot never reads (images, video, fonts, programs, packed files, installed packages) are left out.
 */
const UNREAD = /\.(png|jpe?g|gif|bmp|tiff|ico|svg|webp|avif|heic|psd|mp4|avi|mov|mkv|webm|mp3|wav|ogg|flac|m4a|exe|dll|so|dylib|bin|pdf|docx?|xlsx?|pptx?|woff2?|ttf|eot|otf|pyc|class|o|obj|zip|gz|tgz|bz2|xz|7z|rar|jar|war)$|(^|\/)(node_modules|__pycache__|\.svn|dist|build|\.next)\//i;
/** Keys and credentials that were committed: they stay on the build machine, and the report says how many. */
const SECRET = /(^|\/)(id_(rsa|dsa|ecdsa|ed25519)|credentials(\.json)?|[^/]*service[-_]?account[^/]*\.json|\.netrc|\.npmrc|\.pypirc|\.htpasswd|\.git-credentials|\.env(\.(?!example$|sample$|template$)[^/]*)?|[^/]*\.(pem|key|p12|pfx|jks|keystore|kdbx|ppk|tfstate|tfstate\.backup))$/i;
const withheld = n => (n ? `${n} ${n === 1 ? 'file looks' : 'files look'} like a key or credential (for example .pem, .key or .env). ${n === 1 ? 'It was' : 'They were'} not sent to Aribot or scanned. Remove keys from the repository and replace them.` : '');
async function archive(cwd, seen = {}) {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'aribot-'));
  try {
    fs.mkdirSync(path.join(tmp, 'objects'));
    const objects = path.resolve(cwd, git(['rev-parse', '--git-path', 'objects'], cwd).trim());
    const env = { GIT_INDEX_FILE: path.join(tmp, 'index'), GIT_OBJECT_DIRECTORY: path.join(tmp, 'objects'), GIT_ALTERNATE_OBJECT_DIRECTORIES: JSON.stringify(objects) };
    git(['read-tree', 'HEAD'], cwd, { env });
    const all = git(['ls-files', '-z', '--full-name', ':/'], cwd, { env }).split('\0').filter(Boolean);
    const secrets = all.filter(f => SECRET.test(f) && !UNREAD.test(f)); seen.withheld = secrets.length;
    const drop = [...new Set([...secrets, ...all.filter(f => /(^|\/)\.gitattributes$/i.test(f) || UNREAD.test(f))])];
    const top = git(['rev-parse', '--show-toplevel'], cwd).trim();
    if (drop.length) git(['update-index', '--force-remove', '-z', '--stdin'], top, { env, input: `${drop.join('\0')}\0` });
    const tree = git(['write-tree', '--missing-ok'], top, { env }).trim();
    return await new Promise((ok, no) => execFile('git', ['archive', '--format=tar.gz', tree], { cwd, env: { ...process.env, ...env }, encoding: 'buffer', maxBuffer: 512 * 1024 * 1024 },
      (e, out) => (e ? no(new GateError(`git archive failed: ${String(e.message).trim()}`)) : ok(out))));
  } finally { fs.rmSync(tmp, { recursive: true, force: true }); }
}

async function uploadCode(o, body) {
  const seen = {}; const tar = await archive(o.cwd, seen); o.withheld = withheld(seen.withheld);
  if (tar.length > 100 * 1024 * 1024) throw new GateError('the code is over 100 MB, without images, video and packages. Connect the repository in Aribot and scan it there.');
  const scan = await call(o, 'POST', `${CR}/scans/`, { json: body });
  const scanId = id(scan.id, 'the new scan');
  const form = new FormData(); form.append('files', new Blob([tar]), 'code.tar.gz');
  const up = await call(o, 'POST', `${CR}/scans/${scanId}/upload/`, { form, timeoutMs: 300000 });
  if (!up.uploaded) throw new GateError('Aribot did not accept the code archive');
  return scanId;
}

const FINAL = ['mitigated', 'partially_mitigated', 'not_mitigated'];
/** Aribot checks the threats against the code after the scan itself has ended. */
async function traced(o, scanId) {
  let finished = false;
  for (let left = Math.min(Number(o.timeoutMinutes) || 30, 15) * 6; left > 0; left--) {
    const s = (await call(o, 'GET', `${CR}/scans/${scanId}/`)).summary || {};
    finished = Boolean(s.threats_verified_at) && !s.threats_verify_error;
    if (s.threats_verified_at || s.threats_verify_error) break;
    await (o.wait || sleep)(10000);
  }
  const t = await call(o, 'GET', `${CR}/scans/${scanId}/traceability/`);
  const all = (t.rows || []).filter(r => r.verification && r.threat); const rows = all.filter(r => !unread(r));
  const n = s => rows.filter(r => r.verification.status === s).length;
  const worst = Math.max(-1, ...all.filter(unread).map(r => RANK[r.threat.severity] ?? RANK.critical));
  return { t, finished, worst, open: rows.filter(r => ['not_mitigated', 'partially_mitigated'].includes(r.verification.status)).sort((a, b) => (RANK[b.threat.severity] || 0) - (RANK[a.threat.severity] || 0)),
    total: (t.rows || []).length, unread: all.length - rows.length, checked: rows.filter(r => FINAL.includes(r.verification.status)).length, fixed: n('mitigated'), partly: n('partially_mitigated'), cloud: n('awaiting_cloud_scan') };
}
/** Why the threat is open. The gaps are a list of every unmet requirement, so only a single one can stand for the threat. */
const gap = r => {
  if (r.verification.why_open) return r.verification.why_open;
  const all = (r.gaps || []).length ? r.gaps : (r.requirements || []).flatMap(q => q.gaps || []);
  return all.length === 1 ? all[0] : all.length ? `${all.length} requirements are not met. Open Aribot for the list.` : '';
};
// Aribot stores an open verdict when it could not read the answer of its AI. That is no check: no confidence and no evidence.
const unread = r => r.verification.could_not_check === true || r.verification.status === 'not_mitigated' && r.verification.confidence === 0 && !r.evidence;

async function scan(o) {
  const level = threshold(o.failOn);
  const body = { scan_type: 'full' };
  if (o.diagram) body.diagram_id = id(o.diagram, 'diagram');
  const repo = o.repoUrl && list(await call(o, 'GET', `${CR}/repositories/`)).find(r => sameRepo(r.url) === sameRepo(o.repoUrl));
  if (repo) body.repository = repo.id;
  const scanId = await uploadCode(o, body);
  await call(o, 'POST', `${CR}/scans/${scanId}/start/`, { json: {} });
  const d = await scanDone(o)(scanId);
  if (!Number(d.files_scanned)) throw new GateError('the scan read no files, so it says nothing about this code');
  // The server's summary can leave out findings that were added late, so the listed findings count too.
  const by = {}; for (const l of LEVELS) by[l] = Math.max(Number((d.issues_summary || {})[l]) || 0, (d.issues || []).filter(i => i.severity === l).length);
  const lines = [`Code scan: ${d.files_scanned} ${Number(d.files_scanned) === 1 ? 'file' : 'files'}, ${Number(d.issues_found) || 0} findings (${counts(by)})`];
  const issues = [...(d.issues || [])].sort((a, b) => (RANK[b.severity] || 0) - (RANK[a.severity] || 0));
  for (const i of issues.filter(i => RANK[i.severity] >= RANK.high).slice(0, 50)) lines.push(clean(`  ${i.file_path || '(no file)'}${i.line_start ? `:${i.line_start}` : ''}  ${String(i.severity).toUpperCase()}  ${i.title}`));
  const data = { scan: d };
  const tables = [{ head: ['Critical', 'High', 'Medium', 'Low'], rows: [levels(by)] }, { title: 'Findings', head: ['Severity', 'Where', 'Finding', 'Details'], rows: issues.map(i => [label(i.severity), `${i.file_path || ''}${i.line_start ? `:${i.line_start}` : ''}`, i.title, i.ai_recommendation || i.description || '']) }];
  const notes = [...(o.withheld ? [o.withheld] : []), `${d.files_scanned} ${Number(d.files_scanned) === 1 ? 'file' : 'files'} scanned.`];
  let status = over(by, level) ? 'fail' : 'pass'; let short = '';
  // Files the AI gave no readable answer for were not checked: with a limit set, that is not a pass.
  const missed = Number((d.summary || {}).unexamined_count) || 0;
  if (missed) {
    const m = `${missed} files could not be checked: ${((d.summary || {}).unexamined_files || []).slice(0, 10).join(', ')}. Run the scan again.`;
    lines.push(clean(m)); notes.push(m); if (status === 'pass') status = level === 'none' ? 'warn' : 'fail';
  }
  if (d.diagram || d.diagram_uuid) {
    const v = await traced(o, scanId); data.traceability = v.t;
    const line = `Traceability: ${v.total} threats in the design, ${v.checked} checked in this code (${v.fixed} fixed, ${v.partly} partly, ${v.checked - v.fixed - v.partly} open), ${v.cloud} need a cloud scan${v.unread ? `, ${v.unread} could not be checked` : ''}`;
    lines.push(line); notes.push(line);
    for (const r of v.open.slice(0, 30)) lines.push(clean(`  ${r.component}  ${String(r.threat.severity).toUpperCase()}  ${r.threat.name}  ${gap(r)}`));
    const cited = v.open.some(r => (r.evidence || {}).file);
    tables.push({ title: 'Threats still open in this code', head: ['Severity', 'Component', 'Threat', 'Why it is open', ...(cited ? ['Where'] : [])], rows: v.open.map(r => [label(r.threat.severity), r.component, r.threat.name, gap(r), ...(cited ? [(r.evidence || {}).file || ''] : [])]) });
    const late = !v.finished ? 'Aribot did not finish checking the threats against this code, so this list is incomplete. Open Aribot for the final result.' : !v.checked ? 'No threat could be checked against this code.' : v.unread ? `${v.unread} threats could not be checked against this code. Scan again or check them in Aribot.` : '';
    if (late) { lines.push(late); notes.push(late); if (status === 'pass') status = 'warn'; }
    // With a limit set by the user, threats that were not checked are not a pass.
    const asked = String(o.failOn || '').trim() && level !== 'none';
    if (asked && (!v.finished || v.worst >= RANK[level])) { status = 'fail'; short = v.finished ? `Threats at or above ${level} could not be checked against this code.` : 'Aribot did not finish checking the threats against this code.'; }
  } else lines.push('No threat model is linked, so there is no traceability. Set the diagram input.');
  if (!repo) lines.push('This repository is not connected in Aribot, so fixes cannot be opened as pull requests.');
  if (!repo) notes.push('Connect this repository in Aribot to open fixes as pull requests.');
  return { lines, status, outcome: 'scanned', outputs: { scan: scanId }, data, title: 'Aribot Code Security scan', reason: limit(by, level, 'findings') || (missed ? `${missed} files could not be checked.` : short), tables, notes,
    marks: issues.filter(i => RANK[i.severity] >= RANK.medium).map(i => ({ file: i.file_path, line: i.line_start, severity: i.severity, text: `${i.title}. ${i.ai_recommendation || i.description || ''}` })) };
}

async function cloud(o) {
  if (!o.cloudAccount) {
    const acc = list(await call(o, 'GET', '/v2/accounts/')).filter(a => Number(a.id) > 0 && ['aws', 'azure', 'gcp'].includes(String(a.service).toLowerCase()));
    const lines = [`Cloud accounts connected: ${acc.length}`];
    // The answer can hold connection details: only these fields are ever read.
    for (const a of acc) lines.push(clean(`  ${a.id}  ${a.service}  ${a.name}  ${a.enable === false ? 'off' : 'on'}`));
    lines.push('Connect an account in Aribot with its keyless setup. Cloud credentials never go through this pipeline.', 'Set the cloud-account input to one of these ids to scan it.');
    return { lines, status: acc.length ? 'pass' : 'warn', outcome: 'listed', outputs: {}, data: { accounts: acc.map(a => ({ id: a.id, service: a.service, name: a.name, enabled: a.enable !== false })) },
      title: 'Aribot Cloud Security accounts', word: `${acc.length} connected`, reason: acc.length ? 'This step lists accounts. It did not scan them.' : 'No cloud account is connected in Aribot.',
      tables: [{ head: ['Cloud', 'Accounts', 'Scanning on'], rows: Object.entries({ aws: 'AWS', azure: 'Azure', gcp: 'Google Cloud' }).map(([k, n]) => [n, acc.filter(a => String(a.service).toLowerCase() === k)]).filter(([, a]) => a.length).map(([n, a]) => [n, a.length, a.filter(x => x.enable !== false).length]) }],
      notes: ['The log of this step lists each account with its id. Set the cloud-account input to an id to scan that account.'] };
  }
  const level = threshold(o.failOn);
  const json = { account_id: Number(id(o.cloudAccount, 'cloud-account')), scan_type: 'compliance' };
  if (o.diagram) json.diagram_id = id(o.diagram, 'diagram');
  const job = await call(o, 'POST', '/v2/connector/scan', { json });
  const done = await poll(o, () => call(o, 'GET', `/v2/connector/scan/job/${id(job.celery_task_id, 'the scan job')}`), d => (d.state === 'SUCCESS' ? 'done' : ['FAILURE', 'REVOKED'].includes(d.state) || d.status === 'failed' ? 'failed' : ''), 15000);
  if (!done.scan_id) throw new GateError('the cloud scan ended without a stored result');
  const s = await call(o, 'GET', `/v2/connector/scan/${id(done.scan_id, 'the cloud scan')}`);
  const v = s.violations_summary || {};
  if (!Number(v.results_evaluated)) throw new GateError('the cloud scan evaluated nothing, so it says nothing about this account');
  return { lines: [`Cloud scan: ${v.results_evaluated} checks, ${Number(v.violations) || 0} failed (${counts(v.by_severity)})`], status: over(v.by_severity, level) ? 'fail' : 'pass', outcome: 'scanned', outputs: {}, data: s, title: 'Aribot Cloud Security scan', reason: limit(v.by_severity, level, 'failed checks'),
    tables: [{ title: 'Failed checks', head: ['Critical', 'High', 'Medium', 'Low'], rows: [levels(v.by_severity)] }], notes: [`${v.results_evaluated} checks, ${Number(v.violations) || 0} failed.`] };
}

/** Every AI use of a discovery run: Aribot lists them in pages of 200. */
async function everyUse(o, scanId) {
  const all = [];
  for (let page = 1; page <= 100; page++) {
    const d = await call(o, 'GET', `${CR}/shadow-ai/discoveries/`, { query: { scan_id: scanId, page_size: '200', page: String(page) } });
    const part = list(d); all.push(...part);
    const total = Number(d && d.total);
    if (Number.isFinite(total) && d.total !== null ? all.length >= total : part.length < 200) return all;
    if (!part.length) break;
  }
  throw new GateError('Aribot did not return the whole list of AI in use, so there is no result. Run this again.');
}

async function ai(o) {
  const src = await uploadCode(o, { scan_type: 'full' });
  const started = await call(o, 'POST', `${CR}/shadow-ai/start/`, { json: { scan_id: src } });
  const aiScan = id(started.scan_id, 'the AI discovery scan');
  await scanDone(o)(aiScan);
  // The result of a run is about this repository. Company totals go only into the JSON report: others can read the run.
  // A discovery run also covers the company's connected repositories: keep the files of this one.
  const tracked = new Set(git(['ls-files', '-z'], o.cwd).split('\0').filter(Boolean));
  const all = await everyUse(o, aiScan); const plain = u => String(u.file_path || '').replace(/^(\.?\/)+/, '');
  const uses = []; let lost = 0;
  for (const u of all.filter(u => u.discovery_source === 'code')) {
    const f = plain(u);
    if (tracked.has(f)) uses.push({ ...u, file_path: f });
    // A path that only ends like a file of this repository can be this code under another folder name.
    else if (f.split('/').some((_, i, p) => i > 0 && i < p.length - 1 && tracked.has(p.slice(i).join('/')))) lost++;
  }
  const r = await call(o, 'GET', `${CR}/shadow-ai/report/`);
  const decision = u => ({ sanctioned: 'approved', unsanctioned: 'not approved' }[u.classification] || 'no decision yet');
  const lines = [`AI found in this code: ${uses.length}`, ...uses.slice(0, 50).map(u => clean(`  ${u.file_path || '(no file)'}${u.line_start ? `:${u.line_start}` : ''}  ${u.ai_provider}  ${u.model_name || ''}  ${decision(u)}${u.has_hardcoded_key ? ', key written in the code' : ''}`))];
  const unsure = lost ? `${lost} AI use(s) could not be tied to a file in this code. Check them in Aribot.` : '';
  if (unsure) lines.push(unsure);
  const bad = uses.filter(u => u.classification !== 'sanctioned' || u.has_hardcoded_key);
  return { lines, status: bad.length || lost ? (o.strict ? 'fail' : 'warn') : 'pass', outcome: 'discovered', outputs: {}, data: { this_code: uses, company: r }, title: 'Aribot Shadow AI Discovery',
    reason: bad.length ? `${bad.length} of ${uses.length} AI ${uses.length === 1 ? 'use' : 'uses'} in this code ${bad.length === 1 ? 'needs' : 'need'} attention: not approved, no decision yet, or a key in the code.` : unsure, notes: [...(unsure ? [unsure] : []), ...(o.withheld ? [o.withheld] : [])],
    tables: [{ title: 'AI in this code', head: ['Provider', 'Model', 'Where', 'Decision', 'Key in code'], rows: uses.map(u => [u.ai_provider, u.model_name || '', `${u.file_path || ''}${u.line_start ? `:${u.line_start}` : ''}`, decision(u), u.has_hardcoded_key ? 'yes' : 'no']) }],
    marks: bad.map(u => ({ file: u.file_path, line: u.line_start, severity: u.has_hardcoded_key ? 'high' : 'medium', text: `${u.ai_provider}: ${decision(u)}${u.has_hardcoded_key ? ', key written in the code' : ''}` })) };
}

/** Refuses a scan that is not of this repository: its fix could be opened on another repository of the company. */
async function ownScan(o, scanId) {
  const s = await call(o, 'GET', `${CR}/scans/${id(scanId, 'scan')}/`);
  if (!s.repository) throw new GateError('this scan is not linked to a connected repository, so no fix is opened. Connect the repository in Aribot and scan again.');
  const repo = await call(o, 'GET', `${CR}/repositories/${s.repository}/`);
  if (!o.repoUrl || sameRepo(repo.url) !== sameRepo(o.repoUrl)) throw new GateError('this scan belongs to another repository, so no fix is opened');
}

/** The branch of the checked-out code. A build of a pull request has no branch checked out, so its wrapper names it. */
function branchOf(o) {
  if (o.branch) return o.branch;
  try { return git(['symbolic-ref', '--short', '-q', 'HEAD'], o.cwd).trim(); } catch { return ''; }
}

/** Opens fix pull requests. Aribot applies the company's approval rules and the repository's consent. */
async function heal(o) {
  const scanId = id(o.scan, 'scan'); const level = threshold(!o.failOn || o.failOn === 'none' ? 'high' : o.failOn);
  const max = Math.min(Math.max(Number(o.maxFixes) || 1, 1), 5);
  await ownScan(o, scanId); const branch = branchOf(o);
  const t = await call(o, 'GET', `${CR}/scans/${scanId}/traceability/`);
  const rows = (t.rows || []).filter(r => r.verification && r.verification.source === 'code' && ['not_mitigated', 'partially_mitigated'].includes(r.verification.status) && RANK[r.threat.severity] >= RANK[level])
    .sort((a, b) => RANK[b.threat.severity] - RANK[a.threat.severity]).slice(0, max);
  const lines = [`Fixes to try: ${rows.length} (limit ${max})`]; const prs = [];
  for (const r of rows) {
    const f = await call(o, 'POST', `${CR}/scans/${scanId}/threats/${encodeURIComponent(r.threat.id)}/open-pr/`, { json: branch ? { branch } : {}, timeoutMs: 300000 });
    if (f.status === 'pr_created') { prs.push({ number: f.pr_number, url: f.pr_url }); lines.push(clean(`  ${r.threat.code}: pull request ${f.pr_url}`)); } else lines.push(clean(`  ${r.threat.code}: ${f.status}. ${f.message || ''}`));
  }
  if (prs.length && o.autoMerge) for (const p of prs) lines.push(clean(`  #${p.number}: ${await o.autoMerge(p)}`));
  return { lines, status: rows.length && !prs.length ? 'warn' : 'pass', outcome: prs.length ? 'fixes_opened' : 'no_fix_opened', outputs: { 'pull-requests': prs.map(p => p.number).join(',') }, title: 'Aribot Autonomous Remediation (Self-Healing)', notes: lines };
}

const COMMANDS = { gate: gateRun, model, scan, workbench, cloud, ai, heal };
async function run(o) {
  const c = String(o.command || 'gate').trim().toLowerCase();
  if (!Object.hasOwn(COMMANDS, c)) throw new GateError(`command must be one of ${Object.keys(COMMANDS).join(', ')}`);
  await checkLicence(o, c);
  return COMMANDS[c](o);
}
module.exports = { run, ownScan, checkLicence, sameRepo, archive, COMMANDS };
