'use strict';
// The platform commands: model, scan, workbench, cloud, ai and heal. Each returns
// { lines, status: 'pass' | 'warn' | 'fail', outcome, outputs, data }.
const { execFile } = require('node:child_process');
const { GateError, call: send, sleep, git, clean, run: gateRun } = require('./core.js');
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
const list = d => (Array.isArray(d) ? d : (d && d.results) || []);

function threshold(v) {
  const s = String(v || 'critical').trim().toLowerCase();
  if (s !== 'none' && !(s in RANK)) throw new GateError('fail-on must be critical, high, medium, low or none');
  return s;
}
const over = (by, level) => level !== 'none' && LEVELS.some(l => RANK[l] >= RANK[level] && Number((by || {})[l]) > 0);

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

async function workbenchLines(o, diagram) {
  const d = await call(o, 'GET', `/v2/threat-modeling/diagrams/${diagram}/summary/`);
  const t = d.threat_summary || {};
  return { d, t, lines: [`Threats: ${Number(t.total) || 0} (${counts(t)})`, `Still open: ${counts(t.open_by_severity)}`, `Security requirements: ${Number(t.requirements_total) || 0}. Controls: ${Number(t.controls_total) || 0}`] };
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
  const lines = [`Threat model from code: ${found.resources} resources in ${found.files} files, ${found.nodes.length} component types, ${found.edges.length} connections`, ...w.lines, `Open it: ${link(o, diagram)}`];
  if (review) lines.push('Some components need a person to confirm their type in Aribot before their threats appear.');
  return { lines, status: review || !Number(w.t.total) ? 'warn' : 'pass', outcome: 'modelled', outputs: { diagram }, data: w.d };
}

async function workbench(o) {
  const diagram = id(o.diagram, 'diagram'); const w = await workbenchLines(o, diagram);
  return { lines: ['Threat workbench', ...w.lines, `Open it: ${link(o, diagram)}`], status: over(w.t.open_by_severity, threshold(o.failOn)) ? 'fail' : 'pass', outcome: 'read', outputs: { diagram }, data: w.d };
}

const sameRepo = u => String(u || '').trim().toLowerCase().replace(/^git@([^:]+):/, 'https://$1/').replace(/^https?:\/\/([^@/]*@)?/, '').replace(/(\.git)?\/*$/, '');
async function uploadCode(o, body) {
  // Tracked files of the checked-out commit only: untracked files and local secrets stay behind.
  const tar = await new Promise((ok, no) => execFile('git', ['archive', '--format=tar.gz', 'HEAD'], { cwd: o.cwd, encoding: 'buffer', maxBuffer: 512 * 1024 * 1024 },
    (e, out) => (e ? no(new GateError(`git archive failed: ${String(e.message).trim()}`)) : ok(out))));
  if (tar.length > 100 * 1024 * 1024) throw new GateError('the code archive is over 100 MB. Connect the repository in Aribot and scan it there.');
  const scan = await call(o, 'POST', `${CR}/scans/`, { json: body });
  const scanId = id(scan.id, 'the new scan');
  const form = new FormData(); form.append('files', new Blob([tar]), 'code.tar.gz');
  const up = await call(o, 'POST', `${CR}/scans/${scanId}/upload/`, { form, timeoutMs: 300000 });
  if (!up.uploaded) throw new GateError('Aribot did not accept the code archive');
  return scanId;
}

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
  const by = d.issues_summary || {};
  const lines = [`Code scan: ${d.files_scanned} files, ${Number(d.issues_found) || 0} findings (${counts(by)})`];
  for (const i of (d.issues || []).filter(i => RANK[i.severity] >= RANK.high).slice(0, 50)) lines.push(clean(`  ${i.file_path || '(no file)'}${i.line_start ? `:${i.line_start}` : ''}  ${String(i.severity).toUpperCase()}  ${i.title}`));
  const data = { scan: d };
  let status = over(by, level) ? 'fail' : 'pass';
  if (d.diagram || d.diagram_uuid) {
    const t = await call(o, 'GET', `${CR}/scans/${scanId}/traceability/`); data.traceability = t;
    const m = t.metrics || {};
    lines.push(`Traceability: ${m.scoped_threats || 0} threats in the design, ${m.verified_count || 0} checked, ${m.verified_remediations || 0} fixed in code, ${m.partially_mitigated_count || 0} partly, ${m.awaiting_cloud_scan_count || 0} waiting for a cloud scan`);
    for (const r of (t.rows || []).filter(r => r.verification && r.verification.status === 'not_mitigated').slice(0, 30)) lines.push(clean(`  ${r.component}  ${r.threat.code} ${r.threat.name}  requirements: ${(r.requirements || []).map(q => q.code).join(', ') || 'none'}`));
    if (!Number(m.verified_count) && status === 'pass') { status = 'warn'; lines.push('No threat has been checked against this code yet.'); }
  } else lines.push('No threat model is linked, so there is no traceability. Set the diagram input.');
  if (!repo) lines.push('This repository is not connected in Aribot, so fixes cannot be opened as pull requests.');
  return { lines, status, outcome: 'scanned', outputs: { scan: scanId }, data };
}

async function cloud(o) {
  if (!o.cloudAccount) {
    const acc = list(await call(o, 'GET', '/v2/accounts/'));
    const lines = [`Cloud accounts connected: ${acc.length}`];
    // The answer can hold connection details: only these fields are ever read.
    for (const a of acc) lines.push(clean(`  ${a.id}  ${a.service}  ${a.name}  ${a.enable === false ? 'off' : 'on'}  ${a.status || ''}`));
    lines.push('Connect an account in Aribot with its keyless setup. Cloud credentials never go through this pipeline.', 'Set the cloud-account input to one of these ids to scan it.');
    return { lines, status: acc.length ? 'pass' : 'warn', outcome: 'listed', outputs: {}, data: { accounts: acc.map(a => ({ id: a.id, service: a.service, name: a.name, enabled: a.enable !== false, status: String(a.status || '') })) } };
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
  return { lines: [`Cloud scan: ${v.results_evaluated} checks, ${Number(v.violations) || 0} failed (${counts(v.by_severity)})`], status: over(v.by_severity, level) ? 'fail' : 'pass', outcome: 'scanned', outputs: {}, data: s };
}

async function ai(o) {
  const src = await uploadCode(o, { scan_type: 'full' });
  const started = await call(o, 'POST', `${CR}/shadow-ai/start/`, { json: { scan_id: src } });
  await scanDone(o)(id(started.scan_id, 'the AI discovery scan'));
  const r = await call(o, 'GET', `${CR}/shadow-ai/report/`);
  const n = k => Number(r[k]) || 0;
  const lines = [`AI in use across your company: ${n('total_ai_services')} uses, ${n('unique_providers')} providers`, `Approved ${n('sanctioned_count')}, not approved ${n('unsanctioned_count')}, no decision yet ${n('unknown_count')}, keys written in code ${n('hardcoded_keys_count')}`];
  for (const p of (r.by_provider || []).slice(0, 20)) lines.push(clean(`  ${p.provider}: ${p.total}, not approved ${p.unsanctioned}, no decision ${p.unknown}`));
  const bad = n('unsanctioned_count') + n('hardcoded_keys_count') > 0;
  return { lines, status: bad ? (o.strict ? 'fail' : 'warn') : 'pass', outcome: 'discovered', outputs: {}, data: r };
}

/** Refuses a scan that is not of this repository: its fix could be opened on another repository of the company. */
async function ownScan(o, scanId) {
  const s = await call(o, 'GET', `${CR}/scans/${id(scanId, 'scan')}/`);
  if (!s.repository) throw new GateError('this scan is not linked to a connected repository, so no fix is opened. Connect the repository in Aribot and scan again.');
  const repo = await call(o, 'GET', `${CR}/repositories/${s.repository}/`);
  if (!o.repoUrl || sameRepo(repo.url) !== sameRepo(o.repoUrl)) throw new GateError('this scan belongs to another repository, so no fix is opened');
}

/** Opens fix pull requests. Aribot applies the company's approval rules and the repository's consent. */
async function heal(o) {
  const scanId = id(o.scan, 'scan'); const level = threshold(!o.failOn || o.failOn === 'none' ? 'high' : o.failOn);
  const max = Math.min(Math.max(Number(o.maxFixes) || 1, 1), 5);
  await ownScan(o, scanId);
  const t = await call(o, 'GET', `${CR}/scans/${scanId}/traceability/`);
  const rows = (t.rows || []).filter(r => r.verification && r.verification.source === 'code' && ['not_mitigated', 'partially_mitigated'].includes(r.verification.status) && RANK[r.threat.severity] >= RANK[level])
    .sort((a, b) => RANK[b.threat.severity] - RANK[a.threat.severity]).slice(0, max);
  const lines = [`Fixes to try: ${rows.length} (limit ${max})`]; const prs = [];
  for (const r of rows) {
    const f = await call(o, 'POST', `${CR}/scans/${scanId}/threats/${encodeURIComponent(r.threat.id)}/open-pr/`, { json: {}, timeoutMs: 300000 });
    if (f.status === 'pr_created') { prs.push({ number: f.pr_number, url: f.pr_url }); lines.push(clean(`  ${r.threat.code}: pull request ${f.pr_url}`)); } else lines.push(clean(`  ${r.threat.code}: ${f.status}. ${f.message || ''}`));
  }
  if (prs.length && o.autoMerge) for (const p of prs) lines.push(clean(`  #${p.number}: ${await o.autoMerge(p)}`));
  return { lines, status: rows.length && !prs.length ? 'warn' : 'pass', outcome: prs.length ? 'fixes_opened' : 'no_fix_opened', outputs: { 'pull-requests': prs.map(p => p.number).join(',') } };
}

const COMMANDS = { gate: gateRun, model, scan, workbench, cloud, ai, heal };
async function run(o) {
  const c = String(o.command || 'gate').trim().toLowerCase();
  if (!Object.hasOwn(COMMANDS, c)) throw new GateError(`command must be one of ${Object.keys(COMMANDS).join(', ')}`);
  await checkLicence(o, c);
  return COMMANDS[c](o);
}
module.exports = { run, ownScan, checkLicence, sameRepo, COMMANDS };
