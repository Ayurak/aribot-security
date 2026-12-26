'use strict';
// The visual report: a Markdown page for the run summary, and markers on the lines of code.
// Every value can come from the scanned code or the server, so all of it is escaped here.
const { clean } = require('./core.js');

const RESULT = { pass: 'Passed', warn: 'Needs attention', fail: 'Failed' };
const MAX_ROWS = 25;
/** Plain text for a table cell: no HTML, links, images, mentions or cell breaks. */
const cell = s => clean(s).slice(0, 300).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/[\\`*_[\]()!|~#@]/g, c => `&#${c.charCodeAt(0)};`).replace(/:\/\//g, '&#58;//').replace(/www\./gi, 'www&#46;');
const row = cells => `| ${cells.map(cell).join(' | ')} |`;

const short = s => { const t = clean(s).trim(); return t.length <= 280 ? t : `${t.slice(0, 280).replace(/\s+\S*$/, '')}...`; };
const word = r => (r.status === 'pass' && r.word) || RESULT[r.status] || 'Failed';

/** card: the page already shows the title (Azure prints the file name above it), so the heading is the result. */
function markdown(r, { card = false } = {}) {
  let list = false;
  const out = [card ? `## ${word(r)}` : `## ${cell(r.title || 'Aribot')}: ${word(r)}`, ''];
  if (r.reason) out.push(cell(r.reason), '');
  for (const t of r.tables || []) {
    if (!t.rows.length) continue;
    if (t.title) out.push(`### ${cell(t.title)}`, '');
    const rows = t.rows.slice(0, MAX_ROWS).map(x => x.map(short));
    // One column is a list, not a table.
    list = t.head.length === 1;
    if (list) out.push(...rows.map(x => `- ${cell(x[0])}`), '');
    else out.push(row(t.head), `|${t.head.map(() => ':---').join('|')}|`, ...rows.map(row), '');
    if (t.rows.length > MAX_ROWS) out.push(`${t.rows.length - MAX_ROWS} more are in the JSON report.`, '');
  }
  // Two lists in a row become one in Markdown, so the notes get their own heading.
  if (list && (r.notes || []).length) out.push('### Notes', '');
  for (const n of r.notes || []) out.push(`- ${cell(n)}`);
  if (r.link && /^https?:\/\/[\w.:-]+\/[\w/-]*$/.test(r.link)) out.push('', `[Open in Aribot](${r.link})`);
  return `${out.join('\n')}\n`;
}

const TITLES = { gate: 'Aribot Pipeline Security gate', model: 'Aribot Threat Modeling from code', scan: 'Aribot Code Security scan', workbench: 'Aribot Threat Workbench', cloud: 'Aribot Cloud Security accounts', ai: 'Aribot Shadow AI Discovery', heal: 'Aribot Autonomous Remediation (Self-Healing)' };
/** The report of a step that ended without a result: silence would read as nothing wrong. */
const unfinished = (command, message) => ({ title: TITLES[String(command || 'gate').trim().toLowerCase()] || 'Aribot', status: 'fail', reason: `No result: ${message}` });

const serious = m => ['critical', 'high'].includes(m.severity);
const marks = r => (r.marks || []).filter(m => m.file && !/^\/|(^|\/)\.\.(\/|$)/.test(m.file));
/** GitHub shows at most ten markers of a kind for each step. */
const githubMarks = r => marks(r).slice(0, 10).map(m => {
  const p = s => clean(s).replace(/%/g, '%25').replace(/:/g, '%3A').replace(/,/g, '%2C');
  return `::${serious(m) ? 'error' : 'warning'} file=${p(m.file)},line=${Number(m.line) || 1},title=Aribot ${p(m.severity)}::${clean(m.text).replace(/%/g, '%25')}`;
});
const azureMarks = r => marks(r).slice(0, 10).map(m => {
  const p = s => clean(s).replace(/%/g, '%AZP25').replace(/;/g, '%3B').replace(/]/g, '%5D');
  return `##vso[task.logissue type=${serious(m) ? 'error' : 'warning'};sourcepath=${p(m.file)};linenumber=${Number(m.line) || 1}]${clean(`${m.severity}: ${m.text}`).replace(/%/g, '%AZP25')}`;
});
/**
 * The report for a run that anyone can read: the result, without what was found or where.
 * model shows component counts and heal shows its public pull requests, so both stay as they are.
 */
const OPEN_COMMANDS = ['modelled', 'fixes_opened', 'no_fix_opened'];
function discreet(r, why = 'Anyone can read this run, so the findings are not shown here. Open Aribot for the details, or set public-details to true.') {
  if (OPEN_COMMANDS.includes(r.outcome)) return r;
  return { ...r, lines: [`${r.title || 'Aribot'}: ${RESULT[r.status] || 'Failed'}`, why], tables: [], marks: [], notes: [why] };
}
module.exports = { unfinished, discreet, markdown, githubMarks, azureMarks };
