'use strict';
// The visual report: a Markdown page for the run summary, and markers on the lines of code.
// Every value can come from the scanned code or the server, so all of it is escaped here.
const { clean } = require('./core.js');

const RESULT = { pass: 'Passed', warn: 'Needs attention', fail: 'Failed' };
const MAX_ROWS = 50;
/** Plain text for a table cell: no HTML, links, images, mentions or cell breaks. */
const cell = s => clean(s).slice(0, 300).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/[\\`*_[\]()!|~#@]/g, c => `&#${c.charCodeAt(0)};`).replace(/:\/\//g, '&#58;//').replace(/www\./gi, 'www&#46;');
const row = cells => `| ${cells.map(cell).join(' | ')} |`;

function markdown(r) {
  const out = [`## ${cell(r.title || 'Aribot')}: ${(r.status === 'pass' && r.word) || RESULT[r.status] || 'Failed'}`, ''];
  if (r.reason) out.push(cell(r.reason), '');
  for (const t of r.tables || []) {
    if (!t.rows.length) continue;
    if (t.title) out.push(`### ${cell(t.title)}`, '');
    out.push(row(t.head), `|${t.head.map(() => '---').join('|')}|`, ...t.rows.slice(0, MAX_ROWS).map(row), '');
    if (t.rows.length > MAX_ROWS) out.push(`${t.rows.length - MAX_ROWS} more are in the JSON report.`, '');
  }
  for (const n of r.notes || []) out.push(`- ${cell(n)}`);
  if (r.link && /^https?:\/\/[\w.:-]+\/[\w/-]*$/.test(r.link)) out.push('', `[Open in Aribot](${r.link})`);
  return `${out.join('\n')}\n`;
}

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
function discreet(r) {
  if (OPEN_COMMANDS.includes(r.outcome)) return r;
  const why = 'Anyone can read this run, so the findings are not shown here. Open Aribot for the details, or set public-details to true.';
  return { ...r, lines: [`${r.title || 'Aribot'}: ${RESULT[r.status] || 'Failed'}`, why], tables: [], marks: [], notes: [why] };
}
module.exports = { discreet, markdown, githubMarks, azureMarks };
