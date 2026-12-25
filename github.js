'use strict';
const fs = require('node:fs');
const path = require('node:path');
const { clean } = require('./core.js');
const { run } = require('./platform.js');
const { markdown, githubMarks } = require('./summary.js');

/** Turns on GitHub's own auto-merge: GitHub merges only after the required reviews and checks pass. */
function autoMerger(env, token, fetchImpl = fetch) {
  const [owner, name] = String(env.GITHUB_REPOSITORY || '/').split('/');
  const gql = async (query, variables) => {
    const res = await fetchImpl(env.GITHUB_GRAPHQL_URL || 'https://api.github.com/graphql', { method: 'POST', redirect: 'error', headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json', 'User-Agent': 'aribot-ci' }, body: JSON.stringify({ query, variables }) });
    const d = JSON.parse(await res.text());
    if (d.errors || !d.data) throw new Error((d.errors && d.errors[0] && d.errors[0].message) || `HTTP ${res.status}`);
    return d.data;
  };
  return async pr => {
    try {
      if (!String(pr.url).toLowerCase().includes(`/${owner}/${name}/pull/`.toLowerCase())) return 'not in this repository, auto-merge left off';
      const d = await gql('query($o:String!,$n:String!,$p:Int!){repository(owner:$o,name:$n){pullRequest(number:$p){id}}}', { o: owner, n: name, p: Number(pr.number) });
      await gql('mutation($i:ID!){enablePullRequestAutoMerge(input:{pullRequestId:$i}){clientMutationId}}', { i: d.repository.pullRequest.id });
      return 'auto-merge is on; GitHub merges after your required reviews and checks pass';
    } catch (e) { return `auto-merge could not be turned on (${e.message}); merge it by hand`; }
  };
}

function settings(env, event) {
  const input = n => String(env[`INPUT_${n.toUpperCase()}`] || '').trim();
  const pr = event.pull_request;
  const before = /^0*$/.test(event.before || '') ? '' : event.before;
  return {
    host: input('host'), apiKey: input('api-key'), gateConfig: input('gate-config'), command: input('command') || 'gate',
    diagram: input('diagram'), scan: input('scan'), cloudAccount: input('cloud-account'), failOn: input('fail-on'),
    maxFixes: input('max-fixes'), timeoutMinutes: input('timeout-minutes'),
    repoUrl: env.GITHUB_REPOSITORY ? `${env.GITHUB_SERVER_URL || 'https://github.com'}/${env.GITHUB_REPOSITORY}` : '', repoName: env.GITHUB_REPOSITORY || '',
    mergeToken: input('auto-merge').toLowerCase() === 'true' ? input('github-token') : '',
    base: input('base') || (pr ? `origin/${pr.base.ref}` : before),
    gate: pr ? 'pull_request' : 'build',
    headSha: pr ? pr.head.sha : env.GITHUB_SHA,
    // A fork's branch is not in this repository.
    branch: pr ? (pr.head.repo && pr.base.repo && pr.head.repo.full_name === pr.base.repo.full_name ? pr.head.ref : '') : env.GITHUB_REF_TYPE === 'branch' ? env.GITHUB_REF_NAME : '',
    strict: input('strict').toLowerCase() === 'true',
    cwd: env.GITHUB_WORKSPACE || process.cwd(),
  };
}

async function main(env = process.env, print = console.log, fetchImpl, wait) {
  try {
    const event = env.GITHUB_EVENT_PATH ? JSON.parse(fs.readFileSync(env.GITHUB_EVENT_PATH, 'utf8')) : {};
    const s = settings(env, event);
    if (s.mergeToken) print(`::add-mask::${s.mergeToken}`);
    if (s.apiKey) print(`::add-mask::${s.apiKey}`);
    const r = await run({ ...s, fetchImpl, wait, autoMerge: s.mergeToken ? autoMerger(env, s.mergeToken, fetchImpl) : undefined });
    r.lines.forEach(l => print(l));
    githubMarks(r).forEach(l => print(l));
    if (env.GITHUB_STEP_SUMMARY) fs.appendFileSync(env.GITHUB_STEP_SUMMARY, markdown(r));
    if (env.GITHUB_OUTPUT) fs.appendFileSync(env.GITHUB_OUTPUT, `outcome=${r.outcome}\n`);
    if (env.GITHUB_OUTPUT) for (const [k, v] of Object.entries(r.outputs || {})) fs.appendFileSync(env.GITHUB_OUTPUT, `${k}=${clean(v)}\n`);
    if (r.data && env.RUNNER_TEMP) {
      const f = path.join(env.RUNNER_TEMP, 'aribot-report.json'); fs.writeFileSync(f, JSON.stringify(r.data, null, 2));
      if (env.GITHUB_OUTPUT) fs.appendFileSync(env.GITHUB_OUTPUT, `report=${f}\n`);
    }
    if (r.status === 'warn') print(`::warning title=Aribot::${clean(r.reason || 'Read the notes above: this result needs attention.')}`);
    if (r.status === 'fail') { print(`::error title=Aribot::${clean(r.reason || r.outcome)}`); process.exitCode = 1; }
  } catch (e) {
    print(`::error title=Aribot::Aribot could not finish: ${clean(e.message)}`);
    process.exitCode = 1;
  }
}
module.exports = { settings, main, autoMerger };
if (require.main === module) main();
