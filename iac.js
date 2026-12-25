'use strict';
// Reads infrastructure code on the build machine and draws it as a draw.io file. The drawing holds
// component types and how they connect: no file contents, resource names, values or secrets.
const fs = require('node:fs');
const path = require('node:path');
const { git, GateError } = require('./core.js');

const MAX_BYTES = 1024 * 1024;
const SKIP = /(^|\/)(node_modules|vendor|dist|build|\.terraform)\//;
const VENDOR = { aws: 'AWS', azurerm: 'AZURE', google: 'GCP' };
// Names from Aribot's component catalogue (checked 24 Dec 2026) where the Terraform name differs.
// A type that is not listed keeps its own name; Aribot asks a person to confirm the ones it does not know.
const CATALOGUE = {
  aws_vpc: 'VPC', aws_subnet: 'Subnet', azurerm_kubernetes_cluster: 'Kubernetes Cluster',  aws_instance: 'EC2 Instance (AWS)', aws_lb: 'Load Balancer (AWS)', aws_alb: 'Load Balancer (AWS)', aws_api_gateway_rest_api: 'API Gateway', aws_apigatewayv2_api: 'API Gateway',
  aws_cloudfront_distribution: 'CloudFront CDN (AWS)', aws_ecs_service: 'ECS Container (AWS)', aws_ecs_task_definition: 'ECS Task', aws_ecr_repository: 'Amazon ECR', aws_secretsmanager_secret: 'Secrets Manager (AWS)',
  aws_cloudwatch_log_group: 'Amazon CloudWatch Logs', aws_elasticache_cluster: 'Amazon ElastiCache', aws_elasticache_replication_group: 'Amazon ElastiCache', aws_route53_zone: 'Route 53 DNS (AWS)', aws_route53_record: 'Route 53 DNS (AWS)',
  azurerm_linux_virtual_machine: 'Virtual Machine', azurerm_windows_virtual_machine: 'Virtual Machine', azurerm_cosmosdb_account: 'Azure Cosmos DB', azurerm_linux_web_app: 'App Service (AZURE)', azurerm_windows_web_app: 'App Service (AZURE)',
  azurerm_linux_function_app: 'Azure Functions', azurerm_windows_function_app: 'Azure Functions', azurerm_lb: 'Load Balancer (AZURE)',
  google_storage_bucket: 'Cloud Storage (GCP)', google_compute_instance: 'Compute Engine (GCP)', google_container_cluster: 'GKE Cluster (GCP)', google_sql_database_instance: 'Cloud SQL (GCP)', google_cloud_run_service: 'Cloud Run (GCP)',
  google_cloud_run_v2_service: 'Cloud Run (GCP)', google_pubsub_topic: 'Pub/Sub (GCP)', google_bigquery_dataset: 'BigQuery (GCP)', google_kms_crypto_key: 'Cloud KMS (GCP)', google_secret_manager_secret: 'Secret Manager (GCP)', google_cloudfunctions_function: 'Cloud Functions (GCP)',
};
const RDS = { postgres: 'RDS PostgreSQL', mysql: 'RDS MySQL', mariadb: 'RDS MariaDB' };
const IMAGES = { nginx: 'NGINX', postgres: 'PostgreSQL', redis: 'Redis Cache', mysql: 'MySQL', mongo: 'MongoDB', rabbitmq: 'RabbitMQ', elasticsearch: 'Elasticsearch', kafka: 'Apache Kafka' };
const SMALL = new Set(['iam', 'rds', 's3', 'ec2', 'sqs', 'sns', 'eks', 'ecs', 'ecr', 'kms', 'vpc', 'waf', 'api', 'sql', 'db', 'lb', 'ip', 'dns', 'gke', 'aks', 'nat', 'efs', 'mq', 'cdn', 'elb', 'alb']);
const SPECIAL = { dynamodb: 'DynamoDB', cloudwatch: 'CloudWatch' };
const words = s => s.split(/[_\s]+/).filter(Boolean).map(w => SPECIAL[w] || (SMALL.has(w) ? w.toUpperCase() : w[0].toUpperCase() + w.slice(1))).join(' ');
const camel = s => s.replace(/([a-z0-9])([A-Z])/g, '$1 $2');

function tfLabel(type, block = '') {
  if (type === 'aws_db_instance' || type === 'aws_rds_cluster') {
    const e = (/^[ \t]*engine[ \t]*=[ \t]*"([a-z]+)/m.exec(block) || [])[1];
    if (RDS[e]) return RDS[e];
  }
  if (Object.hasOwn(CATALOGUE, type)) return CATALOGUE[type];
  const [v, ...rest] = type.split('_');
  return VENDOR[v] ? `${words(rest.join('_'))} (${VENDOR[v]})` : words(type);
}

/** Terraform: resource types, and an edge wherever one resource's block refers to another. */
function terraform(text, add, link) {
  const re = /^[ \t]*resource[ \t]+"([a-z0-9_]+)"[ \t]+"[^"\n]+"\s*\{/gim;
  const found = [];
  for (let m; (m = re.exec(text));) found.push([m.index, m[1]]);
  const blockOf = i => text.slice(found[i][0], i + 1 < found.length ? found[i + 1][0] : undefined);
  found.forEach(([, type], i) => {
    const block = blockOf(i); const label = tfLabel(type, block);
    add(label);
    for (const r of block.matchAll(/\b((?:aws|azurerm|google)_[a-z0-9_]+)\.[a-z0-9_-]+/gi)) {
      if (r[1] === type) continue;
      const j = found.findIndex(f => f[1] === r[1]);
      link(label, tfLabel(r[1], j < 0 ? '' : blockOf(j)));
    }
  });
}

/** docker-compose services by image, with depends_on. Kubernetes and CloudFormation by type. */
function yaml(text, name, add, link) {
  if (/(^|\/)(docker-)?compose[^/]*\.ya?ml$/i.test(name)) {
    const label = {}; const deps = []; let on = false; let cur = null; let inDeps = false;
    for (const line of text.split('\n')) {
      if (/^\S/.test(line)) { on = /^services:/.test(line); cur = null; continue; }
      if (!on) continue;
      let m = /^ {2}([\w.-]+):\s*$/.exec(line);
      if (m) { cur = m[1]; label[cur] = 'Container Service'; inDeps = false; continue; }
      if (!cur) continue;
      if ((m = /^ {4}image:\s*["']?([^\s"':@]+)/.exec(line))) { const im = m[1].split('/').pop(); label[cur] = Object.hasOwn(IMAGES, im) ? IMAGES[im] : words(im.replace(/-/g, '_')); }
      if (/^ {4}\S/.test(line)) { inDeps = /^ {4}depends_on:/.test(line); if (inDeps) for (const d of (/\[(.*)\]/.exec(line) || ['', ''])[1].split(',')) if (d.trim()) deps.push([cur, d.trim().replace(/["']/g, '')]); continue; }
      if (inDeps && (m = /^ {6}(?:- *["']?([\w.-]+)["']?|([\w.-]+):)\s*$/.exec(line))) deps.push([cur, m[1] || m[2]]);
    }
    Object.values(label).forEach(add);
    for (const [a, b] of deps) if (label[a] && label[b]) link(label[a], label[b]);
    return;
  }
  if (/^apiVersion:/m.test(text)) for (const m of text.matchAll(/^kind:\s*["']?(\w+)/gm)) add(kube(m[1]));
  cloudformation(text, add);
}

const kube = kind => `Kubernetes ${camel(kind)}`;
const WORKLOADS = new Set(['Deployment', 'StatefulSet', 'DaemonSet', 'ReplicaSet', 'Job', 'CronJob', 'Pod', 'Rollout']);
// What a manifest refers to by key. Only the kind is kept, never the name behind it.
const REFERS = [[/\b(?:configMapRef|configMapKeyRef|configMap):/, 'ConfigMap'], [/\b(?:secretRef|secretKeyRef|secretName|imagePullSecrets):/, 'Secret'], [/\b(?:claimName|volumeClaimTemplates):/, 'PersistentVolumeClaim'],
  [/\bserviceAccountName:/, 'ServiceAccount'], [/\bsecretProviderClass:/, 'SecretProviderClass'], [/\bstorageClassName:/, 'StorageClass']];
/** The key: value pairs directly under each `key:`, in block or { inline } form. Line by line: a scanned file must not be able to stall this. */
function pairs(doc, key) {
  const out = []; const lines = doc.split('\n'); const head = new RegExp(`^( *)(?:- )?(?:${key}):(?: *| *(\\{.*\\}))(?: #.*)?$`); const indent = l => l.length - l.trimStart().length;
  lines.forEach((l, i) => {
    const m = head.exec(l); if (!m) return;
    const got = new Map(); const put = s => { const p = /^(?:- )?["']?([\w./-]+)["']?:\s*["']?([\w.-]+)["']?(?:\s+#.*)?$/.exec(s.trim()); if (p && !got.has(p[1])) got.set(p[1], p[2]); };
    if (m[2]) m[2].slice(1, -1).split(',').forEach(put);
    else for (let j = i + 1; j < lines.length && (!lines[j].trim() || indent(lines[j]) > m[1].length); j++) put(lines[j]);
    if (got.size) out.push(got);
  });
  return out;
}
function metaName(doc) {
  const lines = doc.split('\n'); const i = lines.findIndex(l => /^metadata:/.test(l)); if (i < 0) return '';
  const inline = /[{,]\s*name:\s*["']?([\w.-]+)/.exec(lines[i]); if (inline) return inline[1];
  for (let j = i + 1; j < lines.length && !/^\S/.test(lines[j]); j++) { const m = /^ {2,4}name:\s*["']?([\w.-]+)/.exec(lines[j]); if (m) return m[1]; }
  return '';
}
/** Kubernetes manifests, read together: a Service and the workload behind it are often in different files. */
function kubernetes(texts, link) {
  // No manifest needs lines this long; without them every pattern below has little to work on.
  const docs = texts.flatMap(x => x.split('\n').map(l => l.trimEnd()).filter(l => l.length <= 500).join('\n').split(/^---.*$/m))
    .map(doc => ({ doc, kind: (/^kind:\s*["']?(\w+)/m.exec(doc) || [])[1] })).filter(d => d.kind && d.kind !== 'CustomResourceDefinition');
  for (const d of docs) if (d.kind === 'Service' || d.kind === 'ConfigMap') d.name = metaName(d.doc);
  const services = docs.filter(d => d.kind === 'Service'); const work = docs.filter(d => WORKLOADS.has(d.kind));
  const names = new Set(services.map(d => d.name).filter(Boolean)); const configs = new Map(docs.filter(d => d.kind === 'ConfigMap' && d.name).map(d => [d.name, d.doc]));
  for (const w of work) w.labels = pairs(w.doc.slice(Math.max(w.doc.search(/^ +template:/m), 0)), 'labels');
  for (const s of services) for (const sel of pairs(s.doc, 'selector')) for (const w of work) if (w.labels.some(l => [...sel].every(([k, v]) => l.get(k) === v))) link(kube('Service'), kube(w.kind));
  for (const { doc, kind } of docs) {
    if (kind === 'ConfigMap' || kind === 'Secret') continue; // Their data can hold any text.
    for (const [re, to] of REFERS) if (re.test(doc)) link(kube(kind), kube(to));
    if (kind === 'Ingress' && /\b(?:service|serviceName):/.test(doc) || /\bbackendRefs:/.test(doc)) link(kube(kind), kube('Service'));
    if (/\bparentRefs:/.test(doc)) link(kube(kind), kube('Gateway'));
    for (const ref of pairs(doc, 'scaleTargetRef|roleRef|issuerRef|targetRef')) if (ref.get('kind')) link(kube(kind), kube(ref.get('kind')));
    if (/^subjects:/m.test(doc)) for (const m of doc.slice(doc.search(/^subjects:/m)).matchAll(/^ *(?:- )?kind:\s*["']?(ServiceAccount)\b/gm)) link(kube(kind), kube(m[1]));
    if (!WORKLOADS.has(kind)) continue;
    // A workload calls a Service when its settings, or a config map it reads, hold that Service's address.
    const read = [...new Set(pairs(doc, 'configMapRef|configMapKeyRef|configMap').map(m => m.get('name')))].map(n => configs.get(n) || '');
    for (const t of [doc, ...read]) for (const m of t.matchAll(/(?:\/\/(?:[^\s/@"']*@)?|:\s*["']?|[=,]\s*)([a-z0-9](?:[a-z0-9-]*[a-z0-9])?)(?=(?:\.[a-z0-9-]+(?:\.svc[\w.]*)?)?(?::\d{2,5}\b|\/)|\.[a-z0-9-]+\.svc\b)/g)) if (names.has(m[1])) link(kube(kind), kube('Service'));
  }
}
function cloudformation(text, add) {
  for (const m of text.matchAll(/["']?Type["']?\s*:\s*["']?AWS::(\w+)::(\w+)/g)) add(tfLabel(`aws_${m[1]}_${camel(m[2]).replace(/ /g, '_')}`.toLowerCase()));
}
function bicep(text, add) {
  for (const m of text.matchAll(/^[ \t]*resource[ \t]+\w+[ \t]+'Microsoft\.([\w.]+)\/([\w/]+)@/gm)) { const n = m[2].split('/').pop().replace(/s$/, ''); add(`${camel(n[0].toUpperCase() + n.slice(1))} (AZURE)`); };
}

function readCode(cwd) {
  const nodes = new Map(); const edges = new Set(); const manifests = []; let files = 0;
  const add = l => { nodes.set(l, (nodes.get(l) || 0) + 1); };
  const link = (a, b) => { if (a !== b) edges.add(JSON.stringify([a, b])); };
  for (const f of git(['ls-files', '-z'], cwd).split('\0')) {
    if (!f || SKIP.test(`/${f}`) || !/\.(tf|bicep|ya?ml|json|template)$/i.test(f)) continue;
    const full = path.join(cwd, f);
    let st;
    try { st = fs.lstatSync(full); } catch { continue; }
    if (!st.isFile() || st.size > MAX_BYTES) continue;
    const text = fs.readFileSync(full, 'utf8'); const before = nodes.size + edges.size + [...nodes.values()].reduce((a, b) => a + b, 0);
    if (/\.tf$/i.test(f)) terraform(text, add, link);
    else if (/\.bicep$/i.test(f)) bicep(text, add);
    else if (/\.ya?ml$/i.test(f)) { yaml(text, f, add, link); if (/^apiVersion:/m.test(text)) manifests.push(text); }
    else cloudformation(text, add);
    if (nodes.size + edges.size + [...nodes.values()].reduce((a, b) => a + b, 0) > before) files++;
  }
  kubernetes(manifests, link);
  const e = [...edges].map(x => JSON.parse(x)).filter(([a, b]) => nodes.has(a) && nodes.has(b));
  return { nodes: [...nodes.keys()], edges: e, files, resources: [...nodes.values()].reduce((a, b) => a + b, 0) };
}

const xml = s => String(s).replace(/[&<>"]/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]));
function drawio({ nodes, edges }) {
  if (!nodes.length) throw new GateError('no Terraform, Bicep, CloudFormation, Kubernetes or docker-compose resources found in this repository');
  const id = new Map(nodes.map((n, i) => [n, `n${i + 2}`]));
  const box = nodes.map((n, i) => `<mxCell id="${id.get(n)}" value="${xml(n)}" style="rounded=0;whiteSpace=wrap;html=1;" vertex="1" parent="1"><mxGeometry x="${40 + (i % 6) * 200}" y="${40 + Math.floor(i / 6) * 120}" width="150" height="60" as="geometry"/></mxCell>`);
  const arrows = edges.map(([a, b], i) => `<mxCell id="e${i}" style="endArrow=classic;html=1;" edge="1" parent="1" source="${id.get(a)}" target="${id.get(b)}"><mxGeometry relative="1" as="geometry"/></mxCell>`);
  return `<mxfile host="aribot"><diagram id="d1" name="From code"><mxGraphModel><root><mxCell id="0"/><mxCell id="1" parent="0"/>${box.join('')}${arrows.join('')}</root></mxGraphModel></diagram></mxfile>`;
}
module.exports = { readCode, drawio };
