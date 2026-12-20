#!/usr/bin/env node
/**
 * Seeds a Jira project with 28 FICTIONAL SOC incidents, then checks whether
 * Jira text search can find repeated indicators (IPs, domains, hashes).
 *
 * Usage:
 *   export JIRA_SITE=your-site.atlassian.net
 *   export JIRA_EMAIL=you@example.com
 *   export JIRA_API_TOKEN='...'          # classic API token, never commit it
 *   node scripts/seed.mjs --dry-run      # no network, prints the plan
 *   node scripts/seed.mjs                # create the incidents
 *   node scripts/seed.mjs --check        # only run the text-search checks
 *   node scripts/seed.mjs --force        # seed again even if seeded before
 *
 * Optional: JIRA_PROJECT (default SOC).
 * Credentials are read from environment variables only and never written.
 * All data is fictional: documentation IP ranges, .example/.test domains.
 */
import { createHash } from 'node:crypto';

const args = new Set(process.argv.slice(2));
const DRY = args.has('--dry-run');
const CHECK_ONLY = args.has('--check');
const FORCE = args.has('--force');
const PROJECT = process.env.JIRA_PROJECT || 'SOC';
const SITE = (process.env.JIRA_SITE || '').replace(/^https?:\/\//, '').replace(/\/$/, '');
const EMAIL = process.env.JIRA_EMAIL || '';
const TOKEN = process.env.JIRA_API_TOKEN || '';
const AUTH = 'Basic ' + Buffer.from(`${EMAIL}:${TOKEN}`).toString('base64');

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const sha256 = (s) => createHash('sha256').update(s).digest('hex');

// ---- Shared indicators (fictional) ----
const C2 = '203.0.113.45';              // repeated, true positives
const PHISH = 'login-portal-verify.example'; // repeated, true positives
const HASH_A = sha256('fictional-dropper-sample-1'); // repeated, true positives
const SCAN = '198.51.100.23';           // repeated, ALWAYS false positive

// ---- Incident definitions ----
const INCIDENTS = [];
function add(summary, alert, iocs, sev, outcome, note, analyst) {
  INCIDENTS.push({ summary, alert, iocs, sev, outcome, note, analyst });
}

// C2 IP (mostly true positives)
add('Outbound beaconing to 203.0.113.45 from WS-114',
  'EDR network alert. Host WS-114 made periodic outbound connections every 60s to 203.0.113.45:443.',
  [C2], 'high', 'tp', 'Host isolated and reimaged, IP blocked at the firewall', 'Rivera');
add('Repeated connections to 203.0.113.45 from SRV-FIN-02',
  'Firewall alert. Server SRV-FIN-02 opened 340 connections to 203.0.113.45 in one hour.',
  [C2], 'critical', 'tp', 'Server isolated, forensic image taken, finance team notified, IP blocked', 'Chen');
add('DNS tunneling suspected, resolver contacted 203.0.113.45',
  'DNS anomaly alert. Unusually long TXT queries, resolver then contacted 203.0.113.45 directly.',
  [C2], 'high', 'tp', 'Resolver logs reviewed, tunnel confirmed, egress rule added', 'Okafor');
add('Suspicious outbound traffic to 203.0.113.45 from WS-207',
  'Proxy alert. Host WS-207 sent small periodic POST requests to 203.0.113.45.',
  [C2], 'high', 'open', '', 'Rivera');

// Phishing domain (true positives, one open)
add('Phishing email with link hxxps://login-portal-verify[.]example/signin',
  'Mail gateway alert. Subject "Action required: verify your account". Link: hxxps://login-portal-verify[.]example/signin',
  ['https://login-portal-verify.example/signin', PHISH], 'medium', 'tp',
  'Email purged from 14 mailboxes, domain blocked at the proxy', 'Novak');
add('User clicked link to login-portal-verify.example',
  'Proxy alert. User jordan.p visited https://login-portal-verify.example/signin from WS-119.',
  [PHISH], 'high', 'tp', 'Password reset, sessions revoked, endpoint scanned clean', 'Rivera');
add('Credential submission to login-portal-verify.example',
  'Proxy alert. HTTP POST with form data to login-portal-verify.example from WS-322.',
  [PHISH], 'high', 'open', '', 'Chen');

// Dropper hash (true positives, one open)
add('EDR detected known dropper on WS-051',
  `EDR alert. Process dropped a file with SHA256 ${HASH_A} in a temp folder on WS-051.`,
  [HASH_A], 'high', 'tp', 'File quarantined, host reimaged', 'Chen');
add('Same dropper hash found on SRV-APP-07',
  `EDR alert. SHA256 ${HASH_A} detected on SRV-APP-07 during a scheduled scan.`,
  [HASH_A], 'critical', 'tp', 'Server isolated, lateral movement checked, rebuilt from image', 'Okafor');
add('Dropper hash in inbound email attachment',
  `Mail gateway alert. Attachment invoice.zip contains a file with SHA256 ${HASH_A}.`,
  [HASH_A], 'medium', 'open', '', 'Novak');

// Scanner IP (always false positive)
const scanNote = 'Authorized quarterly external vulnerability scan by the contracted vendor (change ticket on file)';
add('Port scan from 198.51.100.23',
  'IDS alert. Sequential port probing from 198.51.100.23 against the DMZ.',
  [SCAN], 'low', 'fp', scanNote, 'Chen');
add('Port scan from 198.51.100.23 (repeat)',
  'IDS alert. Second wave of port probing from 198.51.100.23 against web servers.',
  [SCAN], 'low', 'fp', scanNote, 'Novak');
add('SSH probe from 198.51.100.23',
  'IDS alert. Multiple SSH banner grabs from 198.51.100.23.',
  [SCAN], 'low', 'fp', scanNote, 'Rivera');
add('Vulnerability scan signature from 198.51.100.23',
  'WAF alert. Known scanner user agent seen from 198.51.100.23.',
  [SCAN], 'low', 'fp', scanNote, 'Okafor');

// Other false positives
add('Impossible travel alert for user finance.lee',
  'Identity alert. Sign-ins for finance.lee from two countries 10 minutes apart. Second source 192.0.2.77.',
  ['192.0.2.77'], 'medium', 'fp', 'User was on the corporate VPN, geolocation database error', 'Novak');
add('Malware signature match on update.vendor-patch.example',
  'Proxy alert. Download from update.vendor-patch.example matched a generic malware signature.',
  ['update.vendor-patch.example'], 'medium', 'fp',
  'Legitimate vendor patch domain, the signature produced a false hit', 'Rivera');

// Other true positives (mixed severity)
add('Brute force against VPN from 192.0.2.18',
  'VPN alert. 900 failed logins for 14 accounts from 192.0.2.18 in 20 minutes.',
  ['192.0.2.18'], 'medium', 'tp', 'Account locked, source IP blocked, MFA enforced', 'Okafor');
add('Suspicious PowerShell on WS-330 fetching hxxp://cdn-update[.]test/ps1',
  'EDR alert. Encoded PowerShell on WS-330 downloaded hxxp://cdn-update[.]test/ps1',
  ['http://cdn-update.test/ps1', 'cdn-update.test'], 'high', 'tp',
  'Script blocked, host scanned, URL blocked at the proxy', 'Chen');
add('Large upload to files-share.example by contractor account',
  'DLP alert. 4.2 GB uploaded to files-share.example by a contractor account outside business hours.',
  ['files-share.example'], 'high', 'tp', 'Account disabled, data owner notified, legal looped in', 'Novak');
add('Ransom note on SRV-FILE-01, contact recovery-help@mail-secure.example',
  'EDR alert. Ransom note dropped on SRV-FILE-01. Contact: recovery-help@mail-secure.example',
  ['recovery-help@mail-secure.example', 'mail-secure.example'], 'critical', 'tp',
  'Server isolated, restored from backup, indicators shared with the team', 'Rivera');
add('Unusual admin login from 198.51.100.200',
  'Identity alert. Admin sign-in from a new network, source 198.51.100.200, no MFA prompt recorded.',
  ['198.51.100.200'], 'medium', 'tp', 'Session terminated, admin password rotated', 'Chen');
add('SQL injection attempts from 203.0.113.99 against web-01.example',
  'WAF alert. 60 injection payloads from 203.0.113.99 targeting web-01.example/search.',
  ['203.0.113.99', 'web-01.example'], 'medium', 'tp', 'WAF rule added, source blocked', 'Okafor');
add('Outbound IRC traffic to 192.0.2.201',
  'Firewall alert. Host WS-260 connecting to 192.0.2.201 on port 6667.',
  ['192.0.2.201'], 'high', 'tp', 'Bot client removed, host reimaged', 'Novak');
add('Sender spoofing of ceo@corp-mail.example',
  'Mail gateway alert. Message pretending to be ceo@corp-mail.example failed SPF and DKIM.',
  ['ceo@corp-mail.example', 'corp-mail.example'], 'medium', 'tp', 'Mail rule added, SPF and DMARC enforced', 'Rivera');
add('Lookalike domain corp-login.example registered',
  'Threat feed alert. New domain corp-login.example imitates the company login page.',
  ['corp-login.example'], 'low', 'tp', 'Domain reported for takedown and added to the blocklist', 'Chen');
add('Tor connection from WS-088 to 203.0.113.150',
  'Firewall alert. Host WS-088 connected to 203.0.113.150, a known Tor relay.',
  ['203.0.113.150'], 'low', 'tp', 'Policy violation, user counselled, Tor blocked', 'Okafor');
add('Defanged alert: connection to evil-cdn[.]test and 198.51.100[.]77',
  'Partner bulletin. Hosts contacting evil-cdn[.]test and 198.51.100[.]77 should be investigated.',
  ['evil-cdn.test', '198.51.100.77'], 'medium', 'tp', 'Both indicators blocked, no internal hits found', 'Novak');
add('Beacon-like TLS traffic to 203.0.113.45 from WS-402',
  'NDR alert. Regular 5 minute TLS sessions from WS-402 to 203.0.113.45.',
  [C2], 'high', 'tp', 'Host isolated, matches earlier incidents, IP already blocked', 'Rivera');

// Checks: indicator and how many seeded incidents mention it
const CHECKS = [
  { label: 'C2 IP', value: C2 },
  { label: 'Scanner IP', value: SCAN },
  { label: 'Phishing domain', value: PHISH },
  { label: 'Dropper SHA256', value: HASH_A },
].map((c) => ({ ...c, expected: INCIDENTS.filter((i) => i.iocs.includes(c.value)).length }));

// ---- Jira helpers ----
async function api(method, path, body, attempt = 0) {
  const res = await fetch(`https://${SITE}${path}`, {
    method,
    headers: { Authorization: AUTH, Accept: 'application/json', 'Content-Type': 'application/json' },
    body: body ? JSON.stringify(body) : undefined,
  });
  if ((res.status === 429 || res.status >= 500) && attempt < 5) {
    const wait = Number(res.headers.get('retry-after')) || 2 ** attempt;
    await sleep(wait * 1000);
    return api(method, path, body, attempt + 1);
  }
  const text = await res.text();
  let data = null;
  try { data = text ? JSON.parse(text) : null; } catch { /* not JSON */ }
  return { status: res.status, ok: res.ok, data, text };
}

const adf = (lines) => ({
  type: 'doc', version: 1,
  content: lines.filter(Boolean).map((t) => ({ type: 'paragraph', content: [{ type: 'text', text: t }] })),
});

async function search(jql) {
  const body = { jql, maxResults: 50, fields: ['summary'] };
  let r = await api('POST', '/rest/api/3/search/jql', body);
  if (r.status === 404 || r.status === 410) r = await api('POST', '/rest/api/3/search', body);
  if (!r.ok) throw new Error(`Search failed (${r.status}): ${r.text.slice(0, 200)}`);
  return r.data.issues || [];
}

async function pickIssueType() {
  let r = await api('GET', `/rest/api/3/project/${PROJECT}`);
  if (r.status === 404) throw new Error(`Project ${PROJECT} not found. Create it in Jira first.`);
  if (!r.ok) throw new Error(`Could not read project (${r.status}): ${r.text.slice(0, 200)}`);
  let types = (r.data.issueTypes || []).filter((t) => !t.subtask);
  if (!types.length) {
    r = await api('GET', `/rest/api/3/issue/createmeta/${PROJECT}/issuetypes`);
    types = ((r.data && (r.data.issueTypes || r.data.values)) || []).filter((t) => !t.subtask);
  }
  if (!types.length) throw new Error('No usable issue type found in the project.');
  return types.find((t) => /^task$/i.test(t.name)) || types.find((t) => /incident/i.test(t.name)) || types[0];
}

async function seed() {
  const type = await pickIssueType();
  console.log(`Using issue type: ${type.name}`);
  let created = 0;
  for (const [n, inc] of INCIDENTS.entries()) {
    const labels = ['seed', `sev-${inc.sev}`];
    if (inc.outcome === 'tp') labels.push('tp');
    if (inc.outcome === 'fp') labels.push('fp');
    const description = adf([
      'Alert:',
      inc.alert,
      `Indicators (normalized): ${inc.iocs.join(', ')}`,
      `Suggested severity at intake: ${inc.sev}`,
    ]);
    const r = await api('POST', '/rest/api/3/issue', {
      fields: { project: { key: PROJECT }, issuetype: { id: type.id }, summary: inc.summary, description, labels },
    });
    if (!r.ok) {
      console.error(`#${n + 1} failed (${r.status}): ${r.text.slice(0, 300)}`);
      continue;
    }
    const key = r.data.key;
    created++;

    if (inc.outcome !== 'open') {
      const verdict = inc.outcome === 'fp' ? 'false positive' : 'true positive';
      await api('POST', `/rest/api/3/issue/${key}/comment`, {
        body: adf([`Resolved as ${verdict}: ${inc.note}. Handled by: ${inc.analyst}.`]),
      });
      const t = await api('GET', `/rest/api/3/issue/${key}/transitions`);
      const list = (t.data && t.data.transitions) || [];
      const done = list.find((x) => x.to && x.to.statusCategory && x.to.statusCategory.key === 'done')
        || list.find((x) => /done|resolved|closed/i.test(x.name));
      if (done) {
        const tr = await api('POST', `/rest/api/3/issue/${key}/transitions`, { transition: { id: done.id } });
        if (!tr.ok) console.warn(`  ${key}: could not move to Done (${tr.status}).`);
      } else {
        console.warn(`  ${key}: no Done transition found, left open.`);
      }
    } else {
      await api('POST', `/rest/api/3/issue/${key}/comment`, {
        body: adf([`Triage in progress. Assigned analyst: ${inc.analyst}.`]),
      });
    }
    console.log(`Created ${key}  [${inc.outcome}/${inc.sev}]  ${inc.summary}`);
    await sleep(300);
  }
  console.log(`\nCreated ${created} of ${INCIDENTS.length} incidents.`);
}

async function runChecks() {
  console.log('\nText search check (Jira indexing can lag, so this retries for up to ~90s)');
  let allPass = true;
  for (const c of CHECKS) {
    const jql = `project = ${PROJECT} AND text ~ "\\"${c.value}\\""`;
    let found = 0;
    for (let attempt = 0; attempt < 9; attempt++) {
      found = (await search(jql)).length;
      if (found >= c.expected) break;
      await sleep(10000);
    }
    const ok = found === c.expected;
    allPass = allPass && ok;
    console.log(`${ok ? 'PASS' : 'FAIL'}  ${c.label}: found ${found}, expected ${c.expected}  (${c.value})`);
  }
  console.log(allPass
    ? '\nJira text search handles these indicators. The history lookup can use it.'
    : '\nSome searches did not match. Send this output to Claude before building the history lookup.');
}

function dryRun() {
  const count = (f) => INCIDENTS.filter(f).length;
  console.log(`Incidents: ${INCIDENTS.length}`);
  console.log(`True positives: ${count((i) => i.outcome === 'tp')}, false positives: ${count((i) => i.outcome === 'fp')}, open: ${count((i) => i.outcome === 'open')}`);
  console.log(`Defanged alerts: ${count((i) => /\[\.\]|hxxp/i.test(i.alert))}`);
  console.log(`Severities: ${['low', 'medium', 'high', 'critical'].map((s) => `${s}=${count((i) => i.sev === s)}`).join(' ')}`);
  console.log(`Analysts: ${[...new Set(INCIDENTS.map((i) => i.analyst))].join(', ')}`);
  for (const c of CHECKS) console.log(`Expected mentions of ${c.label} (${c.value}): ${c.expected}`);
  console.log(`SHA256 length check: ${HASH_A.length}`);
}

async function main() {
  if (DRY) return dryRun();
  if (!SITE || !EMAIL || !TOKEN) {
    console.error('Set JIRA_SITE, JIRA_EMAIL and JIRA_API_TOKEN environment variables first.');
    process.exit(1);
  }
  if (!CHECK_ONLY) {
    const existing = await search(`project = ${PROJECT} AND labels = seed`);
    if (existing.length && !FORCE) {
      console.warn(`Project ${PROJECT} already has ${existing.length} seeded issue(s). Re-run with --force to seed again, or --check to only test search.`);
      process.exit(1);
    }
    await seed();
  }
  await runChecks();
}

main().catch((e) => { console.error(e.message); process.exit(1); });
