/**
 * Triage engine: turns a Jira work item into a "brief".
 * No AI involved. The panel, the Rovo action and (later) MCP all call this.
 *
 * `jira` is injected (see jira.js) so this file can be tested without Jira.
 */
import { parseIOCs } from './parser.js';

export const MAX_ALERT_CHARS = 20000;
const MAX_IOCS = 8;
const MAX_HITS = 25;
const MAX_RELATED = 5;
const SAFE_VALUE = /^[A-Za-z0-9._:@%\-/]+$/;
const PROJECT_KEY = /^[A-Z][A-Z0-9_]{1,9}$/;
const ISSUE_KEY = /^[A-Z][A-Z0-9_]{1,9}-\d+$/;
const HISTORY_TYPES = new Set(['ipv4', 'ipv6', 'domain', 'email', 'md5', 'sha1', 'sha256']);

export function httpError(status, message) {
  const e = new Error(message);
  e.status = status;
  return e;
}

export const isValidProjectKey = (k) => PROJECT_KEY.test(String(k || ''));
export const isValidIssueKey = (k) => ISSUE_KEY.test(String(k || ''));

// ---------- Atlassian Document Format helpers ----------
export function adfToText(node) {
  if (!node) return '';
  if (typeof node === 'string') return node;
  if (node.type === 'text') return node.text || '';
  if (node.type === 'hardBreak') return '\n';
  if (node.type === 'mention') return (node.attrs && node.attrs.text) || '';
  if (node.type === 'inlineCard') return (node.attrs && node.attrs.url) || '';
  const kids = Array.isArray(node.content) ? node.content.map(adfToText).join('') : '';
  const block = ['paragraph', 'heading', 'listItem', 'blockquote', 'codeBlock', 'tableRow', 'rule'];
  return block.includes(node.type) ? kids + '\n' : kids;
}

export function adfDoc(lines) {
  return {
    type: 'doc',
    version: 1,
    content: lines
      .map((l) => String(l).trim())
      .filter(Boolean)
      .map((text) => ({ type: 'paragraph', content: [{ type: 'text', text }] })),
  };
}

// ---------- Reading outcomes from past work items ----------
export function commentTexts(fields) {
  const list = (fields && fields.comment && fields.comment.comments) || [];
  return list.map((c) => adfToText(c.body).trim()).filter(Boolean);
}

/**
 * Convention: closed items are marked with a label (fp / tp) or a resolution
 * comment such as "Resolved as false positive: ...".
 */
export function classifyOutcome(fields = {}) {
  const done = fields.status && fields.status.statusCategory && fields.status.statusCategory.key === 'done';
  if (!done) return 'open';
  const labels = (fields.labels || []).map((l) => String(l).toLowerCase());
  const comments = commentTexts(fields).join(' ');
  if (labels.includes('fp') || labels.includes('false-positive') || /false positive/i.test(comments)) return 'false_positive';
  if (labels.includes('tp') || labels.includes('true-positive') || /true positive/i.test(comments)) return 'true_positive';
  return 'resolved';
}

export function handledBy(fields = {}) {
  const texts = commentTexts(fields).reverse(); // newest first
  for (const t of texts) {
    const m = t.match(/(?:Handled by|Assigned analyst):\s*([^.\n]+)/i);
    if (m) return m[1].trim();
  }
  return (fields.assignee && fields.assignee.displayName) || null;
}

export function summarizeHits(ioc, issues = []) {
  const s = {
    value: ioc.value, type: ioc.type, total: issues.length,
    truePositive: 0, falsePositive: 0, resolved: 0, open: 0, openKeys: [],
    lastHandledBy: null, lastHandledKey: null, latestKey: null, related: [],
  };
  issues.forEach((issue, i) => {
    const f = issue.fields || {};
    const outcome = classifyOutcome(f);
    const by = handledBy(f);
    if (i === 0) s.latestKey = issue.key;
    if (outcome === 'open') { s.open += 1; s.openKeys.push(issue.key); }
    else if (outcome === 'true_positive') s.truePositive += 1;
    else if (outcome === 'false_positive') s.falsePositive += 1;
    else s.resolved += 1;
    if (!s.lastHandledBy && by && outcome !== 'open') { s.lastHandledBy = by; s.lastHandledKey = issue.key; }
    if (s.related.length < MAX_RELATED) s.related.push({ key: issue.key, summary: f.summary || '', outcome, handledBy: by });
  });
  return s;
}

// ---------- Severity suggestion (transparent rules) ----------
export const isInternal = (i) => (i.type === 'ipv4' || i.type === 'ipv6') && i.tag === 'internal';

export function suggestSeverity({ indicators = [], history = [] }) {
  let score = 0;
  const reasons = [];
  const scored = indicators.filter((i) => !isInternal(i) && i.type !== 'url');

  if (!scored.length) {
    score -= 1;
    reasons.push('-1: No external indicators were found, so there is little to act on.');
  } else {
    score += 1;
    reasons.push(`+1: ${scored.length} external indicator(s) found in the alert.`);
  }
  if (scored.some((i) => ['md5', 'sha1', 'sha256'].includes(i.type))) {
    score += 1;
    reasons.push('+1: A file hash is present.');
  }
  const extIps = scored.filter((i) => i.type === 'ipv4' || i.type === 'ipv6');
  if (extIps.length >= 2) {
    score += 1;
    reasons.push(`+1: ${extIps.length} different external IP addresses.`);
  }

  const ok = history.filter((h) => !h.error);
  let bestTp = null;
  const fpOnly = [];
  const unseen = [];
  const openKeys = new Set();
  for (const h of ok) {
    if (h.total === 0) unseen.push(h);
    else if (h.truePositive > 0) { if (!bestTp || h.truePositive > bestTp.truePositive) bestTp = h; }
    else if (h.falsePositive >= 2) fpOnly.push(h);
    (h.openKeys || []).forEach((k) => openKeys.add(k));
  }

  if (bestTp) {
    const n = bestTp.truePositive;
    const pts = n >= 3 ? 4 : n === 2 ? 3 : 2;
    score += pts;
    reasons.push(`+${pts}: ${bestTp.value} appeared in ${n} earlier true positive incident(s).`);
  } else if (fpOnly.length) {
    const pen = unseen.length ? 1 : 3;
    score -= pen;
    reasons.push(`-${pen}: ${fpOnly.map((h) => h.value).join(', ')} appeared only in earlier false positives.`);
  }
  if (unseen.length) {
    score += 1;
    reasons.push(`+1: ${unseen.map((h) => h.value).join(', ')} not seen in earlier incidents, so there is no history to compare.`);
  }
  if (openKeys.size) {
    score += 1;
    reasons.push(`+1: Also appears in open incident(s): ${[...openKeys].slice(0, 5).join(', ')}.`);
  }

  const level = score >= 7 ? 'critical' : score >= 4 ? 'high' : score >= 2 ? 'medium' : 'low';
  return { level, score, reasons, note: 'Suggestion only. The analyst decides.' };
}

export function suggestOwner(history = []) {
  const withOwner = history.filter((h) => !h.error && h.lastHandledBy);
  if (!withOwner.length) return null;
  withOwner.sort((a, b) => (b.truePositive + b.total * 0.01) - (a.truePositive + a.total * 0.01));
  const h = withOwner[0];
  return { name: h.lastHandledBy, source: 'history', basis: `Last handled ${h.value} in ${h.lastHandledKey}` };
}

// ---------- The brief ----------
function historyJql(projectKey, issueKey, value) {
  return `project = "${projectKey}" AND key != "${issueKey}" AND text ~ "\\"${value}\\"" ORDER BY created DESC`;
}

export async function buildBrief({ issueKey, jira, parse = parseIOCs }) {
  if (!isValidIssueKey(issueKey)) throw httpError(400, 'Invalid work item key.');
  const issue = await jira.getIssue(issueKey);
  const f = issue.fields || {};
  const projectKey = (f.project && f.project.key) || issueKey.split('-')[0];
  const text = [f.summary, adfToText(f.description)].filter(Boolean).join('\n');
  const indicators = parse(text).iocs;

  const candidates = indicators
    .filter((i) => HISTORY_TYPES.has(i.type) && !isInternal(i) && SAFE_VALUE.test(i.value))
    .slice(0, MAX_IOCS);

  const notes = [];
  const history = await Promise.all(candidates.map(async (ioc) => {
    try {
      const hits = await jira.search(
        historyJql(projectKey, issueKey, ioc.value),
        ['summary', 'status', 'labels', 'comment', 'assignee'],
        MAX_HITS,
      );
      return summarizeHits(ioc, hits);
    } catch (e) {
      notes.push(`History search failed for ${ioc.value} (${e.status || 'error'}).`);
      return { value: ioc.value, type: ioc.type, error: true };
    }
  }));

  if (indicators.length > candidates.length) {
    notes.push('Internal addresses, URLs and extra indicators were not searched for history.');
  }
  return {
    issueKey,
    summary: f.summary || '',
    indicators,
    history,
    severity: suggestSeverity({ indicators, history }),
    owner: suggestOwner(history),
    notes,
  };
}

// ---------- Creating an incident from raw alert text ----------
export function pickIssueType(project) {
  const types = ((project && project.issueTypes) || []).filter((t) => !t.subtask);
  return types.find((t) => /^task$/i.test(t.name)) || types.find((t) => /incident/i.test(t.name)) || types[0] || null;
}

export async function createIncident({ jira, text, summary, projectKey, parse = parseIOCs }) {
  const body = String(text || '').trim();
  if (!body) throw httpError(400, 'Alert text is empty.');
  if (body.length > MAX_ALERT_CHARS) throw httpError(413, `Alert is too large (limit ${MAX_ALERT_CHARS} characters).`);
  if (!isValidProjectKey(projectKey)) throw httpError(400, 'Invalid project key.');

  const iocs = parse(body).iocs;
  let project;
  try {
    project = await jira.getProject(projectKey);
  } catch (e) {
    throw httpError(502, `Could not read project ${projectKey} (${e.status || 'error'}). The app may need access to the space.`);
  }
  const type = pickIssueType(project);
  if (!type) throw httpError(502, `Project ${projectKey} has no usable issue type.`);

  const firstLine = body.split('\n').find((l) => l.trim()) || 'Alert';
  const title = String(summary || firstLine).replace(/\s+/g, ' ').trim().slice(0, 120);
  const lines = [
    'Alert:',
    ...body.split('\n').filter((l) => l.trim()).slice(0, 40).map((l) => l.trim().slice(0, 500)),
    `Indicators (normalized): ${iocs.length ? iocs.map((i) => i.value).join(', ') : 'none found'}`,
    'Source: alert ingestion',
  ];

  let created;
  try {
    created = await jira.createIssue({
      fields: {
        project: { key: projectKey },
        issuetype: { id: type.id },
        summary: title,
        description: adfDoc(lines),
        labels: ['alert-ingested'],
      },
    });
  } catch (e) {
    throw httpError(502, `Could not create the incident (${e.status || 'error'}). ${e.detail || ''}`.trim());
  }
  return { key: created.key, indicators: iocs.length };
}
