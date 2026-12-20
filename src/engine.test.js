import test from 'node:test';
import assert from 'node:assert';
import {
  adfToText, adfDoc, classifyOutcome, handledBy, summarizeHits,
  suggestSeverity, suggestOwner, buildBrief, createIncident,
} from './engine.js';

const adf = (t) => ({ type: 'doc', version: 1, content: [{ type: 'paragraph', content: [{ type: 'text', text: t }] }] });
const done = { statusCategory: { key: 'done' } };
const todo = { statusCategory: { key: 'new' } };
const issue = (key, status, labels, comment, summary = 's') => ({
  key,
  fields: { summary, status, labels, comment: { comments: comment ? [{ body: adf(comment) }] : [] } },
});

test('adfToText flattens paragraphs', () => {
  assert.strictEqual(adfToText({ type: 'doc', content: [
    { type: 'paragraph', content: [{ type: 'text', text: 'one' }] },
    { type: 'paragraph', content: [{ type: 'text', text: 'two' }] },
  ] }).trim(), 'one\ntwo');
});

test('classifyOutcome uses status, labels and resolution comments', () => {
  assert.strictEqual(classifyOutcome(issue('A-1', todo, [], null).fields), 'open');
  assert.strictEqual(classifyOutcome(issue('A-1', done, ['fp'], null).fields), 'false_positive');
  assert.strictEqual(classifyOutcome(issue('A-1', done, [], 'Resolved as true positive: blocked. Handled by: Chen.').fields), 'true_positive');
  assert.strictEqual(classifyOutcome(issue('A-1', done, [], 'Resolved as false positive: scan. Handled by: Novak.').fields), 'false_positive');
  assert.strictEqual(classifyOutcome(issue('A-1', done, [], null).fields), 'resolved');
});

test('handledBy reads the resolution comment', () => {
  assert.strictEqual(handledBy(issue('A-1', done, [], 'Resolved as true positive: x. Handled by: Rivera.').fields), 'Rivera');
  assert.strictEqual(handledBy(issue('A-1', todo, [], 'Triage in progress. Assigned analyst: Okafor.').fields), 'Okafor');
});

test('summarizeHits counts outcomes and picks a handler', () => {
  const hits = [
    issue('S-3', todo, [], 'Triage in progress. Assigned analyst: Chen.'),
    issue('S-2', done, [], 'Resolved as true positive: ok. Handled by: Rivera.'),
    issue('S-1', done, ['tp'], 'Resolved as true positive: ok. Handled by: Novak.'),
  ];
  const s = summarizeHits({ value: '203.0.113.45', type: 'ipv4' }, hits);
  assert.strictEqual(s.total, 3);
  assert.strictEqual(s.truePositive, 2);
  assert.strictEqual(s.open, 1);
  assert.deepStrictEqual(s.openKeys, ['S-3']);
  assert.strictEqual(s.lastHandledBy, 'Rivera');
  assert.strictEqual(s.latestKey, 'S-3');
});

test('severity: known false-positive scanner is low', () => {
  const ind = [{ value: '198.51.100.23', type: 'ipv4', tag: 'external' }];
  const hist = [{ value: '198.51.100.23', total: 3, truePositive: 0, falsePositive: 3, open: 0, openKeys: [] }];
  const s = suggestSeverity({ indicators: ind, history: hist });
  assert.strictEqual(s.level, 'low');
  assert.ok(s.reasons.some((r) => r.includes('only in earlier false positives')));
});

test('severity: repeated true positives plus an open case is high', () => {
  const ind = [{ value: '203.0.113.45', type: 'ipv4', tag: 'external' }];
  const hist = [{ value: '203.0.113.45', total: 4, truePositive: 3, falsePositive: 0, open: 1, openKeys: ['SOC-4'] }];
  const s = suggestSeverity({ indicators: ind, history: hist });
  assert.strictEqual(s.level, 'high');
  assert.ok(s.reasons.some((r) => r.includes('SOC-4')));
});

test('severity: a brand new external indicator is medium, internal-only is low', () => {
  const fresh = suggestSeverity({
    indicators: [{ value: '192.0.2.99', type: 'ipv4', tag: 'external' }],
    history: [{ value: '192.0.2.99', total: 0, truePositive: 0, falsePositive: 0, open: 0, openKeys: [] }],
  });
  assert.strictEqual(fresh.level, 'medium');
  const internal = suggestSeverity({ indicators: [{ value: '10.0.0.5', type: 'ipv4', tag: 'internal' }], history: [] });
  assert.strictEqual(internal.level, 'low');
});

test('suggestOwner prefers the indicator with more true positives', () => {
  const o = suggestOwner([
    { value: 'a', total: 1, truePositive: 0, lastHandledBy: 'Novak', lastHandledKey: 'S-1' },
    { value: 'b', total: 3, truePositive: 3, lastHandledBy: 'Rivera', lastHandledKey: 'S-9' },
  ]);
  assert.strictEqual(o.name, 'Rivera');
  assert.strictEqual(suggestOwner([]), null);
});

test('buildBrief searches only external indicators, scoped to the project', async () => {
  const calls = [];
  const jira = {
    getIssue: async () => ({ fields: {
      summary: 'Beacon test',
      project: { key: 'SOC' },
      description: adf('Beacon from WS-500 to 203.0.113.45 and 10.0.0.9'),
    } }),
    search: async (jql) => {
      calls.push(jql);
      return [
        issue('SOC-3', todo, [], 'Triage in progress. Assigned analyst: Chen.'),
        issue('SOC-2', done, [], 'Resolved as true positive: blocked. Handled by: Rivera.'),
        issue('SOC-1', done, ['tp'], 'Resolved as true positive: blocked. Handled by: Novak.'),
      ];
    },
  };
  const brief = await buildBrief({ issueKey: 'SOC-99', jira });
  assert.strictEqual(calls.length, 1);
  assert.ok(calls[0].includes('project = "SOC"'));
  assert.ok(calls[0].includes('key != "SOC-99"'));
  assert.ok(calls[0].includes('text ~ "\\"203.0.113.45\\""'));
  assert.strictEqual(brief.history[0].truePositive, 2);
  assert.strictEqual(brief.severity.level, 'high');
  assert.strictEqual(brief.owner.name, 'Rivera');
});

test('buildBrief survives a failed search and rejects bad keys', async () => {
  const jira = {
    getIssue: async () => ({ fields: { summary: 'x 203.0.113.45', project: { key: 'SOC' } } }),
    search: async () => { const e = new Error('nope'); e.status = 403; throw e; },
  };
  const brief = await buildBrief({ issueKey: 'SOC-5', jira });
  assert.strictEqual(brief.history[0].error, true);
  assert.ok(brief.notes.length > 0);
  await assert.rejects(() => buildBrief({ issueKey: 'bad key', jira }), { status: 400 });
});

test('createIncident writes normalized indicators and a one-line summary', async () => {
  let sent;
  const jira = {
    getProject: async () => ({ issueTypes: [{ id: '1', name: 'Epic', subtask: false }, { id: '10001', name: 'Task', subtask: false }] }),
    createIssue: async (body) => { sent = body; return { key: 'SOC-29' }; },
  };
  const r = await createIncident({
    jira, projectKey: 'SOC',
    text: 'Beacon to hxxp://evil[.]example/path\nfrom 203.0.113.7',
  });
  assert.strictEqual(r.key, 'SOC-29');
  assert.strictEqual(sent.fields.issuetype.id, '10001');
  assert.ok(!sent.fields.summary.includes('\n'));
  const desc = adfToText(sent.fields.description);
  assert.ok(desc.includes('evil.example'));
  assert.ok(desc.includes('203.0.113.7'));
  assert.deepStrictEqual(sent.fields.labels, ['alert-ingested']);
});

test('createIncident validates input and explains access problems', async () => {
  const jira = { getProject: async () => { const e = new Error('x'); e.status = 404; throw e; } };
  await assert.rejects(() => createIncident({ jira, projectKey: 'SOC', text: '   ' }), { status: 400 });
  await assert.rejects(() => createIncident({ jira, projectKey: 'SOC', text: 'a'.repeat(20001) }), { status: 413 });
  await assert.rejects(() => createIncident({ jira, projectKey: 'bad', text: 'x' }), { status: 400 });
  await assert.rejects(() => createIncident({ jira, projectKey: 'SOC', text: 'x 203.0.113.7' }), { status: 502 });
});
