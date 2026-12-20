import { makeResolver } from '@forge/resolver';
import { makeJira } from '../jira';
import { buildBrief } from '../engine';

const PROP = 'triage-decision';

function issueKeyFrom(req) {
  const ext = req && req.context && req.context.extension;
  return (ext && ext.issue && ext.issue.key) || null;
}

export const handler = makeResolver({
  async getBrief(req) {
    const issueKey = issueKeyFrom(req);
    if (!issueKey) return { error: 'No work item context found.' };
    try {
      const jira = makeJira('user');
      const [brief, savedDecision] = await Promise.all([
        buildBrief({ issueKey, jira }),
        jira.getIssueProperty(issueKey, PROP).catch(() => null),
      ]);
      return { ...brief, savedDecision };
    } catch (e) {
      console.error('getBrief failed:', e.message);
      return { error: e.message || 'Could not build the brief.' };
    }
  },

  async saveDecision(req) {
    const issueKey = issueKeyFrom(req);
    if (!issueKey) return { error: 'No work item context found.' };
    const { decision, level } = req.payload || {};
    if (!['accept', 'override'].includes(decision)) return { error: 'Invalid decision.' };
    if (!['low', 'medium', 'high', 'critical'].includes(level)) return { error: 'Invalid severity level.' };
    try {
      const jira = makeJira('user');
      const value = {
        decision,
        level,
        by: (req.context && req.context.accountId) || 'unknown',
        at: new Date().toISOString(),
      };
      await jira.setIssueProperty(issueKey, PROP, value);
      return { ok: true, savedDecision: value };
    } catch (e) {
      console.error('saveDecision failed:', e.message);
      return { error: e.message || 'Could not save the decision.' };
    }
  },
});
