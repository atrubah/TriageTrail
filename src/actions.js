/**
 * Rovo action: returns the triage brief for a work item.
 * The agent turns this data into a natural-language answer.
 */
import { makeJira } from './jira.js';
import { buildBrief, isValidIssueKey } from './engine.js';

function resolveKey(payload) {
  const jira = payload && payload.context && payload.context.jira;
  let key = jira && jira.issueKey;
  if ((typeof key === 'number' || /^\d+$/.test(String(key || ''))) && jira && jira.projectKey) {
    key = `${jira.projectKey}-${key}`;
  }
  // Prefer the real page context. The typed input comes from the language model.
  return String(key || (payload && payload.issueKey) || '').trim().toUpperCase();
}

export async function handler(payload = {}) {
  const issueKey = resolveKey(payload);
  if (!isValidIssueKey(issueKey)) return { error: 'Please give a work item key such as SOC-12.' };
  try {
    const brief = await buildBrief({ issueKey, jira: makeJira('user') });
    return brief;
  } catch (e) {
    console.error('triage action failed:', e.message);
    if (e.status === 404 || e.status === 403) return { error: `${issueKey} was not found, or you do not have permission to see it.` };
    return { error: `Could not build the brief: ${e.message}` };
  }
}
