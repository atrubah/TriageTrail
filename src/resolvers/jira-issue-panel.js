import { makeResolver } from '@forge/resolver';
import api, { route } from '@forge/api';
import { makeJira } from '../jira';
import { buildBrief } from '../engine';

const PROP = 'triage-decision';
const CLOUD_ID = '855d22bf-ed4f-47eb-ae9d-263d8802432e';

function issueKeyFrom(req) {
  const ext = req && req.context && req.context.extension;
  return (ext && ext.issue && ext.issue.key) || null;
}

async function getRelatedWork(issueKey) {
  const res = await api.asUser().requestJira(route`/rest/api/3/issue/${issueKey}?fields=issuelinks`);
  if (!res.ok) return { source: 'none', items: [] };
  const issue = await res.json();

  try {
    const twgRes = await api.asUser().requestTeamworkGraph(
      `query triagetrail_hierarchy($id: ID!) {
        jiraWorkItemHierarchy(id: $id) {
          edges {
            node {
              __typename
              ... on JiraWorkItem {
                id
              }
            }
          }
        }
      }`,
      { id: `ari:cloud:jira:${CLOUD_ID}:issue/${issue.id}` }
    );
    const body = await twgRes.json();
    const edges = body?.data?.jiraWorkItemHierarchy?.edges;
    if (Array.isArray(edges) && edges.length > 0) {
      return { source: 'teamwork_graph', items: edges.map((e) => e.node) };
    }
    if (body?.errors?.length) {
      console.warn('TWG unavailable, falling back to Jira REST:', body.errors[0].message);
    }
  } catch (err) {
    console.warn('TWG call failed, falling back to Jira REST:', err.message);
  }

  const links = issue?.fields?.issuelinks || [];
  const items = links
    .map((link) => {
      const target = link.inwardIssue || link.outwardIssue;
      if (!target) return null;
      return {
        key: target.key,
        id: target.id,
        relationship: link.inwardIssue ? link.type?.inward : link.type?.outward,
        summary: target.fields?.summary || '',
        status: target.fields?.status?.name || '',
      };
    })
    .filter(Boolean);

  return { source: 'jira_rest_fallback', items };
}

export const handler = makeResolver({
  async getBrief(req) {
    const issueKey = issueKeyFrom(req);
    if (!issueKey) return { error: 'No work item context found.' };
    try {
      const jira = makeJira('user');
      const [brief, savedDecision, relatedWork] = await Promise.all([
        buildBrief({ issueKey, jira }),
        jira.getIssueProperty(issueKey, PROP).catch(() => null),
        getRelatedWork(issueKey).catch(() => ({ source: 'none', items: [] })),
      ]);
      return { ...brief, savedDecision, relatedWork };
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
