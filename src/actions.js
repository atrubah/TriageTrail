/**
 * Rovo action: returns the triage brief for a work item.
 * The agent turns this data into a natural-language answer.
 */
import api, { route } from '@forge/api';
import { makeJira } from './jira.js';
import { buildBrief, isValidIssueKey } from './engine.js';

const CLOUD_ID = '855d22bf-ed4f-47eb-ae9d-263d8802432e';

function resolveKey(payload) {
  const jira = payload && payload.context && payload.context.jira;
  let key = jira && jira.issueKey;
  if ((typeof key === 'number' || /^\d+$/.test(String(key || ''))) && jira && jira.projectKey) {
    key = `${jira.projectKey}-${key}`;
  }
  return String(key || (payload && payload.issueKey) || '').trim().toUpperCase();
}

async function getRelatedWork(issueKey) {
  // Fetch issue from Jira REST for numeric ID + reliable issuelinks fallback
  const res = await api.asUser().requestJira(route`/rest/api/3/issue/${issueKey}?fields=issuelinks`);
  if (!res.ok) return { source: 'none', items: [] };
  const issue = await res.json();

  // 1. Try Teamwork Graph first (optional enrichment)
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

  // 2. Reliable fallback: Jira REST issuelinks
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

export async function handler(payload = {}) {
  const issueKey = resolveKey(payload);
  if (!isValidIssueKey(issueKey)) return { error: 'Please give a work item key such as SOC-12.' };
  try {
    const [brief, relatedWork] = await Promise.all([
      buildBrief({ issueKey, jira: makeJira('user') }),
      getRelatedWork(issueKey),
    ]);
    return { ...brief, relatedWork };
  } catch (e) {
    console.error('triage action failed:', e.message);
    if (e.status === 404 || e.status === 403) return { error: `${issueKey} was not found, or you do not have permission to see it.` };
    return { error: `Could not build the brief: ${e.message}` };
  }
}
