/**
 * Thin wrapper around Forge's Jira REST calls.
 * kind = 'user' (act as the person looking at the screen) or 'app' (act as the app).
 */
import api, { route } from '@forge/api';

async function read(res) {
  const text = await res.text();
  let data = null;
  try { data = text ? JSON.parse(text) : null; } catch (e) { data = null; }
  if (!res.ok) {
    const err = new Error(`Jira returned ${res.status}`);
    err.status = res.status;
    err.detail = text.slice(0, 300);
    throw err;
  }
  return data;
}

export function makeJira(kind) {
  const as = kind === 'app' ? api.asApp() : api.asUser();
  const headers = { Accept: 'application/json', 'Content-Type': 'application/json' };
  return {
    async getIssue(key) {
      return read(await as.requestJira(
        route`/rest/api/3/issue/${key}?fields=summary,description,project,status,labels`,
        { headers: { Accept: 'application/json' } },
      ));
    },
    async search(jql, fields, maxResults) {
      const data = await read(await as.requestJira(route`/rest/api/3/search/jql`, {
        method: 'POST',
        headers,
        body: JSON.stringify({ jql, fields, maxResults }),
      }));
      return (data && data.issues) || [];
    },
    async getProject(key) {
      return read(await as.requestJira(route`/rest/api/3/project/${key}`, { headers: { Accept: 'application/json' } }));
    },
    async createIssue(body) {
      return read(await as.requestJira(route`/rest/api/3/issue`, {
        method: 'POST',
        headers,
        body: JSON.stringify(body),
      }));
    },
  };
}
