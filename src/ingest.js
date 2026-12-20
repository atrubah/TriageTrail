/**
 * Web trigger: accepts a raw alert (plain text or JSON) and creates a Jira incident.
 * Web trigger URLs are public, so every call must carry the secret in the
 * x-alert-token header. The secret lives in the ALERT_TOKEN Forge variable.
 */
import { timingSafeEqual } from 'node:crypto';
import { makeJira } from './jira.js';
import { createIncident, isValidProjectKey } from './engine.js';

const json = (statusCode, obj) => ({
  statusCode,
  headers: { 'Content-Type': ['application/json'] },
  body: JSON.stringify(obj),
});

function header(request, name) {
  const headers = (request && request.headers) || {};
  const key = Object.keys(headers).find((k) => k.toLowerCase() === name);
  const v = key ? headers[key] : undefined;
  return Array.isArray(v) ? v[0] : v;
}

function safeEqual(a, b) {
  const x = Buffer.from(String(a));
  const y = Buffer.from(String(b));
  return x.length === y.length && timingSafeEqual(x, y);
}

export async function handler(request) {
  try {
    if (request && request.method && request.method !== 'POST') return json(405, { error: 'Use POST.' });

    const expected = process.env.ALERT_TOKEN;
    if (!expected) return json(503, { error: 'Ingest is not configured. Set the ALERT_TOKEN variable.' });
    if (!safeEqual(header(request, 'x-alert-token') || '', expected)) return json(401, { error: 'Unauthorized.' });

    const raw = (request && request.body) || '';
    let text = raw;
    let summary;
    let projectKey = process.env.PROJECT_KEY || 'SOC';
    try {
      const obj = JSON.parse(raw);
      if (obj && typeof obj === 'object') {
        text = obj.alert || obj.text || obj.message || JSON.stringify(obj, null, 2);
        summary = typeof obj.summary === 'string' ? obj.summary : undefined;
        if (typeof obj.project === 'string') projectKey = obj.project;
      }
    } catch (e) {
      // not JSON: treat the body as raw alert text
    }
    if (!isValidProjectKey(projectKey)) return json(400, { error: 'Invalid project key.' });

    const result = await createIncident({ jira: makeJira('app'), text, summary, projectKey });
    return json(201, result);
  } catch (e) {
    console.error('ingest failed:', e.message);
    return json(e.status || 500, { error: e.message || 'Unexpected error.' });
  }
}
