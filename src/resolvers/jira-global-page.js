import { makeResolver } from '@forge/resolver';
import { makeJira } from '../jira';
import { createIncident } from '../engine';

export const handler = makeResolver({
  async submitAlert(req) {
    const { text, projectKey } = (req && req.payload) || {};
    try {
      const result = await createIncident({
        jira: makeJira('user'),
        text,
        projectKey: projectKey || 'SOC',
      });
      return { ok: true, key: result.key, indicators: result.indicators };
    } catch (e) {
      console.error('submitAlert failed:', e.message);
      return { error: e.message || 'Could not create the incident.' };
    }
  },
});
