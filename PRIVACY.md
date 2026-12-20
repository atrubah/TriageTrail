# Privacy Policy — TriageTrail

Last updated: December 20, 2026

## Overview
TriageTrail is a Forge app built for Jira that helps SOC analysts extract indicators of compromise (IOCs) from incident descriptions, cross-reference them against prior incidents within the same Jira project, and review suggested severity and ownership with human-in-the-loop analyst control.

## Data Processing & Storage
- **No external data storage:** TriageTrail runs entirely within Atlassian's Forge platform and accesses Jira work items only using the scopes granted by your site administrator (`read:jira-work`, `write:jira-work`).
- **No personal data retention:** TriageTrail does not copy, export, or store personal data (such as account IDs, emails, or names) outside Jira, nor does it cache user data for more than 24 hours.
- **Alert ingestion:** Alerts submitted through the configured web trigger require a shared secret header (`x-alert-token`) set by the site administrator as an encrypted Forge environment variable (`ALERT_TOKEN`).

## Contact
For questions about this policy or the app, contact: atrubah64@gmail.com
