# TriageTrail

TriageTrail is an Atlassian Forge app for Jira that helps SOC analysts triage security incidents with extracted indicators of compromise (IOCs), local workspace incident history, explainable `/8` threat scoring, Teamwork Graph / Jira REST related-work lookups, human-in-the-loop severity overrides, and a Rovo Triage Agent.

## Demo Video
- **Codegeist 2026 Demo (YouTube):** `https://youtu.be/sA5U6NybZvI`

## Architecture & Key Features
- **Jira Issue Panel (`jira:issuePanel` Custom UI):** Renders the **TriageTrail Brief** on incident work items (such as `SOC-37`), including XSS-safe escaping of raw alert markup (e.g., `<b>BOLD</b>`), extracted IOC badges, and a transparent `/8` threat-score rationale.
- **Related Work & History:** Connects related incidents via **Teamwork Graph** with a **Jira REST `issuelinks` fallback**, alongside historical `TP` / `OPEN` counts from the Jira space.
- **Human-in-the-Loop Governance:** AI suggestions remain advisory; analysts can review and record their latest override decision (`LOW`, `MEDIUM`, `HIGH`, `CRITICAL`) directly on the work item.
- **Rovo Triage Agent:** Provides inline conversational context inside Jira (with `rovo:mcp` / tooling notes clearly documented to match the verified build).

## Repository Layout
- `manifest.yml` — Forge app modules, permissions, and configuration
- `PRIVACY.md` — Privacy and data-handling notes for Forge distribution
- `AGENTS.md` — Agent/project guidance
- `src/` — Custom UI panel, resolvers, IOC extraction, scoring, and triage logic
- `scripts/` — Seed and test utilities

## Verification & Deployment
- **App ID:** `685cbc7b-45ad-49bd-8a8a-003459327228`
- **Deployed Version:** `v2.26.0` (verified on `one-atlas-y7u5b.atlassian.net`)
- **Note on `app.rovo`:** Any manifest lint notice regarding `app.rovo` metadata is tracked separately from the live issue-panel submission.
