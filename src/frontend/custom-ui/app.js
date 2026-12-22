const esc = (v) => String(v ?? '').replace(/[&<>"']/g, (c) => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
import { invoke, router } from '@forge/bridge';

function getTagClass(item) {
  const val = String(item.value || '').toLowerCase();
  const type = String(item.type || '').toLowerCase();
  if (val.includes('internal') || /^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)/.test(val)) return 'tag-gold';
  if (type.includes('ip') || /^\d{1,3}(\.\d{1,3}){3}$/.test(val)) return 'tag-red';
  if (type.includes('hash')) return 'tag-purple';
  return 'tag-blue';
}

async function load() {
  const app = document.getElementById('app');
  try {
    const res = await invoke('getBrief');
    if (!res || res.error) {
      app.innerHTML = `<div style="color:#ff526d; padding:12px;">⚠️ Unable to load: ${esc(res ? res.error : 'Empty response')}</div>`;
      return;
    }

    const level = res.severity.level.toUpperCase();
    const indCount = res.indicators ? res.indicators.length : 0;
    const relCount = (res.relatedWork && res.relatedWork.items) ? res.relatedWork.items.length : 0;

    app.innerHTML = `
      <div class="brand-header">
        <div class="brand-left">
          <div class="radar-emblem"></div>
          <div class="brand-info">
            <h1>TriageTrail</h1>
            <span>Automated Incident Triage &amp; Graph Intelligence</span>
          </div>
        </div>
        <span class="badge-top">${level} • SCORE ${res.severity.score}</span>
      </div>

      <div class="hero-card">
        <div class="hero-title">${esc(res.summary)}</div>
        <div class="progress-container">
          <div class="progress-track">
            <div class="progress-bar" style="width: ${Math.max(0, Math.min(100, (res.severity.score / 8) * 100))}%"></div>
          </div>
        </div>
        <div class="stats-row">
          <div class="stat-pill">🎯 <strong>${indCount}</strong> IOCs</div>
          <div class="stat-pill">🔗 <strong>${relCount}</strong> Connected Incident</div>
        </div>
      </div>

      <div class="panel-card" style="border-left: 3px solid var(--accent-red);">
        <div class="card-header">
          <span class="icon-label">🔥 Threat Score Rationale</span>
          <span class="badge-count">${level}</span>
        </div>
        <ul class="reason-list">
          ${res.severity.reasons.map(r => `<li>${esc(r)}</li>`).join('')}
        </ul>
      </div>

      <div class="panel-card" style="border-left: 3px solid var(--accent-cyan);">
        <div class="card-header">
          <span class="icon-label">🛡️ Indicators of Compromise (IOCs)</span>
          <span class="badge-count">${indCount} Extracted</span>
        </div>
        <div class="tag-grid">
          ${res.indicators.map(i => `
            <span class="tag-pill ${getTagClass(i)}">
              ${esc(i.value)}${i.tag ? ` (${esc(i.tag)})` : ''}
            </span>
          `).join('')}
        </div>
      </div>

      <div class="panel-card" style="border-left: 3px solid var(--accent-blue);">
        <div class="card-header">
          <span class="icon-label">🕸️ Teamwork Graph: Related Work</span>
          <span class="badge-count">${relCount} Connected</span>
        </div>
        ${(res.relatedWork && res.relatedWork.items && res.relatedWork.items.length > 0) ? res.relatedWork.items.map(item => `
          <div class="graph-node">
            <div class="graph-node-header">
              <a href="#" data-key="${esc(item.key)}" class="node-link" target="_blank" rel="noopener noreferrer">🔗 ${esc(item.key)}</a>
              <span class="node-relation">${esc(item.relationship || 'relates to')}</span>
            </div>
            <div style="color:#b8bed5; font-size:11.5px;">${esc(item.summary || '')}</div>
          </div>
        `).join('') : '<div style="color:var(--text-muted); font-size:11px;">No related work items found.</div>'}
      </div>

      <div class="panel-card" style="border-left: 3px solid var(--accent-purple);">
        <div class="card-header">
          <span class="icon-label">⏱️ Historical Threat Intelligence</span>
        </div>
        ${res.history.map(h => `
          <div class="history-card">
            <div class="history-card-header">
              <span>${esc(h.value)}</span>
              <span style="color:var(--text-muted); font-size:11px;">${h.total} prior incident(s)</span>
            </div>
            <div style="margin-top:4px;">
              ${h.truePositive > 0 ? `<span class="lozenge lozenge-tp">${h.truePositive} TP</span>` : ''}
              ${h.open > 0 ? `<span class="lozenge lozenge-open">${h.open} OPEN</span>` : ''}
              <span style="font-size:11px; color:var(--text-muted)">
                ${h.lastHandledBy ? `Last handled by ${esc(h.lastHandledBy)} in ${esc(h.lastHandledKey)}` : ''}
              </span>
            </div>
          </div>
        `).join('')}
      </div>

      <div class="gov-card">
        <div class="gov-title">⚖️ Analyst Governance • Human-in-the-Loop</div>
        <div style="color:#b8bed5; font-size:11px; margin-bottom:8px;">
          AI suggests, analyst decides. The analyst's latest decision is saved on this work item.
        </div>
        ${res.savedDecision ? `
          <div class="saved-banner">
            ✓ Recorded: ${res.savedDecision.decision === 'accept' ? 'Accepted' : 'Overridden to'} ${esc(res.savedDecision.level.toUpperCase())}
          </div>
        ` : `
          <div class="btn-group">
            <button class="btn-accept" id="btn-accept">ACCEPT ${level}</button>
            <button class="btn-override" id="btn-override">OVERRIDE</button>
          </div>
        `}
      </div>
    `;

    document.querySelectorAll('a.node-link').forEach((a) => { a.onclick = (e) => { e.preventDefault(); router.open('/browse/' + a.dataset.key); }; });
    const acceptBtn = document.getElementById('btn-accept');
    if (acceptBtn) acceptBtn.onclick = () => saveDecision('accept', res.severity.level);
    const overrideBtn = document.getElementById('btn-override');
    if (overrideBtn) overrideBtn.onclick = () => {
      const group = overrideBtn.parentElement;
      group.innerHTML = ['low','medium','high','critical']
        .map((l) => '<button class="btn-override" data-level="' + l + '">' + l.toUpperCase() + '</button>').join('');
      group.querySelectorAll('button').forEach((b) => { b.onclick = () => saveDecision('override', b.dataset.level); });
    };
  } catch (err) {
    app.innerHTML = `<div style="color:#ff526d; padding:12px;">Error: ${esc(err.message)}</div>`;
  }
}

async function saveDecision(decision, level) {
  document.getElementById('app').innerHTML = '<div class="spinner">⚡ Recording decision...</div>';
  await invoke('saveDecision', { decision, level });
  load();
}

load();
