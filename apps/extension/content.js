(() => {
  if (window.__mailvantasGuardLoaded) return;
  window.__mailvantasGuardLoaded = true;

  const BADGE = 'mailvantas-security-indicator';
  const STATUS = new Set(['BENIGN', 'SUSPICIOUS', 'MALICIOUS', 'ANALYZING', 'INCONCLUSIVE']);
  const SVG_NS = 'http://www.w3.org/2000/svg';
  let refreshBusy = false;
  let refreshQueued = false;
  let results = [];
  let refreshTimer = null;
  let pendingNavigation = null;

  const statusMeta = {
    BENIGN: { label: 'Benign', className: 'benign', hint: 'Analysis completed; no malicious indicators were observed.' },
    SUSPICIOUS: { label: 'Suspicious', className: 'suspicious', hint: 'Suspicious characteristics were identified. Review the findings.' },
    MALICIOUS: { label: 'Malicious', className: 'malicious', hint: 'MailVantas classified this email as malicious. Do not interact with it.' },
    ANALYZING: { label: 'Analyzing', className: 'analyzing', hint: 'Investigation is pending or in progress.' },
    INCONCLUSIVE: { label: 'Inconclusive', className: 'inconclusive', hint: 'The available evidence was insufficient for a reliable verdict.' }
  };

  function rowIds(row) {
    const threadId = row.getAttribute('data-legacy-thread-id') ||
      row.getAttribute('data-thread-id') ||
      row.querySelector('[data-legacy-thread-id]')?.getAttribute('data-legacy-thread-id') || '';
    const messageId = row.getAttribute('data-message-id') ||
      row.querySelector('[data-message-id]')?.getAttribute('data-message-id') || '';
    return { threadId: threadId.trim(), messageId: messageId.trim() };
  }

  function exactResult(row) {
    const ids = rowIds(row);
    if (!ids.threadId && !ids.messageId) return null;
    const matches = results.filter((item) =>
      ids.messageId
        ? item.source_message_id === ids.messageId
        : (ids.threadId && item.source_thread_id === ids.threadId)
    );
    if (!matches.length) return null;
    matches.sort((a, b) => String(b.updated_at || b.timestamp || '').localeCompare(String(a.updated_at || a.timestamp || '')));
    return matches[0];
  }

  function appendText(parent, tag, className, value) {
    const el = document.createElement(tag);
    if (className) el.className = className;
    el.textContent = value == null ? '' : String(value);
    parent.appendChild(el);
    return el;
  }


  function verdictIcon(status) {
    const paths = {
      BENIGN: ['shield-check', '<path d="M12 3 20 6v5c0 5-3.5 8-8 10-4.5-2-8-5-8-10V6l8-3Z"/><path d="m8.5 12 2.3 2.3 4.7-4.7"/>'],
      SUSPICIOUS: ['shield-alert', '<path d="M12 3 20 6v5c0 5-3.5 8-8 10-4.5-2-8-5-8-10V6l8-3Z"/><path d="M12 8v4"/><path d="M12 16h.01"/>'],
      MALICIOUS: ['shield-x', '<path d="M12 3 20 6v5c0 5-3.5 8-8 10-4.5-2-8-5-8-10V6l8-3Z"/><path d="m9 9 6 6m0-6-6 6"/>'],
      ANALYZING: ['scan-search', '<path d="M3 7V5a2 2 0 0 1 2-2h2M17 3h2a2 2 0 0 1 2 2v2M21 17v2a2 2 0 0 1-2 2h-2M7 21H5a2 2 0 0 1-2-2v-2M7 12h5"/><circle cx="15" cy="12" r="3"/><path d="m17.2 14.2 2.2 2.2"/>'],
      INCONCLUSIVE: ['shield-question', '<path d="M12 3 20 6v5c0 5-3.5 8-8 10-4.5-2-8-5-8-10V6l8-3Z"/><path d="M9.5 9a2.5 2.5 0 0 1 5 0c0 2-2.5 2-2.5 4"/><path d="M12 16h.01"/>']
    };
    const svg=document.createElementNS(SVG_NS,'svg');
    svg.setAttribute('viewBox','0 0 24 24'); svg.setAttribute('width','18'); svg.setAttribute('height','18');
    svg.setAttribute('aria-hidden','true'); svg.setAttribute('focusable','false');
    svg.style.flex='none';
    const g=document.createElementNS(SVG_NS,'g'); g.setAttribute('fill','none');g.setAttribute('stroke','currentColor');g.setAttribute('stroke-width','1.8');g.setAttribute('stroke-linecap','round');g.setAttribute('stroke-linejoin','round');
    g.innerHTML=paths[status]?.[1] || paths.INCONCLUSIVE[1]; svg.appendChild(g); return svg;
  }

  function closePanel() {
    document.getElementById('mv-floating-card')?.remove();
    document.querySelectorAll('.mv-inline-report').forEach((node) => node.remove());
  }

  function buildReport(incident, status) {
    const meta = statusMeta[status], card = document.createElement('section');
    card.className = `mv-report-card mv-${meta.className}`;
    card.setAttribute('aria-label', 'MailVantas security report');
    const brand = document.createElement('div'); brand.className = 'mv-report-brand';
    const logo = document.createElement('span'); logo.className = 'mv-brand-shield'; logo.textContent = '✓';
    appendText(brand, 'strong', '', 'MailVantas'); brand.prepend(logo);
    const columns = document.createElement('div'); columns.className = 'mv-report-columns';
    const right = document.createElement('div'); right.className = 'mv-report-info';
    appendText(right, 'div', 'mv-report-verdict', `${meta.label.toUpperCase()} EMAIL`);
    const score = Number(incident.overall_risk_score);
    const severity = String(incident.severity || '').toUpperCase();
    const severityLabels = { LOW: 'Low', MEDIUM: 'Medium', HIGH: 'High', CRITICAL: 'Critical' };
    const scoreLabel = Number.isFinite(score)
      ? (score >= 70 ? 'Critical' : score >= 45 ? 'High' : score >= 20 ? 'Medium' : 'Low')
      : 'Unavailable';
    // Prefer the backend's canonical severity so Gmail and the API cannot
    // disagree because of independently maintained score thresholds. An
    // inconclusive LOW score is not presented as reassuring: it is unconfirmed.
    const riskLabel = status === 'INCONCLUSIVE' && (!severity || severity === 'LOW')
      ? 'Unconfirmed'
      : (severityLabels[severity] || scoreLabel);
    const risk = document.createElement('div'); risk.className = 'mv-report-risk';
    appendText(risk, 'strong', '', 'Risk Level:');
    appendText(risk, 'span', 'mv-risk-value', riskLabel);
    right.appendChild(risk);
    const evidence = Array.isArray(incident.evidence_summary) ? incident.evidence_summary : [];
    const reason = document.createElement('div'); reason.className = 'mv-report-reason';
    appendText(reason, 'strong', '', 'ⓘ  Reason:');
    appendText(reason, 'p', '', evidence.length ? evidence.slice(0, 2).join(' ') : meta.hint);
    const actions = Array.isArray(incident.recommended_actions) ? incident.recommended_actions : [];
    const first = actions[0];
    const actionText = typeof first === 'string' ? first : first?.description || first?.action || first?.title;
    const recommendation = document.createElement('div'); recommendation.className = 'mv-report-recommendation';
    appendText(recommendation, 'strong', '', '✓  Recommendation:');
    appendText(recommendation, 'p', '', actionText || (status === 'BENIGN' ? 'No malicious indicators were observed by the investigation.' : 'Be cautious. Do not click unknown links.'));
    right.append(reason, recommendation); columns.append(right); card.append(brand, columns);
    const details = document.createElement('details'); details.className = 'mv-report-evidence';
    appendText(details, 'summary', '', 'Investigation details');
    const list = document.createElement('ul');
    [['Sender', incident.sender], ['Subject', incident.subject],
      ['Risk score', Number.isFinite(score) ? `${Math.round(score)}/100` : 'Not available'],
      ['Confidence', Number.isFinite(Number(incident.confidence)) ? `${Math.round(Number(incident.confidence)*100)}%` : 'Not available'],
      ['Investigation', incident.status], ['Incident ID', incident.incident_id]].forEach(([k,v]) => appendText(list,'li','',`${k}: ${v || 'Not available'}`));
    evidence.forEach((v) => appendText(list,'li','',v));
    actions.forEach((v) => appendText(list,'li','',typeof v === 'string' ? v : v.description || v.action || v.title || 'Recommended action'));
    details.appendChild(list); card.appendChild(details); return card;
  }

  function showPanel(incident, options = {}) {
    closePanel();
    const status = STATUS.has(incident.security_status) ? incident.security_status : 'INCONCLUSIVE';
    const card = buildReport(incident, status);
    if (options.inline) {
      card.classList.add('mv-inline-report');
      const body = document.querySelector('.a3s.aiL') || document.querySelector('.a3s');
      if (body) body.prepend(card); else showFloating(card);
    } else showFloating(card);
    if (options.navigation && pendingNavigation) {
      const proceed = document.createElement('button'); proceed.type='button';
      proceed.className='mv-report-continue'; proceed.textContent='Continue to link anyway';
      proceed.addEventListener('click', () => { const target=pendingNavigation; pendingNavigation=null; closePanel(); if(target) window.location.assign(target); });
      card.appendChild(proceed);
    }
  }

  function showFloating(card) {
    const floating=document.createElement('div'); floating.id='mv-floating-card'; floating.className='mv-floating-card';
    const close=document.createElement('button'); close.type='button'; close.className='mv-floating-close'; close.textContent='×';
    close.setAttribute('aria-label','Close report'); close.addEventListener('click',()=>floating.remove());
    floating.append(close,card); document.body.appendChild(floating);
  }

  function renderOpenReport() {
    const open=document.querySelector('.adn[data-legacy-message-id], .adn[data-message-id], .h7[data-legacy-thread-id], .h7[data-thread-id]');
    if(!open) return;
    const messageId=open.getAttribute('data-legacy-message-id')||open.getAttribute('data-message-id')||'';
    const threadId=open.getAttribute('data-legacy-thread-id')||open.getAttribute('data-thread-id')||'';
    const incident=results.find(item=>messageId ? item.source_message_id===messageId : (threadId&&item.source_thread_id===threadId));
    if(!incident) return;
    const body=document.querySelector('.a3s.aiL')||document.querySelector('.a3s');
    if(!body||body.querySelector('.mv-inline-report')) return;
    const card=buildReport(incident,STATUS.has(incident.security_status)?incident.security_status:'INCONCLUSIVE');
    card.classList.add('mv-inline-report'); body.prepend(card);
  }

  function decorate() {
    document.querySelectorAll('tr.zA').forEach((row) => {
      const incident = exactResult(row);
      const existing = row.querySelector(`.${BADGE}`);
      if (!incident) { existing?.remove(); return; }
      const status = STATUS.has(incident.security_status) ? incident.security_status : 'INCONCLUSIVE';
      if (existing?.dataset.incidentId === incident.incident_id && existing.dataset.status === status) return;
      existing?.remove();
      const meta = statusMeta[status];
      const button = document.createElement('button');
      button.type = 'button';
      button.className = `${BADGE} mv-indicator mv-${meta.className}`;
      button.dataset.incidentId = incident.incident_id;
      button.dataset.status = status;
      button.title = `MailVantas: ${meta.label}. Click to view the investigation report.`;
      button.setAttribute('aria-label', `MailVantas security status: ${meta.label}. View report.`);
      button.appendChild(verdictIcon(status));
      appendText(button, 'span', 'mv-indicator-label', meta.label);
      button.addEventListener('click', (event) => {
        event.preventDefault();
        event.stopPropagation();
        showPanel(incident, { inline: true });
      });
      (row.querySelector('.bog') || row.querySelector('.y6') || row).appendChild(button);
    });
  }

  function collectUrls(value, out = new Set(), depth = 0) {
    if (depth > 6 || value == null) return out;
    if (typeof value === 'string') {
      (value.match(/https?:\/\/[^\s<>"')\]]+/gi) || []).forEach((raw) => {
        try { out.add(new URL(raw).href); } catch {}
      });
    } else if (Array.isArray(value)) value.forEach((item) => collectUrls(item, out, depth + 1));
    else if (typeof value === 'object') Object.values(value).forEach((item) => collectUrls(item, out, depth + 1));
    return out;
  }

  function incidentForUrl(href) {
    let clicked;
    try { clicked = new URL(href, location.href); } catch { return null; }
    if (!['http:', 'https:'].includes(clicked.protocol)) return null;
    return results.find((incident) => {
      const status = String(incident.security_status || '').toUpperCase();
      if (!['MALICIOUS', 'SUSPICIOUS'].includes(status)) return false;
      return [...collectUrls([incident.evidence_summary, incident.recommended_actions])].some((raw) => {
        try {
          const candidate = new URL(raw);
          return candidate.href === clicked.href ||
            (candidate.hostname === clicked.hostname && candidate.pathname === clicked.pathname);
        } catch { return false; }
      });
    }) || null;
  }

  document.addEventListener('click', (event) => {
    const anchor = event.target.closest?.('a[href]');
    if (!anchor || anchor.closest?.(`.${BADGE}`)) return;
    const incident = incidentForUrl(anchor.href);
    if (!incident) return;
    event.preventDefault();
    event.stopImmediatePropagation();
    pendingNavigation = anchor.href;
    showPanel(incident, { navigation: true });
  }, true);

  async function refresh() {
    if (refreshBusy || !location.hostname.endsWith('mail.google.com')) return;
    refreshBusy = true;
    try {
      const rows = [...document.querySelectorAll('tr.zA')];
      const ids = rows.map(rowIds);
      const threadIds = [...new Set(ids.map(x => x.threadId).filter(Boolean))];
      const messageIds = [...new Set(ids.map(x => x.messageId).filter(Boolean))];
      if (!threadIds.length && !messageIds.length) { results = []; decorate(); return; }
      const response = await chrome.runtime.sendMessage({ type: 'MAILVANTAS_GMAIL_STATUS', threadIds, messageIds });
      if (!response?.ok) throw new Error(response?.error || 'Security status unavailable');
      results = Array.isArray(response.result?.results) ? response.result.results : [];
      decorate(); renderOpenReport();
    } catch (error) {
      console.debug('[MailVantas] Gmail security status unavailable:', error.message);
    } finally {
      refreshBusy = false;
      if (refreshQueued) { refreshQueued = false; scheduleRefresh(); }
    }
  }

  function scheduleRefresh() {
    if (refreshTimer) clearTimeout(refreshTimer);
    refreshTimer = setTimeout(() => { refreshTimer = null; void refresh(); }, 350);
  }

  const observer = new MutationObserver(() => {
    if (refreshBusy) refreshQueued = true;
    else scheduleRefresh();
  });
  observer.observe(document.documentElement, { childList: true, subtree: true });
  refresh();
  setInterval(refresh, 15000);
})();
