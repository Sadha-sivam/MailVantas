const DEFAULT_API = 'http://127.0.0.1:8000';

async function settings() {
  const saved = await chrome.storage.local.get(['apiBase', 'token']);
  return { apiBase: (saved.apiBase || DEFAULT_API).replace(/\/$/, ''), token: saved.token || '' };
}

async function api(path, options = {}) {
  const config = await settings();
  if (!config.token) throw new Error('Add your MailVantas bearer token in extension settings.');
  const response = await fetch(config.apiBase + path, {
    ...options,
    headers: { Authorization: `Bearer ${config.token}`, ...(options.body ? { 'Content-Type': 'application/json' } : {}), ...(options.headers || {}) }
  });
  const body = await response.json().catch(() => ({}));
  if (!response.ok) throw new Error(body.detail || `MailVantas API returned ${response.status}`);
  return body;
}

// Gmail mailbox synchronization is owned by the backend reconciliation worker.
// The extension only reads connection/investigation state; it never starts a
// mailbox-wide sync and therefore cannot race the backend scheduler.
async function mailboxStatus() {
  return api('/api/v1/mailboxes/gmail');
}

chrome.runtime.onMessage.addListener((message, _sender, sendResponse) => {
  (async () => {
    try {
      if (message?.type === 'MAILVANTAS_SYNC') sendResponse({ ok: true, result: await mailboxStatus() });
      else if (message?.type === 'MAILVANTAS_INCIDENTS') sendResponse({ ok: true, result: await api('/api/v1/incidents?limit=100') });
      else if (message?.type === 'MAILVANTAS_GMAIL_STATUS') {
        const params = new URLSearchParams();
        for (const id of (message.threadIds || []).slice(0, 100)) params.append('thread_id', String(id));
        for (const id of (message.messageIds || []).slice(0, 100)) params.append('message_id', String(id));
        sendResponse({ ok: true, result: await api('/api/v1/gmail/security-status?' + params.toString()) });
      }
      else if (message?.type === 'MAILVANTAS_TEST') sendResponse({ ok: true, result: await mailboxStatus() });
      else if (message?.type === 'MAILVANTAS_START_PROTECTION') {
        sendResponse({ ok: true, result: await mailboxStatus(), message: 'Mailbox monitoring is managed by the MailVantas backend.' });
      }
    } catch (error) { sendResponse({ ok: false, error: error.message || 'MailVantas request failed' }); }
  })();
  return true;
});
