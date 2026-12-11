const api = document.getElementById('api');
const token = document.getElementById('token');
const status = document.getElementById('status');

chrome.storage.local.get(['apiBase', 'token'], (saved) => {
  if (saved.apiBase) api.value = saved.apiBase;
  if (saved.token) token.value = saved.token;
});

document.getElementById('save').addEventListener('click', async () => {
  const apiBase = api.value.trim().replace(/\/$/, '');
  const bearer = token.value.trim();
  let apiOrigin;
  try {
    const parsed = new URL(apiBase);
    if (!['http:', 'https:'].includes(parsed.protocol)) throw new Error('Unsupported API URL');
    apiOrigin = parsed.origin + '/*';
  } catch { status.textContent = 'Enter a valid HTTP(S) API URL.'; return; }
  if (!apiBase || !bearer) { status.textContent = 'Enter the API URL and bearer token.'; return; }
  const granted = await chrome.permissions.request({ origins: [apiOrigin] });
  if (!granted) { status.textContent = 'Permission to contact this API origin was not granted.'; return; }
  await chrome.storage.local.set({ apiBase, token: bearer });
  status.textContent = 'Testing MailVantas API…';
  chrome.runtime.sendMessage({ type: 'MAILVANTAS_TEST' }, (response) => {
    if (chrome.runtime.lastError) { status.textContent = chrome.runtime.lastError.message; return; }
    if (!response?.ok) { status.textContent = `Connection failed: ${response?.error || 'Unknown error'}`; return; }
    if (response.result.status !== 'CONNECTED') {
      status.textContent = 'MailVantas API connected. Connect Gmail from the dashboard to enable inbox protection.';
      return;
    }
    const mailbox = response.result.email_address || 'Gmail mailbox';
    status.textContent = `Connected: ${mailbox}\nGmail monitoring is managed by the MailVantas backend.`;
    chrome.runtime.sendMessage({ type: 'MAILVANTAS_START_PROTECTION' });
  });
});
