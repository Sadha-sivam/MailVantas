const TOOL_DESCRIPTIONS: Record<string, string> = {
  threatintelfeeds: 'Queried configured threat-intelligence feeds for the observed URL or domain.',
  threat_intel_lookup: 'Queried configured threat-intelligence sources for the observed indicator.',
  urlsandboxrunner: 'Used the static URL inspection runner to record the response and redirect behaviour; this is not full browser detonation.',
  url_sandbox_detonation: 'Ran the configured URL sandbox check. Review its recorded result before interpreting the outcome.',
  dns_spf_dmarc_recon: 'Checked available DNS and sender-authentication records for the domain.',
  query_sender_history: 'Compared this sender with earlier messages investigated and retained by MailVantas.',
  unicodeanalyzer: 'Inspected email text for unusual Unicode characters and possible lookalike obfuscation.',
  mimeparser: 'Parsed the email structure, headers, and MIME parts.',
  attachmentanalyzer: 'Inspected recorded attachment metadata and static indicators.',
};

export function describeToolName(name: string): string {
  const key = name.trim().replace(/\s+/g, '').toLowerCase();
  return TOOL_DESCRIPTIONS[key] || TOOL_DESCRIPTIONS[name.trim().toLowerCase()] || name;
}

export function describeAnalysisStep(step: string): string {
  const trimmed = step.trim();
  if (/^tool:\s*/i.test(trimmed)) {
    const toolName = trimmed.replace(/^tool:\s*/i, '');
    return describeToolName(toolName);
  }
  const lower = trimmed.toLowerCase();
  if (lower.includes('mime') || lower.includes('authentication-results')) return 'Parsed the message structure, headers, and available sender-authentication results.';
  if (lower.includes('links') || lower.includes('uri schemes')) return 'Inspected links, URL formats, and URI schemes found in the email.';
  if (lower.includes('unicode')) return 'Checked email text for unusual Unicode characters and obfuscation.';
  return trimmed;
}
