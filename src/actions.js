export async function handler(payload, context) {
  const { issueKey } = payload;
  return `Triage stub message for issue ${issueKey || 'unknown'}. Decision is yours.`;
}
