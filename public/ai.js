// Asks the site's own server for the AI's write-up.
import { cleanReport } from './ai-shared.js';

export const AI_NOTE = 'Only times and counts go to the AI model, which runs on Cloudflare. Names and addresses are swapped for labels like USER1 first.';

export async function askAI(evidence) {
  const response = await fetch('/api/report', {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(evidence),
  });
  if (response.status === 422) throw new Error('made-up detail');
  if (!response.ok) throw new Error('unavailable');
  return cleanReport(await response.json(), evidence);
}
