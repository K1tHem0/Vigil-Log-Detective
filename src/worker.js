// Runs on Cloudflare. The files in /public are served automatically, so this
// only has to handle POST /api/report.
import { INSTRUCTIONS, SCHEMA, cleanEvidence, cleanReport } from '../public/ai-shared.js';

const MODEL = '@cf/meta/llama-3.3-70b-instruct-fp8-fast';
const reply = (body, status = 200) => Response.json(body, { status, headers: { 'cache-control': 'no-store' } });

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (url.pathname !== '/api/report') return new Response('Not found', { status: 404 });
    if (request.method !== 'POST') return reply({ error: 'Use POST.' }, 405);

    // Only accept calls from this site's own page.
    const origin = request.headers.get('origin');
    if (origin && origin !== url.origin) return reply({ error: 'Not allowed.' }, 403);

    const raw = await request.text();
    if (raw.length > 10000) return reply({ error: 'Too long.' }, 413);
    let evidence = null;
    try { evidence = cleanEvidence(JSON.parse(raw)); } catch { /* handled below */ }
    if (!evidence) return reply({ error: 'No evidence to write about.' }, 400);

    // Two tries, because the fact check sometimes catches the first one out.
    let problem = '';
    for (let attempt = 0; attempt < 2; attempt++) {
      try {
        const result = await env.AI.run(MODEL, {
          messages: [
            { role: 'system', content: INSTRUCTIONS },
            { role: 'user', content: JSON.stringify(evidence) },
          ],
          response_format: { type: 'json_schema', json_schema: SCHEMA },
          max_tokens: 500,
          temperature: 0.2,
        });
        return reply(cleanReport(result.response, evidence));
      } catch (error) {
        problem = String(error?.message);
        console.error('Report failed:', problem);
        if (!problem.startsWith('made-up')) break;
      }
    }
    return problem.startsWith('made-up') ? reply({ error: 'It failed the fact check.' }, 422) : reply({ error: 'The AI isn’t available.' }, 502);
  },
};
