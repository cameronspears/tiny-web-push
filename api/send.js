// The live demo's one server route, on Vercel Edge. `demo/server.mjs` runs this same file locally.
// The browser makes a throwaway VAPID key pair and sends it here with its subscription. This route
// only ever sends one fixed message, so it can't be used to send anything else.
import { sendWebPush } from '../dist/index.js';

export const config = { runtime: 'edge' };

const MESSAGE = JSON.stringify({
  title: 'Hello from tiny-web-push',
  body: 'A server encrypted this. Only your browser could read it.',
});

// A basic limit: 5 sends per visitor per 10 minutes, and 100 a minute in all. Edge instances
// don't share memory, so each one counts on its own. That's enough for a demo.
const PER_VISITOR = 5;
const VISITOR_WINDOW_MS = 10 * 60_000;
const IN_ALL = 100;
const recent = new Map();
let minute = { start: 0, count: 0 };

function allowed(visitor, now) {
  if (now - minute.start > 60_000) minute = { start: now, count: 0 };
  if (minute.count >= IN_ALL) return false;
  const times = (recent.get(visitor) ?? []).filter((t) => now - t < VISITOR_WINDOW_MS);
  if (times.length >= PER_VISITOR) return false;
  times.push(now);
  recent.set(visitor, times);
  if (recent.size > 10_000) recent.clear();
  minute.count++;
  return true;
}

export default async function handler(request) {
  if (request.method !== 'POST') return Response.json({ error: 'Use POST.' }, { status: 405 });

  const visitor = request.headers.get('x-forwarded-for')?.split(',')[0]?.trim() || 'local';
  if (!allowed(visitor, Date.now())) {
    return Response.json({ error: 'That is a lot of notifications. Try again in a few minutes.' }, { status: 429 });
  }

  let subscription, keys;
  try {
    const text = await request.text();
    if (text.length > 4096) throw new Error('Too large');
    ({ subscription, keys } = JSON.parse(text));
  } catch {
    return Response.json({ error: 'Send { subscription, keys } as JSON.' }, { status: 400 });
  }

  // A wrapped fetch shows how big the encrypted body was. It's also how you'd add a proxy.
  let bytes = null;
  const started = Date.now();
  try {
    const outcome = await sendWebPush(subscription, MESSAGE, {
      vapid: {
        publicKey: String(keys?.publicKey),
        privateKey: String(keys?.privateKey),
        subject: 'https://github.com/cameronspears/tiny-web-push',
      },
      ttl: 60,
      urgency: 'high',
      fetch: (url, init) => {
        bytes = init.body.byteLength;
        return fetch(url, init);
      },
    });
    return Response.json({ ...outcome, bytes, ms: Date.now() - started });
  } catch {
    // sendWebPush only throws on bad VAPID keys.
    return Response.json({ error: 'Those VAPID keys are not valid.' }, { status: 400 });
  }
}
