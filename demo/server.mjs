// The demo, run locally: `pnpm demo`, then open http://localhost:4174. Dev only, not part of the
// package. It serves the same page and the same send route as the live demo on Vercel.
import { readFile } from 'node:fs/promises';
import { createServer } from 'node:http';

import send from '../api/send.js';

const PORT = 4174;
const HOST = '127.0.0.1';

const files = {
  '/': ['index.html', 'text/html; charset=utf-8'],
  '/sw.js': ['sw.js', 'text/javascript; charset=utf-8'],
  '/tiny-web-push.js': ['../dist/index.js', 'text/javascript; charset=utf-8'],
  '/icon.svg': ['icon.svg', 'image/svg+xml'],
  '/icon-192.png': ['icon-192.png', 'image/png'],
  '/apple-touch-icon.png': ['apple-touch-icon.png', 'image/png'],
  '/badge-96.png': ['badge-96.png', 'image/png'],
};

async function readBody(req, limit = 8192) {
  let body = '';
  for await (const chunk of req) {
    body += chunk;
    if (body.length > limit) break;
  }
  return body;
}

const server = createServer(async (req, res) => {
  try {
    const path = new URL(req.url ?? '/', 'http://localhost').pathname;
    if (path === '/api/send') {
      const request = new Request(`http://localhost${path}`, {
        method: req.method,
        headers: { 'Content-Type': 'application/json' },
        body: req.method === 'POST' ? await readBody(req) : undefined,
      });
      const response = await send(request);
      res.writeHead(response.status, { 'Content-Type': 'application/json' });
      const body = await response.text();
      console.log(`send: ${body}`);
      return res.end(body);
    }
    const file = req.method === 'GET' ? files[path] : undefined;
    if (!file) {
      res.writeHead(404, { 'Content-Type': 'text/plain' });
      return res.end('Not found');
    }
    res.writeHead(200, { 'Content-Type': file[1], 'Cache-Control': 'no-store' });
    res.end(await readFile(new URL(file[0], import.meta.url)));
  } catch (error) {
    console.error(error);
    if (!res.headersSent) res.writeHead(500, { 'Content-Type': 'text/plain' });
    res.end('The demo server hit an error. See the terminal.');
  }
});

server.listen(PORT, HOST, () => {
  console.log(`tiny-web-push demo: http://localhost:${PORT}  (Ctrl+C to stop)`);
});
