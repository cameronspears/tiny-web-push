# Changelog

All notable changes to this package are listed here. It follows [semantic versioning](https://semver.org).

## 0.1.2

- Simultaneous sends to the same push service share one signature when they use the same VAPID credentials. Each message still gets its own encryption.
- Each send keeps the destination, keys and message it started with, even if you reuse the subscription.
- An invalid topic, lifetime or urgency returns `invalid` before the library sends a request.

## 0.1.1

- Fix: sending failed on Vercel Edge and Cloudflare Workers, which reject `redirect: 'error'`. It now uses `redirect: 'manual'`, so it still never follows a redirect, and a redirect counts as `failed`.
- A live demo at https://tiny-web-push.vercel.app, sending from a Vercel Edge function.

## 0.1.0

First release.

- Runs anywhere with `fetch` and Web Crypto: Node 20 or later, Deno, Bun, Cloudflare Workers and Vercel Edge. The library imports nothing from Node.
- `sendWebPush` encrypts and sends one push message, and returns a plain result (`sent`, `gone`, `throttled`, `auth`, `invalid` or `failed`) instead of throwing.
- `encryptWebPushPayload` (RFC 8291, `aes128gcm`), checked against the RFC's own test data.
- `vapidAuthorization` (RFC 8292), with tokens reused for an hour per push service.
- `generateVapidKeys`, `classifyPushStatus` and `isKnownPushService`.
- `encryptWebPushPayload`, `vapidAuthorization` and `generateVapidKeys` return promises, since Web Crypto is async.
- Sends only to known browser push services over https by default.
- `tiny-web-push keys` prints a new VAPID key pair. The CLI needs Node 20 or later.
- No runtime dependencies.
