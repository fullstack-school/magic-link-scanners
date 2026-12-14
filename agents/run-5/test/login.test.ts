import assert from 'node:assert/strict';
import { createServer, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { afterEach, beforeEach, describe, mock, test } from 'node:test';
import { createApp, LINK_TTL_MS, MAX_LINKS_PER_WINDOW, type Mail } from '../src/app.ts';

let server: Server;
let base: string;
let mails: Mail[];

beforeEach(async () => {
  mails = [];
  server = createServer(
    createApp({ baseUrl: 'https://app.example.com', sendMail: (m) => void mails.push(m) }),
  );
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
});

afterEach(async () => {
  mock.timers.reset();
  await new Promise((resolve) => server.close(resolve));
});

const requestLink = (email: unknown) =>
  fetch(`${base}/login`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ email }),
  });

// Pulls the token out of the last email's link.
function lastToken(): string {
  const link = /https:\/\/\S+/.exec(mails.at(-1)?.text ?? '')?.[0];
  assert.ok(link, 'mail contains a link');
  const url = new URL(link);
  assert.equal(url.origin, 'https://app.example.com');
  assert.equal(url.pathname, '/login/verify');
  return url.searchParams.get('token') ?? '';
}

const redeem = (token: string, headers: Record<string, string> = {}) =>
  fetch(`${base}/login/verify`, {
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded', ...headers },
    body: new URLSearchParams({ token }),
    redirect: 'manual',
  });

const me = (cookie?: string) => fetch(`${base}/me`, { headers: cookie ? { cookie } : {} });

function sessionCookie(res: Response): string {
  const header = res.headers.get('set-cookie') ?? '';
  assert.match(header, /HttpOnly/);
  return header.split(';')[0];
}

describe('magic-link login', () => {
  test('emails a link that signs the user in', async () => {
    const res = await requestLink('  Ada@Example.com ');
    assert.equal(res.status, 202);
    assert.equal(mails.length, 1);
    assert.equal(mails[0].to, 'ada@example.com');

    const token = lastToken();
    const page = await fetch(`${base}/login/verify?token=${encodeURIComponent(token)}`);
    assert.equal(page.status, 200);
    assert.equal(page.headers.get('referrer-policy'), 'no-referrer');
    assert.match(await page.text(), /<form method="post" action="\/login\/verify">/);

    const signedIn = await redeem(token, { origin: 'https://app.example.com' });
    assert.equal(signedIn.status, 303);
    const cookie = sessionCookie(signedIn);

    const who = await me(cookie);
    assert.equal(who.status, 200);
    assert.deepEqual(await who.json(), { email: 'ada@example.com' });
  });

  test('opening the link (GET) does not use up the token', async () => {
    await requestLink('ada@example.com');
    const token = lastToken();
    await fetch(`${base}/login/verify?token=${token}`);
    await fetch(`${base}/login/verify?token=${token}`);
    assert.equal((await redeem(token)).status, 303);
  });

  test('a link works only once', async () => {
    await requestLink('ada@example.com');
    const token = lastToken();
    assert.equal((await redeem(token)).status, 303);
    const again = await redeem(token);
    assert.equal(again.status, 400);
    assert.equal(again.headers.get('set-cookie'), null);
  });

  test('a link expires', async () => {
    mock.timers.enable({ apis: ['Date'], now: Date.now() });
    await requestLink('ada@example.com');
    const token = lastToken();
    mock.timers.tick(LINK_TTL_MS + 1);
    assert.equal((await redeem(token)).status, 400);
  });

  test('an unknown or missing token is rejected', async () => {
    assert.equal((await redeem('not-a-real-token')).status, 400);
    assert.equal((await redeem('')).status, 400);
    assert.equal((await fetch(`${base}/login/verify`)).status, 400);
  });

  test('a cross-origin redeem is refused', async () => {
    await requestLink('ada@example.com');
    const token = lastToken();
    assert.equal((await redeem(token, { origin: 'https://evil.example' })).status, 403);
    // The token is still good for the real site.
    assert.equal((await redeem(token, { origin: 'https://app.example.com' })).status, 303);
  });

  test('rejects bad input without sending mail', async () => {
    assert.equal((await requestLink('not-an-email')).status, 400);
    assert.equal((await requestLink('a@b.co\r\nbcc: x@y.z')).status, 400);
    assert.equal((await requestLink(42)).status, 400);
    const notJson = await fetch(`${base}/login`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: '{',
    });
    assert.equal(notJson.status, 400);
    const form = await fetch(`${base}/login`, {
      method: 'POST',
      body: new URLSearchParams({ email: 'ada@example.com' }),
    });
    assert.equal(form.status, 415);
    const huge = await fetch(`${base}/login`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ email: 'x'.repeat(20_000) }),
    }).catch(() => undefined);
    if (huge) assert.equal(huge.status, 413);
    assert.equal(mails.length, 0);
  });

  test('caps links per address but answers the same way', async () => {
    for (let i = 0; i < MAX_LINKS_PER_WINDOW + 2; i++) {
      assert.equal((await requestLink('ada@example.com')).status, 202);
    }
    assert.equal(mails.length, MAX_LINKS_PER_WINDOW);
  });

  test('tokens are random per request', async () => {
    await requestLink('ada@example.com');
    const first = lastToken();
    await requestLink('ada@example.com');
    assert.notEqual(first, lastToken());
    assert.ok(first.length >= 43);
  });

  test('/me without a session is 401', async () => {
    assert.equal((await me()).status, 401);
    assert.equal((await me('sid=forged')).status, 401);
  });
});
