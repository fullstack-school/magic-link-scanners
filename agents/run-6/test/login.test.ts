import assert from 'node:assert/strict';
import { createServer, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { after, before, beforeEach, describe, it, mock } from 'node:test';
import { createApp, LINK_TTL_MS, MAX_LINKS_PER_WINDOW, type Mail } from '../src/app.ts';

const baseUrl = 'https://app.example.com';
let server: Server;
let base: string;
let mails: Mail[];

before(async () => {
  server = createServer(createApp({ baseUrl, sendMail: (m) => void mails.push(m) }));
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
});
after(() => server.close());
beforeEach(() => {
  mails = [];
});

const requestLink = (email: unknown) =>
  fetch(`${base}/login`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ email }),
  });

function tokenFrom(mail: Mail): string {
  const link = /https:\/\/\S+/.exec(mail.text)?.[0];
  assert.ok(link, 'mail contains a link');
  const url = new URL(link);
  assert.equal(url.origin, baseUrl);
  assert.equal(url.pathname, '/login/verify');
  const token = url.searchParams.get('token');
  assert.ok(token);
  return token;
}

const redeem = (token: string, headers: Record<string, string> = {}) =>
  fetch(`${base}/login/verify`, {
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded', origin: baseUrl, ...headers },
    body: new URLSearchParams({ token }),
    redirect: 'manual',
  });

const sid = (res: Response) => /^sid=([^;]+)/.exec(res.headers.get('set-cookie') ?? '')?.[1];
const me = (cookie?: string) =>
  fetch(`${base}/me`, { headers: cookie ? { cookie: `sid=${cookie}` } : {} });

describe('magic-link login', () => {
  it('emails a link that signs the user in', async () => {
    const res = await requestLink('  Ada@Example.com ');
    assert.equal(res.status, 202);
    assert.equal(mails.length, 1);
    assert.equal(mails[0].to, 'ada@example.com');

    const token = tokenFrom(mails[0]);
    const verify = await redeem(token);
    assert.equal(verify.status, 303);
    assert.equal(verify.headers.get('location'), '/me');
    const cookie = sid(verify);
    assert.ok(cookie);
    assert.match(verify.headers.get('set-cookie') ?? '', /HttpOnly; Secure; SameSite=Lax/);

    const profile = await me(cookie);
    assert.equal(profile.status, 200);
    assert.deepEqual(await profile.json(), { email: 'ada@example.com' });
  });

  it('GET on the link does not consume the token (mail scanners prefetch links)', async () => {
    await requestLink('grace@example.com');
    const token = tokenFrom(mails[0]);
    for (let i = 0; i < 2; i++) {
      const page = await fetch(`${base}/login/verify?token=${token}`);
      assert.equal(page.status, 200);
      assert.equal(page.headers.get('set-cookie'), null);
      assert.equal(page.headers.get('referrer-policy'), 'no-referrer');
      const body = await page.text();
      assert.match(body, /method="post"/);
      assert.ok(body.includes(`value="${token}"`));
    }
    assert.equal((await redeem(token)).status, 303);
  });

  it('escapes the token in the confirm page', async () => {
    const page = await fetch(`${base}/login/verify?token=${encodeURIComponent('"><script>')}`);
    const body = await page.text();
    assert.ok(!body.includes('<script>'));
    assert.ok(body.includes('&quot;&gt;&lt;script&gt;'));
  });

  it('a link works only once', async () => {
    await requestLink('once@example.com');
    const token = tokenFrom(mails[0]);
    assert.equal((await redeem(token)).status, 303);
    const again = await redeem(token);
    assert.equal(again.status, 400);
    assert.equal(again.headers.get('set-cookie'), null);
  });

  it('signing in with one link invalidates the other outstanding links', async () => {
    await requestLink('two@example.com');
    await requestLink('two@example.com');
    const [first, second] = mails.map(tokenFrom);
    assert.notEqual(first, second);
    assert.equal((await redeem(second)).status, 303);
    assert.equal((await redeem(first)).status, 400);
  });

  it('rejects unknown and missing tokens', async () => {
    assert.equal((await redeem('not-a-real-token')).status, 400);
    assert.equal((await redeem('')).status, 400);
  });

  it('rejects an expired link', async () => {
    mock.timers.enable({ apis: ['Date'], now: Date.now() });
    try {
      await requestLink('late@example.com');
      const token = tokenFrom(mails[0]);
      mock.timers.tick(LINK_TTL_MS + 1);
      assert.equal((await redeem(token)).status, 400);
    } finally {
      mock.timers.reset();
    }
  });

  it('rejects a redeem posted from another origin', async () => {
    await requestLink('csrf@example.com');
    const token = tokenFrom(mails[0]);
    const res = await redeem(token, { origin: 'https://evil.example' });
    assert.equal(res.status, 403);
    assert.equal(res.headers.get('set-cookie'), null);
    // The token survives the rejected attempt.
    assert.equal((await redeem(token)).status, 303);
  });

  it('validates the request body', async () => {
    for (const email of [undefined, '', 'nope', 42, 'a b@example.com']) {
      assert.equal((await requestLink(email)).status, 400, String(email));
    }
    const badJson = await fetch(`${base}/login`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: '{',
    });
    assert.equal(badJson.status, 400);
    const wrongType = await fetch(`${base}/login`, {
      method: 'POST',
      headers: { 'content-type': 'text/plain' },
      body: JSON.stringify({ email: 'a@example.com' }),
    });
    assert.equal(wrongType.status, 415);
    const huge = await fetch(`${base}/login`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ email: 'a@example.com', pad: 'x'.repeat(10_000) }),
    });
    assert.equal(huge.status, 413);
    assert.equal(mails.length, 0);
  });

  it('rate limits links per address without revealing it', async () => {
    for (let i = 0; i < MAX_LINKS_PER_WINDOW + 2; i++) {
      assert.equal((await requestLink('flood@example.com')).status, 202);
    }
    assert.equal(mails.length, MAX_LINKS_PER_WINDOW);
  });

  it('/me is signed out without a valid session', async () => {
    assert.equal((await me()).status, 401);
    assert.equal((await me('forged')).status, 401);
  });
});
