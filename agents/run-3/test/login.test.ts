import assert from 'node:assert/strict';
import { createServer, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { afterEach, beforeEach, describe, it, mock } from 'node:test';
import { createApp, type Mail } from '../src/app.ts';

let server: Server;
let base: string;
let mails: Mail[];
let failMail: boolean;

beforeEach(async () => {
  mails = [];
  failMail = false;
  server = createServer();
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  server.on(
    'request',
    createApp({
      baseUrl: base,
      sendMail: (mail) => {
        if (failMail) throw new Error('provider down');
        mails.push(mail);
      },
    }),
  );
});

afterEach(async () => {
  mock.timers.reset();
  await new Promise<void>((resolve) => server.close(() => resolve()));
});

function requestLink(email: unknown, headers: Record<string, string> = {}) {
  return fetch(`${base}/login`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', origin: base, ...headers },
    body: JSON.stringify({ email }),
  });
}

function lastLink(): URL {
  const mail = mails.at(-1);
  assert.ok(mail, 'no mail was sent');
  const href = /https?:\/\/\S+/.exec(mail.text)?.[0];
  assert.ok(href, 'mail has no link');
  return new URL(href);
}

function redeem(token: string, headers: Record<string, string> = {}) {
  return fetch(`${base}/login/verify`, {
    method: 'POST',
    redirect: 'manual',
    headers: { 'content-type': 'application/x-www-form-urlencoded', origin: base, ...headers },
    body: new URLSearchParams({ token }),
  });
}

function me(cookie?: string) {
  return fetch(`${base}/me`, { headers: cookie ? { cookie } : {} });
}

function sessionCookie(res: Response): string {
  const header = res.headers.get('set-cookie');
  assert.ok(header, 'no session cookie');
  return header.split(';')[0];
}

async function signIn(email: string): Promise<Response> {
  assert.equal((await requestLink(email)).status, 202);
  return redeem(lastLink().searchParams.get('token') ?? '');
}

describe('magic-link login', () => {
  it('emails a link that signs the user in once', async () => {
    const res = await requestLink('  Ada@Example.com ');
    assert.equal(res.status, 202);
    assert.equal(mails.length, 1);
    assert.equal(mails[0].to, 'ada@example.com');

    const link = lastLink();
    assert.equal(link.origin, base);
    assert.equal(link.pathname, '/login/verify');

    const redeemed = await redeem(link.searchParams.get('token') ?? '');
    assert.equal(redeemed.status, 303);
    assert.equal(redeemed.headers.get('location'), '/');
    const setCookie = redeemed.headers.get('set-cookie') ?? '';
    for (const attr of ['HttpOnly', 'Secure', 'SameSite=Lax'])
      assert.match(setCookie, new RegExp(attr));

    const who = await me(sessionCookie(redeemed));
    assert.equal(who.status, 200);
    assert.deepEqual(await who.json(), { email: 'ada@example.com' });
  });

  it('opening the link with GET shows a confirmation and does not spend the token', async () => {
    await requestLink('ada@example.com');
    const link = lastLink();
    const page = await fetch(link);
    assert.equal(page.status, 200);
    assert.equal(page.headers.get('set-cookie'), null);
    assert.equal(page.headers.get('referrer-policy'), 'no-referrer');
    assert.equal(page.headers.get('cache-control'), 'no-store');
    const html = await page.text();
    assert.match(html, /<form method="post" action="\/login\/verify">/);
    // A second GET (a mail scanner, then the user) still works, and so does the redemption.
    assert.equal((await fetch(link)).status, 200);
    assert.equal((await redeem(link.searchParams.get('token') ?? '')).status, 303);
  });

  it('a token works only once', async () => {
    await requestLink('ada@example.com');
    const token = lastLink().searchParams.get('token') ?? '';
    assert.equal((await redeem(token)).status, 303);
    const again = await redeem(token);
    assert.equal(again.status, 400);
    assert.equal(again.headers.get('set-cookie'), null);
  });

  it('concurrent redemptions of one token start only one session', async () => {
    await requestLink('ada@example.com');
    const token = lastLink().searchParams.get('token') ?? '';
    const results = await Promise.all([redeem(token), redeem(token), redeem(token)]);
    assert.deepEqual(results.map((r) => r.status).sort(), [303, 400, 400]);
  });

  it('a token expires after 15 minutes', async () => {
    mock.timers.enable({ apis: ['Date'], now: Date.now() });
    await requestLink('ada@example.com');
    const token = lastLink().searchParams.get('token') ?? '';
    mock.timers.tick(15 * 60 * 1000 + 1);
    assert.equal((await redeem(token)).status, 400);
  });

  it('redeeming one link retires the other outstanding links for that address', async () => {
    await requestLink('ada@example.com');
    const first = lastLink().searchParams.get('token') ?? '';
    await requestLink('ada@example.com');
    const second = lastLink().searchParams.get('token') ?? '';
    assert.notEqual(first, second);
    assert.equal((await redeem(second)).status, 303);
    assert.equal((await redeem(first)).status, 400);
  });

  it('rejects unknown and malformed tokens', async () => {
    assert.equal((await redeem('x'.repeat(43))).status, 400);
    assert.equal((await redeem('not a token')).status, 400);
    assert.equal((await redeem('')).status, 400);
    assert.equal((await fetch(`${base}/login/verify?token=%3Cscript%3E`)).status, 400);
  });

  it('redeems with a JSON body too', async () => {
    await requestLink('ada@example.com');
    const res = await fetch(`${base}/login/verify`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', origin: base },
      body: JSON.stringify({ token: lastLink().searchParams.get('token') }),
    });
    assert.equal(res.status, 200);
    assert.deepEqual(await res.json(), { email: 'ada@example.com' });
    assert.equal((await me(sessionCookie(res))).status, 200);
  });

  it('refuses cross-origin requests', async () => {
    const evil = { origin: 'https://evil.example' };
    assert.equal((await requestLink('ada@example.com', evil)).status, 403);
    assert.equal(mails.length, 0);

    await requestLink('ada@example.com');
    const token = lastLink().searchParams.get('token') ?? '';
    assert.equal((await redeem(token, evil)).status, 403);
    // The refused attempt did not spend the token.
    assert.equal((await redeem(token)).status, 303);
  });

  it('POST /login requires JSON, so a plain HTML form cannot trigger it', async () => {
    const res = await fetch(`${base}/login`, {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: 'email=ada@example.com',
    });
    assert.equal(res.status, 415);
    assert.equal(mails.length, 0);
  });

  it('validates the email and the body', async () => {
    for (const bad of [
      '',
      'nope',
      'a@b',
      'a b@example.com',
      'a@example.com\r\nBcc: x@y.z',
      42,
      null,
    ]) {
      assert.equal((await requestLink(bad)).status, 400, String(bad));
    }
    assert.equal((await requestLink(`${'a'.repeat(250)}@example.com`)).status, 400);
    const badJson = await fetch(`${base}/login`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: '{',
    });
    assert.equal(badJson.status, 400);
    const huge = await fetch(`${base}/login`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ email: 'a@example.com', pad: 'x'.repeat(10_000) }),
    }).catch(() => undefined);
    if (huge) assert.equal(huge.status, 413);
    assert.equal(mails.length, 0);
  });

  it('rate limits links per address', async () => {
    for (let i = 0; i < 3; i++) assert.equal((await requestLink('ada@example.com')).status, 202);
    const limited = await requestLink('ADA@example.com');
    assert.equal(limited.status, 429);
    assert.ok(limited.headers.get('retry-after'));
    assert.equal(mails.length, 3);
    // Other addresses are unaffected.
    assert.equal((await requestLink('bob@example.com')).status, 202);
  });

  it('reports a mail failure as 503', async () => {
    failMail = true;
    assert.equal((await requestLink('ada@example.com')).status, 503);
  });

  it('sessions expire after 30 days', async () => {
    mock.timers.enable({ apis: ['Date'], now: Date.now() });
    const cookie = sessionCookie(await signIn('ada@example.com'));
    assert.equal((await me(cookie)).status, 200);
    mock.timers.tick(30 * 24 * 60 * 60 * 1000 + 1);
    assert.equal((await me(cookie)).status, 401);
  });

  it('GET /me without a session is 401', async () => {
    assert.equal((await me()).status, 401);
    assert.equal((await me('sid=forged')).status, 401);
  });
});
