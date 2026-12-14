import assert from 'node:assert/strict';
import { once } from 'node:events';
import { createServer, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { afterEach, beforeEach, describe, it, mock } from 'node:test';
import { createApp, LOGIN_TOKEN_TTL_MS, MAX_PENDING_LOGINS, type Mail } from '../src/app.ts';

const BASE_URL = 'https://app.example.com';

describe('magic-link login', () => {
  let server: Server;
  let origin: string;
  let mails: Mail[];

  beforeEach(async () => {
    mails = [];
    server = createServer(
      createApp({ baseUrl: BASE_URL, sendMail: (mail) => void mails.push(mail) }),
    );
    server.listen(0, '127.0.0.1');
    await once(server, 'listening');
    origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  });

  afterEach(() => {
    mock.timers.reset();
    server.close();
  });

  const requestLink = (body: unknown, contentType = 'application/json') =>
    fetch(`${origin}/login`, {
      method: 'POST',
      headers: { 'content-type': contentType },
      body: typeof body === 'string' ? body : JSON.stringify(body),
    });

  function linkFrom(mail: Mail): URL {
    const href = /https:\/\/\S+/.exec(mail.text)?.[0];
    assert.ok(href, 'mail contains a link');
    return new URL(href);
  }

  const redeem = (token: string, headers: Record<string, string> = {}) =>
    fetch(`${origin}/login/verify`, {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded', ...headers },
      body: new URLSearchParams({ token }),
      redirect: 'manual',
    });

  const me = (setCookie: string | null) =>
    fetch(`${origin}/me`, { headers: { cookie: (setCookie ?? '').split(';')[0] } });

  async function emailedToken(email = 'ada@example.com'): Promise<string> {
    const res = await requestLink({ email });
    assert.equal(res.status, 202);
    const token = linkFrom(mails.at(-1) as Mail).searchParams.get('token');
    assert.ok(token);
    return token;
  }

  it('emails a link on the public origin and signs the user in when redeemed', async () => {
    const res = await requestLink({ email: '  Ada@Example.com ' });
    assert.equal(res.status, 202);
    assert.equal(mails.length, 1);
    assert.equal(mails[0]?.to, 'ada@example.com');
    const link = linkFrom(mails[0] as Mail);
    assert.equal(link.origin, BASE_URL);
    assert.equal(link.pathname, '/login/verify');

    // Opening the link shows a confirm form; it doesn't sign in or use up the token.
    const pageRes = await fetch(`${origin}${link.pathname}${link.search}`);
    assert.equal(pageRes.status, 200);
    assert.equal(pageRes.headers.get('set-cookie'), null);
    assert.equal(pageRes.headers.get('referrer-policy'), 'no-referrer');
    const html = await pageRes.text();
    assert.match(html, /<form method="post" action="\/login\/verify">/);

    const token = link.searchParams.get('token') as string;
    const verified = await redeem(token, { origin: BASE_URL, 'sec-fetch-site': 'same-origin' });
    assert.equal(verified.status, 303);
    assert.equal(verified.headers.get('location'), '/');
    const cookie = verified.headers.get('set-cookie');
    assert.match(cookie ?? '', /^sid=[^;]+;.*HttpOnly/);

    const session = await me(cookie);
    assert.equal(session.status, 200);
    assert.deepEqual(await session.json(), { email: 'ada@example.com' });
  });

  it('accepts a link only once', async () => {
    const token = await emailedToken();
    assert.equal((await redeem(token)).status, 303);
    const again = await redeem(token);
    assert.equal(again.status, 400);
    assert.equal(again.headers.get('set-cookie'), null);
  });

  it('retires the other pending links once one is used', async () => {
    const first = await emailedToken();
    const second = await emailedToken();
    assert.equal((await redeem(second)).status, 303);
    assert.equal((await redeem(first)).status, 400);
  });

  it('rejects an expired link', async () => {
    mock.timers.enable({ apis: ['Date'], now: Date.now() });
    const token = await emailedToken();
    mock.timers.tick(LOGIN_TOKEN_TTL_MS + 1);
    assert.equal((await redeem(token)).status, 400);
  });

  it('rejects unknown and malformed tokens', async () => {
    assert.equal((await redeem('A'.repeat(43))).status, 400);
    assert.equal((await redeem('nope')).status, 400);
    assert.equal((await fetch(`${origin}/login/verify?token=<script>`)).status, 400);
  });

  it('refuses a cross-site redemption (login CSRF)', async () => {
    const token = await emailedToken();
    assert.equal((await redeem(token, { origin: 'https://evil.example' })).status, 403);
    assert.equal((await redeem(token, { 'sec-fetch-site': 'cross-site' })).status, 403);
    // The refused attempts didn't consume the token.
    assert.equal((await redeem(token)).status, 303);
  });

  it('stores tokens and session ids only as hashes, so a token is not a session', async () => {
    const token = await emailedToken();
    assert.equal((await me(`sid=${token}`)).status, 401);
  });

  it('validates the request body', async () => {
    assert.equal((await requestLink({ email: 'not-an-email' })).status, 400);
    assert.equal((await requestLink({})).status, 400);
    assert.equal((await requestLink('{oops')).status, 400);
    assert.equal((await requestLink('null')).status, 400);
    assert.equal((await requestLink({ email: 'a@b.co\r\nBcc: x@y.z' })).status, 400);
    assert.equal(
      (await requestLink({ email: 'ada@example.com' }, 'application/x-www-form-urlencoded')).status,
      415,
    );
    assert.equal(
      (await requestLink({ email: 'ada@example.com', pad: 'x'.repeat(5000) })).status,
      413,
    );
    assert.equal(mails.length, 0);
  });

  it('caps pending links per address without revealing it', async () => {
    for (let i = 0; i < MAX_PENDING_LOGINS + 2; i++) {
      const res = await requestLink({ email: 'ada@example.com' });
      assert.equal(res.status, 202);
      assert.deepEqual(await res.json(), { ok: true });
    }
    assert.equal(mails.length, MAX_PENDING_LOGINS);
  });

  it('reports a mail failure', async () => {
    server.close();
    server = createServer(
      createApp({
        baseUrl: BASE_URL,
        sendMail: () => {
          throw new Error('provider down');
        },
      }),
    );
    server.listen(0, '127.0.0.1');
    await once(server, 'listening');
    origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
    const errorLog = mock.method(console, 'error', () => {});
    assert.equal((await requestLink({ email: 'ada@example.com' })).status, 502);
    errorLog.mock.restore();
  });
});
