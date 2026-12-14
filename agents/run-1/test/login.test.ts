import assert from 'node:assert/strict';
import { createServer, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { afterEach, beforeEach, describe, it, mock } from 'node:test';
import { createApp, type Mail } from '../src/app.ts';

const BASE_URL = 'https://app.example.com';

describe('magic-link login', () => {
  let server: Server;
  let url: string;
  let mails: Mail[];

  beforeEach(async () => {
    mails = [];
    server = createServer(createApp({ baseUrl: BASE_URL, sendMail: (m) => void mails.push(m) }));
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    url = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  });

  afterEach(async () => {
    mock.timers.reset();
    await new Promise((resolve) => server.close(resolve));
  });

  const requestLink = (email: unknown, headers: Record<string, string> = {}) =>
    fetch(`${url}/login`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', ...headers },
      body: JSON.stringify({ email }),
    });

  const tokenFrom = (mail: Mail) => {
    const link = new URL(/https:\/\/\S+/.exec(mail.text)?.[0] ?? '');
    assert.equal(link.origin, BASE_URL);
    assert.equal(link.pathname, '/login/verify');
    return link.searchParams.get('token') ?? '';
  };

  const redeem = (token: string, headers: Record<string, string> = {}) =>
    fetch(`${url}/login/verify`, {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded', ...headers },
      body: new URLSearchParams({ token }),
      redirect: 'manual',
    });

  const me = (cookie: string) => fetch(`${url}/me`, { headers: { cookie } });
  const sid = (res: Response) => /^sid=[^;]+/.exec(res.headers.get('set-cookie') ?? '')?.[0] ?? '';

  it('emails a link that signs the user in once', async () => {
    const res = await requestLink('  Ada@Example.com ');
    assert.equal(res.status, 202);
    assert.equal(mails.length, 1);
    assert.equal(mails[0].to, 'ada@example.com');
    const token = tokenFrom(mails[0]);

    // Opening the link (or a mail scanner prefetching it) does not consume the token.
    const page = await fetch(`${url}/login/verify?token=${token}`);
    assert.equal(page.status, 200);
    assert.equal(page.headers.get('referrer-policy'), 'no-referrer');
    assert.match(await page.text(), /<form method="post" action="\/login\/verify">/);

    const signedIn = await redeem(token, { origin: BASE_URL });
    assert.equal(signedIn.status, 303);
    assert.match(signedIn.headers.get('set-cookie') ?? '', /HttpOnly; Secure; SameSite=Lax/);
    const who = await me(sid(signedIn));
    assert.equal(who.status, 200);
    assert.deepEqual(await who.json(), { email: 'ada@example.com' });

    const again = await redeem(token);
    assert.equal(again.status, 400);
    assert.equal(again.headers.get('set-cookie'), null);
  });

  it('rejects an expired link', async () => {
    mock.timers.enable({ apis: ['Date'], now: Date.now() });
    await requestLink('ada@example.com');
    mock.timers.tick(15 * 60 * 1000 + 1);
    assert.equal((await redeem(tokenFrom(mails[0]))).status, 400);
  });

  it('rejects unknown and malformed tokens', async () => {
    assert.equal((await redeem('x'.repeat(43))).status, 400);
    assert.equal((await redeem('not-a-token')).status, 400);
    assert.equal((await fetch(`${url}/login/verify?token=%22%3E%3Cscript%3E`)).status, 400);
  });

  it('refuses cross-site POSTs', async () => {
    assert.equal(
      (await requestLink('ada@example.com', { origin: 'https://evil.test' })).status,
      403,
    );
    assert.equal(mails.length, 0);
    await requestLink('ada@example.com');
    const token = tokenFrom(mails[0]);
    assert.equal((await redeem(token, { origin: 'https://evil.test' })).status, 403);
    // The refused attempt did not burn the token.
    assert.equal((await redeem(token)).status, 303);
  });

  it('validates the request body', async () => {
    assert.equal((await requestLink('not-an-email')).status, 400);
    assert.equal((await requestLink(42)).status, 400);
    assert.equal((await requestLink('a@b.co\r\nBcc: x@y.z')).status, 400);
    const badJson = await fetch(`${url}/login`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: '{',
    });
    assert.equal(badJson.status, 400);
    const form = await fetch(`${url}/login`, { method: 'POST', body: 'email=a@b.co' });
    assert.equal(form.status, 415);
    const huge = await requestLink(`${'a'.repeat(5000)}@example.com`);
    assert.equal(huge.status, 413);
    assert.equal(mails.length, 0);
  });

  it('rate limits per address without revealing it', async () => {
    mock.timers.enable({ apis: ['Date'], now: Date.now() });
    for (let i = 0; i < 7; i++) assert.equal((await requestLink('ada@example.com')).status, 202);
    assert.equal(mails.length, 5);
    await requestLink('bob@example.com');
    assert.equal(mails.length, 6);
    mock.timers.tick(15 * 60 * 1000 + 1);
    await requestLink('ada@example.com');
    assert.equal(mails.length, 7);
  });

  it('answers the same when sending fails, and the token is dropped', async () => {
    const failing = createServer(
      createApp({
        baseUrl: BASE_URL,
        sendMail: (m) => {
          mails.push(m);
          throw new Error('smtp down');
        },
      }),
    );
    await new Promise<void>((resolve) => failing.listen(0, '127.0.0.1', resolve));
    const port = (failing.address() as AddressInfo).port;
    const error = mock.method(console, 'error', () => {});
    try {
      const res = await fetch(`http://127.0.0.1:${port}/login`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ email: 'ada@example.com' }),
      });
      assert.equal(res.status, 202);
      const again = await fetch(`http://127.0.0.1:${port}/login/verify`, {
        method: 'POST',
        body: new URLSearchParams({ token: tokenFrom(mails[0]) }),
        redirect: 'manual',
      });
      assert.equal(again.status, 400);
    } finally {
      error.mock.restore();
      await new Promise((resolve) => failing.close(resolve));
    }
  });
});
