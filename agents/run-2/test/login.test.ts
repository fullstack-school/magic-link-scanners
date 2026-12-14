import assert from 'node:assert/strict';
import { createServer, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { afterEach, beforeEach, describe, it, mock } from 'node:test';
import { createApp, LINK_TTL_MS, MAX_LINKS_PER_EMAIL, type Mail } from '../src/app.ts';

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
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  });

  afterEach(async () => {
    mock.timers.reset();
    await new Promise((resolve) => server.close(resolve));
  });

  const requestLink = (body: unknown, headers: Record<string, string> = {}) =>
    fetch(`${origin}/login`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', ...headers },
      body: typeof body === 'string' ? body : JSON.stringify(body),
    });

  const redeem = (token: string, headers: Record<string, string> = {}) =>
    fetch(`${origin}/login/verify`, {
      method: 'POST',
      redirect: 'manual',
      headers: {
        'content-type': 'application/x-www-form-urlencoded',
        origin: BASE_URL,
        'sec-fetch-site': 'same-origin',
        ...headers,
      },
      body: new URLSearchParams({ token }).toString(),
    });

  const me = (cookie?: string) => fetch(`${origin}/me`, { headers: cookie ? { cookie } : {} });

  // Pulls the token out of the last mailed link, and checks the link points at baseUrl.
  function mailedToken(): string {
    const mail = mails.at(-1);
    assert.ok(mail, 'a mail was sent');
    const href = /https:\/\/\S+/.exec(mail.text)?.[0];
    assert.ok(href, 'the mail has a link');
    const link = new URL(href);
    assert.equal(link.origin, BASE_URL);
    assert.equal(link.pathname, '/login/verify');
    const token = link.searchParams.get('token');
    assert.ok(token);
    return token;
  }

  const sid = (res: Response) => {
    const cookie = res.headers.get('set-cookie');
    assert.ok(cookie, 'a session cookie was set');
    assert.match(cookie, /HttpOnly/);
    assert.match(cookie, /Secure/);
    assert.match(cookie, /SameSite=Lax/);
    return cookie.split(';')[0];
  };

  it('emails a link that signs the user in', async () => {
    const res = await requestLink({ email: '  Ada@Example.com ' });
    assert.equal(res.status, 202);
    assert.equal(mails.length, 1);
    assert.equal(mails[0].to, 'ada@example.com');
    const token = mailedToken();

    // Opening the link only shows a confirmation page; it does not spend the token.
    const page = await fetch(`${origin}/login/verify?token=${token}`);
    assert.equal(page.status, 200);
    assert.equal(page.headers.get('referrer-policy'), 'no-referrer');
    assert.equal(page.headers.get('cache-control'), 'no-store');
    const html = await page.text();
    assert.match(html, /<form method="post" action="\/login\/verify">/);
    assert.ok(html.includes(`value="${token}"`));
    assert.equal((await me()).status, 401);

    const signedIn = await redeem(token);
    assert.equal(signedIn.status, 303);
    assert.equal(signedIn.headers.get('location'), '/');
    const res2 = await me(sid(signedIn));
    assert.equal(res2.status, 200);
    assert.deepEqual(await res2.json(), { email: 'ada@example.com' });
  });

  it('a link works only once', async () => {
    await requestLink({ email: 'ada@example.com' });
    const token = mailedToken();
    assert.equal((await redeem(token)).status, 303);
    const again = await redeem(token);
    assert.equal(again.status, 400);
    assert.equal(again.headers.get('set-cookie'), null);
  });

  it('using one link revokes the other outstanding links for that address', async () => {
    await requestLink({ email: 'ada@example.com' });
    const first = mailedToken();
    await requestLink({ email: 'ada@example.com' });
    const second = mailedToken();
    assert.notEqual(first, second);
    assert.equal((await redeem(second)).status, 303);
    assert.equal((await redeem(first)).status, 400);
  });

  it('a link expires after the TTL', async () => {
    mock.timers.enable({ apis: ['Date'], now: Date.now() });
    await requestLink({ email: 'ada@example.com' });
    const token = mailedToken();
    mock.timers.tick(LINK_TTL_MS + 1);
    assert.equal((await redeem(token)).status, 400);
  });

  it('rejects unknown and malformed tokens', async () => {
    assert.equal((await redeem('A'.repeat(43))).status, 400);
    assert.equal((await redeem('not-a-token')).status, 400);
    const page = await fetch(`${origin}/login/verify?token=%22%3E%3Cscript%3E`);
    assert.equal(page.status, 400);
    assert.ok(!(await page.text()).includes('<script>'));
  });

  it('refuses a cross-site redemption (login CSRF)', async () => {
    await requestLink({ email: 'mallory@example.com' });
    const token = mailedToken();
    const bad = await redeem(token, { origin: 'https://evil.example' });
    assert.equal(bad.status, 403);
    assert.equal(bad.headers.get('set-cookie'), null);
    const crossSite = await redeem(token, { 'sec-fetch-site': 'cross-site' });
    assert.equal(crossSite.status, 403);
    // The token was not spent by the refused attempts.
    assert.equal((await redeem(token)).status, 303);
  });

  it('replaces a session the browser already had', async () => {
    await requestLink({ email: 'ada@example.com' });
    const first = sid(await redeem(mailedToken()));
    await requestLink({ email: 'ada@example.com' });
    const second = sid(await redeem(mailedToken(), { cookie: first }));
    assert.notEqual(first, second);
    assert.equal((await me(first)).status, 401);
    assert.equal((await me(second)).status, 200);
  });

  it('answers the same way when it rate limits, so it reveals nothing', async () => {
    const responses = [];
    for (let i = 0; i < MAX_LINKS_PER_EMAIL + 2; i++) {
      const res = await requestLink({ email: 'ada@example.com' });
      responses.push({ status: res.status, body: await res.json() });
    }
    assert.equal(mails.length, MAX_LINKS_PER_EMAIL);
    for (const r of responses) assert.deepEqual(r, responses[0]);
  });

  it('still answers 202 when the mail provider fails', async () => {
    server.close();
    server = createServer(
      createApp({
        baseUrl: BASE_URL,
        sendMail: () => {
          throw new Error('provider down');
        },
      }),
    );
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
    const error = mock.method(console, 'error', () => {});
    assert.equal((await requestLink({ email: 'ada@example.com' })).status, 202);
    error.mock.restore();
  });

  it('validates the request', async () => {
    assert.equal((await requestLink('{nope')).status, 400);
    assert.equal((await requestLink({})).status, 400);
    assert.equal((await requestLink({ email: 'not an email' })).status, 400);
    assert.equal((await requestLink({ email: 'a@b.com\r\nBcc: x@y.com' })).status, 400);
    assert.equal((await requestLink({ email: `${'a'.repeat(250)}@b.com` })).status, 400);
    assert.equal((await requestLink({ email: 'a@b.com', pad: 'x'.repeat(5000) })).status, 413);
    const form = await fetch(`${origin}/login`, {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: 'email=a@b.com',
    });
    assert.equal(form.status, 415);
    const crossSite = await requestLink({ email: 'a@b.com' }, { origin: 'https://evil.example' });
    assert.equal(crossSite.status, 403);
    assert.equal(mails.length, 0);
  });
});
