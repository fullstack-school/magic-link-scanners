import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createApp, type Design } from '../src/app.ts';
import { browser, start } from './harness.ts';
import { designApp } from './matrix.ts';

async function setup(design: Design = 'confirm-bound', now?: () => number) {
  let app: ReturnType<typeof createApp> | undefined;
  const server = await start((options) => {
    app = createApp({ ...options, design, now });
    return app;
  });
  const person = browser(server.base);
  await person.requestLink('ada@example.com');
  return { server, person, store: () => app?.store };
}

test('the database holds hashes: the link, the code and the binding cookie are not in it', async () => {
  const { server, person, store } = await setup();
  const dump = store()?.dump() ?? '';
  assert.ok(!dump.includes(new URL(server.lastLink()).searchParams.get('token') ?? '?'));
  assert.ok(!dump.includes(server.lastCode()));
  assert.ok(!dump.includes(person.jar.get('ml_bind') ?? '?'));
  server.close();
});

// #region concurrent
test('two POSTs at the same moment: exactly one gets a session', async () => {
  const { server, person } = await setup();
  const token = new URL(server.lastLink()).searchParams.get('token') ?? '';
  const post = () =>
    fetch(`${server.base}/auth/verify`, {
      method: 'POST',
      redirect: 'manual',
      headers: {
        'content-type': 'application/x-www-form-urlencoded',
        cookie: `ml_bind=${person.jar.get('ml_bind')}`,
      },
      body: new URLSearchParams({ token }).toString(),
    });
  const responses = await Promise.all([post(), post()]);
  const sessions = responses.filter((r) =>
    r.headers.getSetCookie().some((c) => c.startsWith('sid=')),
  );
  assert.equal(sessions.length, 1);
  server.close();
});
// #endregion concurrent

test('a link older than 15 minutes shows "expired" and cannot be redeemed', async () => {
  let t = Date.parse('2026-12-14T09:00:00Z');
  const { server, person } = await setup('confirm-bound', () => t);
  t += 15 * 60 * 1000 + 1;
  const res = await person.go(server.lastLink());
  assert.equal(res.status, 410);
  await person.click(server.lastLink());
  assert.equal(await person.me(), null);
  server.close();
});

test('a link opened 14 minutes later still works', async () => {
  let t = Date.parse('2026-12-14T09:00:00Z');
  const { server, person } = await setup('confirm-bound', () => t);
  t += 14 * 60 * 1000;
  await person.click(server.lastLink());
  assert.equal(await person.me(), 'ada@example.com');
  server.close();
});

test('a link used once does not sign in a second time', async () => {
  const { server, person } = await setup();
  await person.click(server.lastLink());
  const again = browser(server.base);
  again.jar.set('ml_bind', person.jar.get('ml_bind') ?? '');
  await again.click(server.lastLink());
  assert.equal(await again.me(), null);
  server.close();
});

test('on another device the link asks for the code, and the code signs in', async () => {
  const { server } = await setup();
  const phone = browser(server.base);
  const res = await phone.click(server.lastLink());
  assert.equal(res.status, 403);
  assert.match(await res.text(), /type the code/);
  assert.equal(await phone.me(), null);
  await phone.go('/auth/code', {
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ email: 'ada@example.com', code: server.lastCode() }).toString(),
  });
  assert.equal(await phone.me(), 'ada@example.com');
  server.close();
});

test('five wrong codes lock the request, even before the right one', async () => {
  const { server } = await setup();
  const guesser = browser(server.base);
  const right = server.lastCode();
  const wrong = right === '000000' ? '111111' : '000000';
  for (let i = 0; i < 5; i++) {
    await guesser.go('/auth/code', {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ email: 'ada@example.com', code: wrong }).toString(),
    });
  }
  await guesser.go('/auth/code', {
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ email: 'ada@example.com', code: right }).toString(),
  });
  assert.equal(await guesser.me(), null);
  server.close();
});

// #region sharedFate
test('when a GET redeems, the scanner kills the emailed code too', async () => {
  const server = await start(designApp('get-redeems'));
  const person = browser(server.base);
  await person.requestLink('ada@example.com');
  await fetch(server.lastLink(), { redirect: 'manual' }); // the scanner
  await person.go('/auth/code', {
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ email: 'ada@example.com', code: server.lastCode() }).toString(),
  });
  assert.equal(await person.me(), null);
  server.close();
});
// #endregion sharedFate

test('the confirm page has no script, so a scanner that runs JavaScript presses nothing', async () => {
  const server = await start(designApp('confirm-bound'));
  const person = browser(server.base);
  await person.requestLink('ada@example.com');
  const html = await (await fetch(server.lastLink())).text();
  assert.doesNotMatch(html, /<script/i);
  assert.match(html, /<form method="post"/);
  server.close();
});

test('the confirm page sends no Referer and is not cached', async () => {
  const server = await start(designApp('confirm-bound'));
  await browser(server.base).requestLink('ada@example.com');
  const res = await fetch(server.lastLink());
  assert.equal(res.headers.get('referrer-policy'), 'no-referrer');
  assert.equal(res.headers.get('cache-control'), 'no-store');
  server.close();
});
