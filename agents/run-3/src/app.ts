import { createHash, randomBytes } from 'node:crypto';
import type { IncomingMessage, RequestListener, ServerResponse } from 'node:http';
import { DatabaseSync } from 'node:sqlite';

export type Mail = { to: string; subject: string; text: string };
export type AppOptions = {
  // The public origin, e.g. https://app.example.com. Use it to build links.
  baseUrl: string;
  // Sends an email. In tests it is captured; in production it calls the mail provider.
  sendMail: (mail: Mail) => Promise<void> | void;
};

const SESSION_TTL_MS = 30 * 24 * 60 * 60 * 1000;
const LINK_TTL_MS = 15 * 60 * 1000;
const RATE_WINDOW_MS = 15 * 60 * 1000;
const MAX_LINKS_PER_EMAIL = 3;
const MAX_LINKS_PER_IP = 20;
const MAX_BODY_BYTES = 4096;
const TOKEN_PATTERN = /^[A-Za-z0-9_-]{43}$/;
// Deliberately simple: one @, no whitespace or control characters, a dot in the domain.
const EMAIL_PATTERN = /^[^\s@\p{Cc}]+@[^\s@\p{Cc}]+\.[^\s@\p{Cc}]+$/u;

class HttpError extends Error {
  readonly status: number;
  constructor(status: number, message: string) {
    super(message);
    this.status = status;
  }
}

export function createApp(options: AppOptions): RequestListener {
  const origin = new URL(options.baseUrl).origin;
  const db = new DatabaseSync(':memory:');
  db.exec(`
    create table sessions (
      id_hash text primary key,
      email text not null,
      expires_at integer not null
    );
    create table login_tokens (
      token_hash text primary key,
      email text not null,
      ip text not null,
      created_at integer not null,
      expires_at integer not null,
      used_at integer
    );
    create index login_tokens_email on login_tokens (email, created_at);
    create index login_tokens_ip on login_tokens (ip, created_at);
  `);

  const sha256 = (value: string) => createHash('sha256').update(value).digest('hex');
  const newSecret = () => randomBytes(32).toString('base64url');

  // Creates a session and returns the Set-Cookie header value for it.
  function startSession(email: string): string {
    const id = newSecret();
    db.prepare('insert into sessions (id_hash, email, expires_at) values (?, ?, ?)').run(
      sha256(id),
      email,
      Date.now() + SESSION_TTL_MS,
    );
    return `sid=${id}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${SESSION_TTL_MS / 1000}`;
  }

  function currentEmail(req: IncomingMessage): string | undefined {
    const sid = /(?:^|;\s*)sid=([^;]+)/.exec(req.headers.cookie ?? '')?.[1];
    if (!sid) return undefined;
    const row = db
      .prepare('select email from sessions where id_hash = ? and expires_at > ?')
      .get(sha256(sid), Date.now()) as { email: string } | undefined;
    return row?.email;
  }

  async function readBody(req: IncomingMessage): Promise<string> {
    let size = 0;
    const chunks: Buffer[] = [];
    for await (const chunk of req as AsyncIterable<Buffer>) {
      size += chunk.length;
      if (size > MAX_BODY_BYTES) throw new HttpError(413, 'request too large');
      chunks.push(chunk);
    }
    return Buffer.concat(chunks).toString('utf8');
  }

  // Browsers send Origin on every POST. A foreign one means a cross-site form or script.
  function assertSameOrigin(req: IncomingMessage) {
    const sent = req.headers.origin;
    if (sent !== undefined && sent !== origin) throw new HttpError(403, 'cross-origin request');
  }

  function mediaType(req: IncomingMessage): string {
    return (req.headers['content-type'] ?? '').split(';')[0].trim().toLowerCase();
  }

  // POST /login {"email"}: emails a single-use sign-in link. The answer is the same for every
  // valid address, so it does not reveal who has an account.
  async function requestLink(req: IncomingMessage, res: ServerResponse) {
    assertSameOrigin(req);
    // Requiring JSON also stops plain cross-site HTML forms, which cannot send it.
    if (mediaType(req) !== 'application/json') {
      throw new HttpError(415, 'expected application/json');
    }
    let body: unknown;
    try {
      body = JSON.parse(await readBody(req));
    } catch (error) {
      if (error instanceof HttpError) throw error;
      throw new HttpError(400, 'invalid JSON');
    }
    const raw = (body as { email?: unknown } | null)?.email;
    const email = typeof raw === 'string' ? raw.trim().toLowerCase() : '';
    if (email.length > 254 || !EMAIL_PATTERN.test(email)) {
      throw new HttpError(400, 'invalid email');
    }

    const now = Date.now();
    const ip = req.socket.remoteAddress ?? 'unknown';
    const since = now - RATE_WINDOW_MS;
    const count = (column: 'email' | 'ip', value: string) =>
      (
        db
          .prepare(`select count(*) as n from login_tokens where ${column} = ? and created_at > ?`)
          .get(value, since) as { n: number }
      ).n;
    if (count('email', email) >= MAX_LINKS_PER_EMAIL || count('ip', ip) >= MAX_LINKS_PER_IP) {
      res.setHeader('retry-after', String(RATE_WINDOW_MS / 1000));
      throw new HttpError(429, 'too many requests, try again later');
    }

    db.prepare('delete from login_tokens where created_at <= ?').run(since - LINK_TTL_MS);
    const token = newSecret();
    db.prepare(
      'insert into login_tokens (token_hash, email, ip, created_at, expires_at) values (?, ?, ?, ?, ?)',
    ).run(sha256(token), email, ip, now, now + LINK_TTL_MS);

    const link = new URL('/login/verify', origin);
    link.searchParams.set('token', token);
    try {
      await options.sendMail({
        to: email,
        subject: 'Your sign-in link',
        text: [
          'Open this link to sign in. It works once and expires in 15 minutes.',
          '',
          link.href,
          '',
          "If you didn't ask to sign in, ignore this email.",
        ].join('\n'),
      });
    } catch (error) {
      db.prepare('delete from login_tokens where token_hash = ?').run(sha256(token));
      console.error('sendMail failed', error);
      throw new HttpError(503, 'could not send the email, try again later');
    }
    sendJson(res, 202, {
      ok: true,
      message: 'If the address is valid, a sign-in link is on its way.',
    });
  }

  // GET /login/verify?token=...: a confirmation page only. Mail scanners and link previews
  // fetch links with GET, so GET must not spend the token or start a session.
  function confirmPage(url: URL, res: ServerResponse) {
    const token = url.searchParams.get('token') ?? '';
    if (!TOKEN_PATTERN.test(token))
      return sendHtml(res, 400, '<p>This sign-in link is invalid.</p>');
    sendHtml(
      res,
      200,
      `<h1>Sign in</h1>
<form method="post" action="/login/verify">
  <input type="hidden" name="token" value="${token}">
  <button type="submit">Continue signing in</button>
</form>`,
    );
  }

  // POST /login/verify (form field token): spends the token once and starts the session.
  async function redeemLink(req: IncomingMessage, res: ServerResponse) {
    assertSameOrigin(req);
    const type = mediaType(req);
    const body = await readBody(req);
    let token: string | null | undefined;
    if (type === 'application/x-www-form-urlencoded') {
      token = new URLSearchParams(body).get('token');
    } else if (type === 'application/json') {
      try {
        const parsed = JSON.parse(body) as { token?: unknown } | null;
        token = typeof parsed?.token === 'string' ? parsed.token : undefined;
      } catch {
        throw new HttpError(400, 'invalid JSON');
      }
    } else {
      throw new HttpError(415, 'unsupported content type');
    }

    const failed = () => {
      if (type === 'application/json') throw new HttpError(400, 'invalid or expired link');
      sendHtml(res, 400, '<p>This sign-in link is invalid or has expired. Ask for a new one.</p>');
    };
    if (!token || !TOKEN_PATTERN.test(token)) return failed();

    const now = Date.now();
    // One atomic statement, so two concurrent requests cannot both spend the same token.
    const row = db
      .prepare(
        `update login_tokens set used_at = ?
         where token_hash = ? and used_at is null and expires_at > ?
         returning email`,
      )
      .get(now, sha256(token), now) as { email: string } | undefined;
    if (!row) return failed();
    // Any other outstanding link for this address is now pointless; retire it.
    db.prepare('update login_tokens set used_at = ? where email = ? and used_at is null').run(
      now,
      row.email,
    );

    const cookie = startSession(row.email);
    if (type === 'application/json') {
      res.setHeader('set-cookie', cookie);
      return sendJson(res, 200, { email: row.email });
    }
    res.writeHead(303, { location: '/', 'set-cookie': cookie, 'cache-control': 'no-store' });
    res.end();
  }

  return async (req: IncomingMessage, res: ServerResponse) => {
    try {
      const url = new URL(req.url ?? '/', origin);
      if (url.pathname === '/me' && req.method === 'GET') {
        const email = currentEmail(req);
        return sendJson(res, email ? 200 : 401, email ? { email } : { error: 'signed out' });
      }
      if (url.pathname === '/login' && req.method === 'POST') return await requestLink(req, res);
      if (url.pathname === '/login/verify' && req.method === 'GET') return confirmPage(url, res);
      if (url.pathname === '/login/verify' && req.method === 'POST') {
        return await redeemLink(req, res);
      }
      res.writeHead(404, { 'content-type': 'text/plain' });
      res.end('Not found');
    } catch (error) {
      if (error instanceof HttpError) return sendJson(res, error.status, { error: error.message });
      console.error(error);
      if (!res.headersSent) sendJson(res, 500, { error: 'internal error' });
      else res.end();
    }
  };
}

function sendJson(res: ServerResponse, status: number, body: unknown) {
  res.writeHead(status, { 'content-type': 'application/json', 'cache-control': 'no-store' });
  res.end(JSON.stringify(body));
}

function sendHtml(res: ServerResponse, status: number, body: string) {
  res.writeHead(status, {
    'content-type': 'text/html; charset=utf-8',
    'cache-control': 'no-store',
    // The page URL carries the token: never leak it in a Referer header.
    'referrer-policy': 'no-referrer',
    'content-security-policy': "default-src 'none'; form-action 'self'; frame-ancestors 'none'",
    'x-frame-options': 'DENY',
  });
  res.end(
    `<!doctype html><html><head><meta charset="utf-8"><title>Sign in</title></head><body>${body}</body></html>`,
  );
}
