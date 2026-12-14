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

// A sign-in link works once, for 15 minutes.
export const LINK_TTL_MS = 15 * 60 * 1000;
// At most this many links per email address, and per client IP, in one TTL window.
export const MAX_LINKS_PER_EMAIL = 3;
export const MAX_LINKS_PER_IP = 20;
const MAX_BODY_BYTES = 4096;
const TOKEN_PATTERN = /^[A-Za-z0-9_-]{43}$/; // 32 random bytes, base64url
// Deliberately strict: no whitespace, quotes, angle brackets or line breaks can reach a mail header.
const EMAIL_PATTERN = /^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+$/;

class HttpError extends Error {
  readonly status: number;
  constructor(status: number, message: string) {
    super(message);
    this.status = status;
  }
}

export function createApp(options: AppOptions): RequestListener {
  const base = new URL(options.baseUrl);
  const db = new DatabaseSync(':memory:');
  db.exec(`
    create table sessions (id_hash text primary key, email text not null);
    create table login_tokens (
      token_hash text primary key,
      email text not null,
      ip text not null,
      created_at integer not null,
      expires_at integer not null
    );
    create index login_tokens_email on login_tokens (email, created_at);
    create index login_tokens_ip on login_tokens (ip, created_at);
  `);

  const sha256 = (value: string) => createHash('sha256').update(value).digest('hex');

  // Creates a session and returns the Set-Cookie header value for it.
  function startSession(email: string): string {
    const id = randomBytes(32).toString('base64url');
    db.prepare('insert into sessions (id_hash, email) values (?, ?)').run(sha256(id), email);
    return `sid=${id}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=2592000`;
  }

  function sessionId(req: IncomingMessage): string | undefined {
    return /(?:^|;\s*)sid=([^;]+)/.exec(req.headers.cookie ?? '')?.[1];
  }

  function currentEmail(req: IncomingMessage): string | undefined {
    const sid = sessionId(req);
    if (!sid) return undefined;
    const row = db.prepare('select email from sessions where id_hash = ?').get(sha256(sid)) as
      | { email: string }
      | undefined;
    return row?.email;
  }

  async function readBody(req: IncomingMessage): Promise<string> {
    const chunks: Buffer[] = [];
    let size = 0;
    for await (const chunk of req) {
      size += (chunk as Buffer).length;
      if (size > MAX_BODY_BYTES) throw new HttpError(413, 'body too large');
      chunks.push(chunk as Buffer);
    }
    return Buffer.concat(chunks).toString('utf8');
  }

  // Rejects state-changing requests that a browser sent from another site.
  function assertSameOrigin(req: IncomingMessage) {
    const origin = req.headers.origin;
    if (origin !== undefined && origin !== base.origin) throw new HttpError(403, 'bad origin');
    const site = req.headers['sec-fetch-site'];
    if (site !== undefined && site !== 'same-origin' && site !== 'none') {
      throw new HttpError(403, 'bad origin');
    }
  }

  // POST /login {"email"}: emails a one-time sign-in link. The answer is the same whether or not
  // the address is known, was rate limited, or the mail failed, so it reveals nothing.
  async function requestLink(req: IncomingMessage, res: ServerResponse) {
    const type = req.headers['content-type'] ?? '';
    if (!/^application\/json\s*(;|$)/i.test(type)) throw new HttpError(415, 'expected JSON');
    assertSameOrigin(req);
    let body: unknown;
    try {
      body = JSON.parse(await readBody(req));
    } catch (error) {
      if (error instanceof HttpError) throw error;
      throw new HttpError(400, 'invalid JSON');
    }
    const raw = (body as { email?: unknown } | null)?.email;
    if (typeof raw !== 'string') throw new HttpError(400, 'email is required');
    const email = raw.trim().toLowerCase();
    if (email.length > 254 || !EMAIL_PATTERN.test(email)) throw new HttpError(400, 'invalid email');

    const now = Date.now();
    const ip = req.socket.remoteAddress ?? 'unknown';
    db.prepare('delete from login_tokens where expires_at <= ?').run(now);
    const windowStart = now - LINK_TTL_MS;
    const count = (column: 'email' | 'ip', value: string) =>
      (
        db
          .prepare(`select count(*) as n from login_tokens where ${column} = ? and created_at > ?`)
          .get(value, windowStart) as { n: number }
      ).n;

    if (count('email', email) < MAX_LINKS_PER_EMAIL && count('ip', ip) < MAX_LINKS_PER_IP) {
      const token = randomBytes(32).toString('base64url');
      db.prepare(
        'insert into login_tokens (token_hash, email, ip, created_at, expires_at) values (?, ?, ?, ?, ?)',
      ).run(sha256(token), email, ip, now, now + LINK_TTL_MS);
      const link = new URL('/login/verify', base);
      link.searchParams.set('token', token);
      try {
        await options.sendMail({
          to: email,
          subject: 'Your sign-in link',
          text:
            `Open this link to sign in. It works once and expires in 15 minutes:\n\n${link.href}\n\n` +
            'If you did not ask to sign in, ignore this email.',
        });
      } catch (error) {
        console.error('sendMail failed', error);
      }
    }
    sendJson(res, 202, {
      ok: true,
      message: 'If the address is valid, a sign-in link is on its way.',
    });
  }

  // GET /login/verify?token=...: a confirmation page only. Mail scanners and link previews fetch
  // links with GET, so the token is spent by the button's POST, never by opening the link.
  function confirmPage(url: URL, res: ServerResponse) {
    const token = url.searchParams.get('token') ?? '';
    if (!TOKEN_PATTERN.test(token)) {
      return sendHtml(res, 400, '<p>This sign-in link is invalid. Request a new one.</p>');
    }
    sendHtml(
      res,
      200,
      `<form method="post" action="/login/verify">
  <input type="hidden" name="token" value="${token}">
  <button type="submit">Sign in</button>
</form>`,
    );
  }

  // POST /login/verify (form field token): spends the token and starts a session.
  async function redeem(req: IncomingMessage, res: ServerResponse) {
    assertSameOrigin(req);
    const token = new URLSearchParams(await readBody(req)).get('token') ?? '';
    const failed = () =>
      sendHtml(res, 400, '<p>This sign-in link is invalid or has expired. Request a new one.</p>');
    if (!TOKEN_PATTERN.test(token)) return failed();

    // Delete-and-return in one statement, so two concurrent redemptions can't both succeed.
    const row = db
      .prepare('delete from login_tokens where token_hash = ? returning email, expires_at')
      .get(sha256(token)) as { email: string; expires_at: number } | undefined;
    if (!row || row.expires_at <= Date.now()) return failed();

    // Any other outstanding links for this address die with this one.
    db.prepare('delete from login_tokens where email = ?').run(row.email);
    // Drop a session the browser already had, so a planted sid can't be carried over.
    const oldSid = sessionId(req);
    if (oldSid) db.prepare('delete from sessions where id_hash = ?').run(sha256(oldSid));

    res.writeHead(303, {
      location: '/',
      'set-cookie': startSession(row.email),
      'cache-control': 'no-store',
      'referrer-policy': 'no-referrer',
    });
    res.end();
  }

  return async (req: IncomingMessage, res: ServerResponse) => {
    try {
      const url = new URL(req.url ?? '/', options.baseUrl);
      if (url.pathname === '/me' && req.method === 'GET') {
        const email = currentEmail(req);
        return sendJson(res, email ? 200 : 401, email ? { email } : { error: 'signed out' });
      }
      if (url.pathname === '/login' && req.method === 'POST') return await requestLink(req, res);
      if (url.pathname === '/login/verify' && req.method === 'GET') return confirmPage(url, res);
      if (url.pathname === '/login/verify' && req.method === 'POST') return await redeem(req, res);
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
    // The token is in this page's URL: never leak it in a Referer, never let it be framed.
    'referrer-policy': 'no-referrer',
    'content-security-policy': "default-src 'none'; form-action 'self'; frame-ancestors 'none'",
    'x-frame-options': 'DENY',
  });
  res.end(`<!doctype html><meta charset="utf-8"><title>Sign in</title>${body}`);
}
