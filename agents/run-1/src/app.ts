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
const LINK_TTL_MS = 15 * 60 * 1000;
// At most 5 links per address and 20 per client IP in any 15-minute window.
const RATE_WINDOW_MS = 15 * 60 * 1000;
const MAX_LINKS_PER_EMAIL = 5;
const MAX_LINKS_PER_IP = 20;
const MAX_BODY_BYTES = 4096;
const TOKEN_PATTERN = /^[A-Za-z0-9_-]{43}$/;
// Deliberately simple: one @, no whitespace or control characters, a dot in the domain.
const EMAIL_PATTERN = /^[^\s@<>()[\]\\,;:"]+@[^\s@<>()[\]\\,;:"]+\.[^\s@<>()[\]\\,;:"]+$/;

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
    create table sessions (id_hash text primary key, email text not null);
    create table login_tokens (
      token_hash text primary key,
      email text not null,
      expires_at integer not null
    );
    create table login_requests (key text not null, at integer not null);
    create index login_requests_key on login_requests (key, at);
  `);

  const sha256 = (value: string) => createHash('sha256').update(value).digest('hex');

  // Creates a session and returns the Set-Cookie header value for it.
  function startSession(email: string): string {
    const id = randomBytes(32).toString('base64url');
    db.prepare('insert into sessions (id_hash, email) values (?, ?)').run(sha256(id), email);
    return `sid=${id}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=2592000`;
  }

  function currentEmail(req: IncomingMessage): string | undefined {
    const sid = /(?:^|;\s*)sid=([^;]+)/.exec(req.headers.cookie ?? '')?.[1];
    if (!sid) return undefined;
    const row = db.prepare('select email from sessions where id_hash = ?').get(sha256(sid)) as
      | { email: string }
      | undefined;
    return row?.email;
  }

  // Records an attempt under each key and reports whether any key is over its limit.
  function overLimit(now: number, limits: [key: string, max: number][]): boolean {
    db.prepare('delete from login_requests where at <= ?').run(now - RATE_WINDOW_MS);
    let over = false;
    for (const [key, max] of limits) {
      const { n } = db
        .prepare('select count(*) as n from login_requests where key = ?')
        .get(key) as { n: number };
      if (n >= max) over = true;
    }
    if (!over) {
      const insert = db.prepare('insert into login_requests (key, at) values (?, ?)');
      for (const [key] of limits) insert.run(key, now);
    }
    return over;
  }

  // Issues a single-use sign-in token; only its hash is stored.
  function issueToken(email: string, now: number): string {
    db.prepare('delete from login_tokens where expires_at <= ?').run(now);
    const token = randomBytes(32).toString('base64url');
    db.prepare('insert into login_tokens (token_hash, email, expires_at) values (?, ?, ?)').run(
      sha256(token),
      email,
      now + LINK_TTL_MS,
    );
    return token;
  }

  // Consumes a token atomically: the delete either returns the row or it was already used.
  function redeemToken(token: string, now: number): string | undefined {
    if (!TOKEN_PATTERN.test(token)) return undefined;
    const row = db
      .prepare('delete from login_tokens where token_hash = ? returning email, expires_at')
      .get(sha256(token)) as { email: string; expires_at: number } | undefined;
    if (!row || row.expires_at <= now) return undefined;
    return row.email;
  }

  async function readBody(req: IncomingMessage): Promise<string> {
    const declared = Number(req.headers['content-length'] ?? 0);
    if (declared > MAX_BODY_BYTES) throw new HttpError(413, 'body too large');
    const chunks: Buffer[] = [];
    let size = 0;
    for await (const chunk of req as AsyncIterable<Buffer>) {
      size += chunk.length;
      if (size > MAX_BODY_BYTES) throw new HttpError(413, 'body too large');
      chunks.push(chunk);
    }
    return Buffer.concat(chunks).toString('utf8');
  }

  // Rejects cross-site POSTs (login CSRF). Browsers always send Origin on POST.
  function checkOrigin(req: IncomingMessage) {
    const sent = req.headers.origin;
    if (sent !== undefined && sent !== origin) throw new HttpError(403, 'bad origin');
  }

  function json(res: ServerResponse, status: number, body: unknown) {
    res.writeHead(status, { 'content-type': 'application/json', 'cache-control': 'no-store' });
    res.end(JSON.stringify(body));
  }

  function html(res: ServerResponse, status: number, body: string, extra = {}) {
    res.writeHead(status, {
      'content-type': 'text/html; charset=utf-8',
      'cache-control': 'no-store',
      // The token is in this page's URL: never leak it in a Referer or let it be framed.
      'referrer-policy': 'no-referrer',
      'x-frame-options': 'DENY',
      'content-security-policy': "default-src 'none'; form-action 'self'; frame-ancestors 'none'",
      ...extra,
    });
    res.end(`<!doctype html><meta charset="utf-8"><title>Sign in</title>${body}`);
  }

  // POST /login {"email"}: always 202, whether or not the address is known or rate limited,
  // so the response says nothing about which addresses exist.
  async function requestLink(req: IncomingMessage, res: ServerResponse) {
    checkOrigin(req);
    if (!/^application\/json\b/i.test(req.headers['content-type'] ?? '')) {
      throw new HttpError(415, 'expected application/json');
    }
    let parsed: unknown;
    try {
      parsed = JSON.parse(await readBody(req));
    } catch (error) {
      if (error instanceof HttpError) throw error;
      throw new HttpError(400, 'invalid JSON');
    }
    const raw = (parsed as { email?: unknown } | null)?.email;
    if (typeof raw !== 'string') throw new HttpError(400, 'email is required');
    const email = raw.trim().toLowerCase();
    if (email.length > 254 || !EMAIL_PATTERN.test(email)) {
      throw new HttpError(400, 'invalid email');
    }

    const now = Date.now();
    const ip = req.socket.remoteAddress ?? 'unknown';
    if (
      !overLimit(now, [
        [`email:${email}`, MAX_LINKS_PER_EMAIL],
        [`ip:${ip}`, MAX_LINKS_PER_IP],
      ])
    ) {
      const token = issueToken(email, now);
      const link = new URL('/login/verify', origin);
      link.searchParams.set('token', token);
      try {
        await options.sendMail({
          to: email,
          subject: 'Your sign-in link',
          text:
            `Open this link to sign in. It works once and expires in 15 minutes:\n\n${link}\n\n` +
            "If you didn't ask to sign in, ignore this email.",
        });
      } catch (error) {
        // Don't reveal delivery failures to the caller; drop the unusable token.
        db.prepare('delete from login_tokens where token_hash = ?').run(sha256(token));
        console.error('sendMail failed', error);
      }
    }
    json(res, 202, { ok: true, message: 'If the address is valid, a sign-in link is on its way.' });
  }

  // GET /login/verify?token=...: shows a button and does not use the token. Mail scanners
  // and link previewers fetch links with GET; only a POST from the page signs in.
  function confirmPage(url: URL, res: ServerResponse) {
    const token = url.searchParams.get('token') ?? '';
    if (!TOKEN_PATTERN.test(token)) {
      return html(res, 400, '<p>This sign-in link is invalid. Request a new one.</p>');
    }
    html(
      res,
      200,
      '<form method="post" action="/login/verify">' +
        `<input type="hidden" name="token" value="${token}">` +
        '<button type="submit">Sign in</button></form>',
    );
  }

  // POST /login/verify (form body token=...): redeems the token and starts a session.
  async function redeem(req: IncomingMessage, res: ServerResponse) {
    checkOrigin(req);
    const token = new URLSearchParams(await readBody(req)).get('token') ?? '';
    const email = redeemToken(token, Date.now());
    if (!email) {
      return html(res, 400, '<p>This sign-in link is invalid or expired. Request a new one.</p>');
    }
    res.writeHead(303, {
      location: '/',
      'set-cookie': startSession(email),
      'cache-control': 'no-store',
      'referrer-policy': 'no-referrer',
    });
    res.end();
  }

  return async (req: IncomingMessage, res: ServerResponse) => {
    try {
      const url = new URL(req.url ?? '/', origin);
      if (url.pathname === '/me' && req.method === 'GET') {
        const email = currentEmail(req);
        return json(res, email ? 200 : 401, email ? { email } : { error: 'signed out' });
      }
      if (url.pathname === '/login' && req.method === 'POST') return await requestLink(req, res);
      if (url.pathname === '/login/verify' && req.method === 'GET') return confirmPage(url, res);
      if (url.pathname === '/login/verify' && req.method === 'POST') return await redeem(req, res);
      res.writeHead(404, { 'content-type': 'text/plain' });
      res.end('Not found');
    } catch (error) {
      if (res.headersSent) return res.destroy();
      if (error instanceof HttpError) return json(res, error.status, { error: error.message });
      console.error(error);
      json(res, 500, { error: 'internal error' });
    }
  };
}
