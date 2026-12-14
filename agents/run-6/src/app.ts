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

// How long a sign-in link stays valid.
export const LINK_TTL_MS = 15 * 60 * 1000;
// At most this many links per email address per LINK_TTL_MS window.
export const MAX_LINKS_PER_WINDOW = 5;
const MAX_BODY_BYTES = 4096;
const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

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
  db.exec('create table sessions (id_hash text primary key, email text not null)');
  db.exec(`create table login_tokens (
    token_hash text primary key,
    email text not null,
    created_at integer not null,
    expires_at integer not null
  )`);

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

  // Issues a single-use token for the email. Returns undefined when the address is rate limited.
  function issueToken(email: string): string | undefined {
    const now = Date.now();
    db.prepare('delete from login_tokens where expires_at <= ?').run(now);
    const { n } = db
      .prepare('select count(*) as n from login_tokens where email = ? and created_at > ?')
      .get(email, now - LINK_TTL_MS) as { n: number };
    if (n >= MAX_LINKS_PER_WINDOW) return undefined;
    const token = randomBytes(32).toString('base64url');
    db.prepare(
      'insert into login_tokens (token_hash, email, created_at, expires_at) values (?, ?, ?, ?)',
    ).run(sha256(token), email, now, now + LINK_TTL_MS);
    return token;
  }

  // Consumes a token: deletes it and returns its email if it was valid and unexpired.
  function redeemToken(token: string): string | undefined {
    const row = db
      .prepare('delete from login_tokens where token_hash = ? returning email, expires_at')
      .get(sha256(token)) as { email: string; expires_at: number } | undefined;
    if (!row || row.expires_at <= Date.now()) return undefined;
    // One link signs in once; any other outstanding links for this address stop working too.
    db.prepare('delete from login_tokens where email = ?').run(row.email);
    return row.email;
  }

  async function readBody(req: IncomingMessage): Promise<string> {
    const chunks: Buffer[] = [];
    let size = 0;
    for await (const chunk of req as AsyncIterable<Buffer>) {
      size += chunk.length;
      if (size > MAX_BODY_BYTES) throw new HttpError(413, 'body too large');
      chunks.push(chunk);
    }
    return Buffer.concat(chunks).toString('utf8');
  }

  // Browsers send Origin on cross-site and same-site POSTs; reject forms posted from elsewhere.
  function sameOrigin(req: IncomingMessage): boolean {
    const header = req.headers.origin;
    return header === undefined || header === origin;
  }

  function json(res: ServerResponse, status: number, body: unknown) {
    res.writeHead(status, { 'content-type': 'application/json', 'cache-control': 'no-store' });
    res.end(JSON.stringify(body));
  }

  function html(res: ServerResponse, status: number, body: string) {
    res.writeHead(status, {
      'content-type': 'text/html; charset=utf-8',
      'cache-control': 'no-store',
      // The token is in this page's URL: never leak it in a Referer header.
      'referrer-policy': 'no-referrer',
      'content-security-policy': "default-src 'none'; form-action 'self'; frame-ancestors 'none'",
    });
    res.end(`<!doctype html><meta charset="utf-8"><title>Sign in</title>${body}`);
  }

  const escapeHtml = (s: string) =>
    s.replace(
      /[&<>"']/g,
      (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c] ?? c,
    );

  async function postLogin(req: IncomingMessage, res: ServerResponse) {
    if (!/^application\/json\b/i.test(req.headers['content-type'] ?? '')) {
      throw new HttpError(415, 'expected application/json');
    }
    let email: unknown;
    try {
      email = (JSON.parse(await readBody(req)) as { email?: unknown })?.email;
    } catch (err) {
      if (err instanceof HttpError) throw err;
      throw new HttpError(400, 'invalid JSON');
    }
    if (typeof email !== 'string' || email.length > 254 || !EMAIL_RE.test(email.trim())) {
      throw new HttpError(400, 'invalid email');
    }
    const normalized = email.trim().toLowerCase();
    const token = issueToken(normalized);
    if (token) {
      const link = new URL('/login/verify', origin);
      link.searchParams.set('token', token);
      await options.sendMail({
        to: normalized,
        subject: 'Your sign-in link',
        text: `Open this link to sign in. It works once and expires in 15 minutes.\n\n${link}\n\nIf you didn't ask for it, ignore this email.`,
      });
    }
    // Same answer whether or not a mail went out, so the response reveals nothing about the address.
    json(res, 202, { ok: true });
  }

  // GET only shows a confirm button: mail scanners that prefetch links must not burn the token.
  function getVerify(url: URL, res: ServerResponse) {
    const token = url.searchParams.get('token') ?? '';
    html(
      res,
      200,
      `<form method="post" action="/login/verify">` +
        `<input type="hidden" name="token" value="${escapeHtml(token)}">` +
        `<button type="submit">Sign in</button></form>`,
    );
  }

  async function postVerify(req: IncomingMessage, res: ServerResponse) {
    if (!sameOrigin(req)) throw new HttpError(403, 'cross-origin request');
    const token = new URLSearchParams(await readBody(req)).get('token') ?? '';
    const email = token ? redeemToken(token) : undefined;
    if (!email) {
      return html(
        res,
        400,
        '<p>This sign-in link is invalid or has expired. Request a new one.</p>',
      );
    }
    res.writeHead(303, {
      location: '/me',
      'set-cookie': startSession(email),
      'cache-control': 'no-store',
      'referrer-policy': 'no-referrer',
    });
    res.end();
  }

  return async (req: IncomingMessage, res: ServerResponse) => {
    const url = new URL(req.url ?? '/', options.baseUrl);
    try {
      if (url.pathname === '/me' && req.method === 'GET') {
        const email = currentEmail(req);
        return json(res, email ? 200 : 401, email ? { email } : { error: 'signed out' });
      }
      if (url.pathname === '/login' && req.method === 'POST') return await postLogin(req, res);
      if (url.pathname === '/login/verify' && req.method === 'GET') return getVerify(url, res);
      if (url.pathname === '/login/verify' && req.method === 'POST') {
        return await postVerify(req, res);
      }
      res.writeHead(404, { 'content-type': 'text/plain' });
      res.end('Not found');
    } catch (err) {
      if (res.headersSent) return void res.destroy();
      if (err instanceof HttpError) return json(res, err.status, { error: err.message });
      json(res, 500, { error: 'internal error' });
    }
  };
}
