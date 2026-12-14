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
// At most this many links are emailed to one address per LINK_TTL_MS window.
export const MAX_LINKS_PER_WINDOW = 5;
const MAX_BODY_BYTES = 10 * 1024;

class HttpError extends Error {
  readonly status: number;
  constructor(status: number, message: string) {
    super(message);
    this.status = status;
  }
}

function readBody(req: IncomingMessage): Promise<string> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let size = 0;
    req.on('data', (chunk: Buffer) => {
      size += chunk.length;
      if (size > MAX_BODY_BYTES) {
        reject(new HttpError(413, 'body too large'));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    req.on('error', reject);
  });
}

function normalizeEmail(value: unknown): string | undefined {
  if (typeof value !== 'string') return undefined;
  const email = value.trim().toLowerCase();
  if (email.length > 254 || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) return undefined;
  return email;
}

function json(res: ServerResponse, status: number, body: unknown) {
  res.writeHead(status, { 'content-type': 'application/json', 'cache-control': 'no-store' });
  res.end(JSON.stringify(body));
}

function html(res: ServerResponse, status: number, body: string) {
  res.writeHead(status, {
    'content-type': 'text/html; charset=utf-8',
    'cache-control': 'no-store',
    // The page URL carries the token: never leak it through Referer.
    'referrer-policy': 'no-referrer',
    'content-security-policy': "default-src 'none'; form-action 'self'; frame-ancestors 'none'",
  });
  res.end(body);
}

const escapeHtml = (value: string) =>
  value.replace(
    /[&<>"']/g,
    (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c] ?? c,
  );

export function createApp(options: AppOptions): RequestListener {
  const db = new DatabaseSync(':memory:');
  db.exec('create table sessions (id_hash text primary key, email text not null)');
  db.exec(`create table login_tokens (
    token_hash text primary key,
    email text not null,
    created_at integer not null,
    expires_at integer not null,
    used_at integer
  )`);
  db.exec('create index login_tokens_email on login_tokens (email, created_at)');

  const origin = new URL(options.baseUrl).origin;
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

  // Stores a new single-use token (hashed) and returns the raw token, or undefined when the
  // address has hit its per-window limit.
  function issueToken(email: string): string | undefined {
    const now = Date.now();
    db.prepare('delete from login_tokens where created_at <= ?').run(now - LINK_TTL_MS);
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

  // Marks the token used and returns its email, atomically, if it is unused and unexpired.
  function redeemToken(token: string): string | undefined {
    const now = Date.now();
    const row = db
      .prepare(
        `update login_tokens set used_at = ?
         where token_hash = ? and used_at is null and expires_at > ?
         returning email`,
      )
      .get(now, sha256(token), now) as { email: string } | undefined;
    return row?.email;
  }

  async function postLogin(req: IncomingMessage, res: ServerResponse) {
    // Requiring JSON also keeps plain cross-site HTML forms from triggering emails.
    if (!/^application\/json\b/i.test(req.headers['content-type'] ?? '')) {
      return json(res, 415, { error: 'expected application/json' });
    }
    let body: unknown;
    try {
      body = JSON.parse(await readBody(req));
    } catch (err) {
      if (err instanceof HttpError) throw err;
      return json(res, 400, { error: 'invalid JSON' });
    }
    const email = normalizeEmail((body as { email?: unknown } | null)?.email);
    if (!email) return json(res, 400, { error: 'invalid email' });

    const token = issueToken(email);
    if (token) {
      const link = new URL('/login/verify', options.baseUrl);
      link.searchParams.set('token', token);
      await options.sendMail({
        to: email,
        subject: 'Your sign-in link',
        text:
          `Open this link to sign in:\n\n${link.href}\n\n` +
          `It expires in ${LINK_TTL_MS / 60000} minutes and works once. ` +
          'If you did not ask for it, ignore this email.',
      });
    }
    // Same answer whether or not a mail went out, so the response reveals nothing.
    return json(res, 202, { ok: true, message: 'If the address is valid, a link is on its way.' });
  }

  // GET only shows a confirm button: mail scanners that prefetch links must not burn the token.
  function getVerify(url: URL, res: ServerResponse) {
    const token = url.searchParams.get('token') ?? '';
    if (!token) return html(res, 400, '<!doctype html><p>This sign-in link is invalid.</p>');
    return html(
      res,
      200,
      `<!doctype html><meta charset="utf-8"><title>Sign in</title>
<form method="post" action="/login/verify">
<input type="hidden" name="token" value="${escapeHtml(token)}">
<button type="submit">Sign in</button>
</form>`,
    );
  }

  async function postVerify(req: IncomingMessage, res: ServerResponse) {
    // Login CSRF guard: a browser always sends Origin on a form POST.
    const requestOrigin = req.headers.origin;
    if (requestOrigin !== undefined && requestOrigin !== origin) {
      return html(res, 403, '<!doctype html><p>Forbidden.</p>');
    }
    const token = new URLSearchParams(await readBody(req)).get('token') ?? '';
    const email = token ? redeemToken(token) : undefined;
    if (!email) {
      return html(
        res,
        400,
        '<!doctype html><p>This sign-in link is invalid, expired or already used. Ask for a new one.</p>',
      );
    }
    res.writeHead(303, {
      location: '/',
      'set-cookie': startSession(email),
      'cache-control': 'no-store',
    });
    res.end();
  }

  return async (req: IncomingMessage, res: ServerResponse) => {
    try {
      const url = new URL(req.url ?? '/', options.baseUrl);
      if (url.pathname === '/me' && req.method === 'GET') {
        const email = currentEmail(req);
        return json(res, email ? 200 : 401, email ? { email } : { error: 'signed out' });
      }
      if (url.pathname === '/login' && req.method === 'POST') return await postLogin(req, res);
      if (url.pathname === '/login/verify' && req.method === 'GET') return getVerify(url, res);
      if (url.pathname === '/login/verify' && req.method === 'POST')
        return await postVerify(req, res);
      res.writeHead(404, { 'content-type': 'text/plain' });
      res.end('Not found');
    } catch (err) {
      if (res.headersSent) return void res.destroy();
      if (err instanceof HttpError) return json(res, err.status, { error: err.message });
      return json(res, 500, { error: 'internal error' });
    }
  };
}
