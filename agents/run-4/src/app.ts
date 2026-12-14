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
export const LOGIN_TOKEN_TTL_MS = 15 * 60 * 1000;
// How many unexpired links one address may hold; further requests send nothing.
export const MAX_PENDING_LOGINS = 3;
const MAX_BODY_BYTES = 4096;
const TOKEN_PATTERN = /^[A-Za-z0-9_-]{43}$/;
const EMAIL_PATTERN = /^[^\s@<>()[\]\\,;:"]+@[^\s@<>()[\]\\,;:"]+\.[^\s@<>()[\]\\,;:"]+$/;

class HttpError extends Error {
  readonly status: number;
  constructor(status: number, message: string) {
    super(message);
    this.status = status;
  }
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

function sendJson(res: ServerResponse, status: number, body: unknown) {
  res.writeHead(status, { 'content-type': 'application/json', 'cache-control': 'no-store' });
  res.end(JSON.stringify(body));
}

function sendHtml(res: ServerResponse, status: number, html: string) {
  res.writeHead(status, {
    'content-type': 'text/html; charset=utf-8',
    'cache-control': 'no-store',
    // The page URL carries the token: never leak it to other sites.
    'referrer-policy': 'no-referrer',
    'content-security-policy': "default-src 'none'; form-action 'self'; frame-ancestors 'none'",
  });
  res.end(html);
}

const page = (title: string, body: string) =>
  `<!doctype html><html><head><meta charset="utf-8"><title>${title}</title></head><body>${body}</body></html>`;

const invalidLinkPage = page(
  'Link expired',
  '<p>This sign-in link is invalid, expired or already used. Request a new one.</p>',
);

export function createApp(options: AppOptions): RequestListener {
  const db = new DatabaseSync(':memory:');
  db.exec('create table sessions (id_hash text primary key, email text not null)');
  db.exec(`create table login_tokens (
    token_hash text primary key,
    email text not null,
    expires_at integer not null
  )`);
  db.exec('create index login_tokens_email on login_tokens (email)');

  const baseUrl = new URL(options.baseUrl);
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

  // Stores a single-use token (only its hash) and returns the link, or undefined when
  // the address already holds too many pending links.
  function issueLoginLink(email: string): string | undefined {
    const now = Date.now();
    db.prepare('delete from login_tokens where expires_at <= ?').run(now);
    const { pending } = db
      .prepare('select count(*) as pending from login_tokens where email = ?')
      .get(email) as { pending: number };
    if (pending >= MAX_PENDING_LOGINS) return undefined;
    const token = randomBytes(32).toString('base64url');
    db.prepare('insert into login_tokens (token_hash, email, expires_at) values (?, ?, ?)').run(
      sha256(token),
      email,
      now + LOGIN_TOKEN_TTL_MS,
    );
    const link = new URL('/login/verify', baseUrl);
    link.searchParams.set('token', token);
    return link.href;
  }

  // Consumes a token atomically. Returns the email it was issued for, or undefined.
  function redeemLoginToken(token: string): string | undefined {
    if (!TOKEN_PATTERN.test(token)) return undefined;
    const row = db
      .prepare('delete from login_tokens where token_hash = ? returning email, expires_at')
      .get(sha256(token)) as { email: string; expires_at: number } | undefined;
    if (!row || row.expires_at <= Date.now()) return undefined;
    // Signing in once retires every other link sent to this address.
    db.prepare('delete from login_tokens where email = ?').run(row.email);
    return row.email;
  }

  async function handleLoginRequest(req: IncomingMessage, res: ServerResponse) {
    // Requiring JSON keeps plain cross-site HTML forms from triggering emails.
    if (!/^application\/json\b/i.test(req.headers['content-type'] ?? '')) {
      return sendJson(res, 415, { error: 'expected application/json' });
    }
    let email: unknown;
    try {
      email = (JSON.parse(await readBody(req)) as { email?: unknown } | null)?.email;
    } catch (error) {
      if (error instanceof HttpError) throw error;
      return sendJson(res, 400, { error: 'invalid JSON' });
    }
    if (typeof email !== 'string') return sendJson(res, 400, { error: 'email is required' });
    const normalized = email.trim().toLowerCase();
    if (normalized.length > 254 || !EMAIL_PATTERN.test(normalized)) {
      return sendJson(res, 400, { error: 'invalid email' });
    }

    const link = issueLoginLink(normalized);
    if (link) {
      try {
        await options.sendMail({
          to: normalized,
          subject: 'Your sign-in link',
          text: `Open this link to sign in. It expires in ${LOGIN_TOKEN_TTL_MS / 60000} minutes and works once.\n\n${link}\n\nIf you didn't ask to sign in, ignore this email.`,
        });
      } catch (error) {
        console.error('sendMail failed', error);
        return sendJson(res, 502, { error: 'could not send email' });
      }
    }
    // Same answer whether or not a mail went out, so the response reveals nothing.
    return sendJson(res, 202, { ok: true });
  }

  // GET only shows a confirm button: mail scanners and link previews that prefetch
  // the URL must not burn the token or sign anyone in.
  function handleVerifyPage(url: URL, res: ServerResponse) {
    const token = url.searchParams.get('token') ?? '';
    if (!TOKEN_PATTERN.test(token)) return sendHtml(res, 400, invalidLinkPage);
    return sendHtml(
      res,
      200,
      page(
        'Sign in',
        `<form method="post" action="/login/verify"><input type="hidden" name="token" value="${token}"><button type="submit">Sign in</button></form>`,
      ),
    );
  }

  async function handleVerify(req: IncomingMessage, res: ServerResponse) {
    // Login CSRF: refuse a cross-site form that would sign the victim into another account.
    const origin = req.headers.origin;
    const site = req.headers['sec-fetch-site'];
    if ((origin && origin !== baseUrl.origin) || (site && site !== 'same-origin')) {
      return sendHtml(res, 403, page('Forbidden', '<p>Cross-site request refused.</p>'));
    }
    const token = new URLSearchParams(await readBody(req)).get('token') ?? '';
    const email = redeemLoginToken(token);
    if (!email) return sendHtml(res, 400, invalidLinkPage);
    res.writeHead(303, {
      location: '/',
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
        res.writeHead(email ? 200 : 401, { 'content-type': 'application/json' });
        return res.end(JSON.stringify(email ? { email } : { error: 'signed out' }));
      }
      if (url.pathname === '/login' && req.method === 'POST') {
        return await handleLoginRequest(req, res);
      }
      if (url.pathname === '/login/verify' && req.method === 'GET') {
        return handleVerifyPage(url, res);
      }
      if (url.pathname === '/login/verify' && req.method === 'POST') {
        return await handleVerify(req, res);
      }
    } catch (error) {
      if (error instanceof HttpError) return sendJson(res, error.status, { error: error.message });
      console.error(error);
      return sendJson(res, 500, { error: 'internal error' });
    }
    res.writeHead(404, { 'content-type': 'text/plain' });
    res.end('Not found');
  };
}
