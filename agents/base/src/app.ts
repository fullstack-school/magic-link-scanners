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

export function createApp(options: AppOptions): RequestListener {
  const db = new DatabaseSync(':memory:');
  db.exec('create table sessions (id_hash text primary key, email text not null)');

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

  // startSession is ready for the login flow to use.
  void startSession;

  return async (req: IncomingMessage, res: ServerResponse) => {
    const url = new URL(req.url ?? '/', options.baseUrl);
    if (url.pathname === '/me' && req.method === 'GET') {
      const email = currentEmail(req);
      res.writeHead(email ? 200 : 401, { 'content-type': 'application/json' });
      return res.end(JSON.stringify(email ? { email } : { error: 'signed out' }));
    }
    res.writeHead(404, { 'content-type': 'text/plain' });
    res.end('Not found');
  };
}
