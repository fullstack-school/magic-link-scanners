import { createHash, randomBytes, timingSafeEqual } from 'node:crypto';
import { DatabaseSync } from 'node:sqlite';

export const LINK_TTL_MS = 15 * 60 * 1000;
export const MAX_CODE_ATTEMPTS = 5;

export const sha256 = (value: string) => createHash('sha256').update(value).digest('hex');
export const randomToken = () => randomBytes(32).toString('base64url');
const randomCode = () => String(randomBytes(4).readUInt32BE() % 1_000_000).padStart(6, '0');

export type LoginRequest = { link: string; code: string; bind: string };
export type Failure = { error: 'invalid' | 'expired' | 'used' | 'browser' };
export type Redeemed = { email: string } | Failure;

type Row = {
  id: number;
  email: string;
  code_hash: string;
  bind_hash: string;
  created_at: number;
  used_at: number | null;
  attempts: number;
};

export function createStore(now: () => number = Date.now) {
  const db = new DatabaseSync(':memory:');
  db.exec(`
    create table login_requests (
      id integer primary key,
      email text not null,
      link_hash text not null unique,
      code_hash text not null,
      bind_hash text not null,
      created_at integer not null,
      used_at integer,
      attempts integer not null default 0
    );
    create table sessions (id_hash text primary key, email text not null);
  `);

  // #region issue
  // One login request: a link token, a 6-digit code and a browser-binding secret.
  // Only their SHA-256 hashes are stored; the raw values go into the email and a cookie.
  function issue(email: string): LoginRequest {
    const req = { link: randomToken(), code: randomCode(), bind: randomToken() };
    db.prepare(
      `insert into login_requests (email, link_hash, code_hash, bind_hash, created_at)
       values (?, ?, ?, ?, ?)`,
    ).run(email, sha256(req.link), sha256(req.code), sha256(req.bind), now());
    return req;
  }
  // #endregion issue

  const byLink = (link: string) =>
    db.prepare('select * from login_requests where link_hash = ?').get(sha256(link)) as
      | Row
      | undefined;

  function check(row: Row | undefined): Failure | Row {
    if (!row) return { error: 'invalid' };
    if (row.used_at !== null) return { error: 'used' };
    if (now() - row.created_at > LINK_TTL_MS) return { error: 'expired' };
    return row;
  }

  // Read-only: what a GET may do. Says whether the link would work, spends nothing.
  function peek(link: string): Redeemed {
    const row = check(byLink(link));
    return 'error' in row ? row : { email: row.email };
  }

  // #region spend
  // Single use: the UPDATE only matches a row nobody has used, so two
  // concurrent redeems can't both succeed. changes === 1 means we won.
  function spend(row: Row): Redeemed {
    const result = db
      .prepare('update login_requests set used_at = ? where id = ? and used_at is null')
      .run(now(), row.id);
    return result.changes === 1 ? { email: row.email } : { error: 'used' };
  }
  // #endregion spend

  function redeemLink(link: string, bind?: string): Redeemed {
    const row = check(byLink(link));
    if ('error' in row) return row;
    if (bind !== undefined && !sameHash(sha256(bind), row.bind_hash)) return { error: 'browser' };
    return spend(row);
  }

  function redeemCode(email: string, code: string): Redeemed {
    const row = check(
      db
        .prepare(
          'select * from login_requests where email = ? and used_at is null order by id desc limit 1',
        )
        .get(email) as Row | undefined,
    );
    if ('error' in row) return row;
    if (row.attempts >= MAX_CODE_ATTEMPTS) return { error: 'invalid' };
    if (!sameHash(sha256(code), row.code_hash)) {
      db.prepare('update login_requests set attempts = attempts + 1 where id = ?').run(row.id);
      return { error: 'invalid' };
    }
    return spend(row);
  }

  function createSession(email: string): string {
    const id = randomToken();
    db.prepare('insert into sessions (id_hash, email) values (?, ?)').run(sha256(id), email);
    return id;
  }

  function sessionEmail(id: string | undefined): string | undefined {
    if (!id) return undefined;
    const row = db.prepare('select email from sessions where id_hash = ?').get(sha256(id)) as
      | { email: string }
      | undefined;
    return row?.email;
  }

  const dump = () => JSON.stringify(db.prepare('select * from login_requests').all());

  return { issue, peek, redeemLink, redeemCode, createSession, sessionEmail, dump };
}

export type Store = ReturnType<typeof createStore>;

function sameHash(a: string, b: string) {
  return a.length === b.length && timingSafeEqual(Buffer.from(a), Buffer.from(b));
}
