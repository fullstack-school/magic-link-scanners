import type { IncomingMessage, RequestListener, ServerResponse } from 'node:http';
import { verify as confirm } from './designs/confirm.ts';
import { verify as confirmBound } from './designs/confirm-bound.ts';
import { verify as getRedeems } from './designs/get-redeems.ts';
import { verify as headGuard } from './designs/head-guard.ts';
import type { Verify } from './designs/types.ts';
import { cookies, page, readForm, redirect, sessionCookie } from './http.ts';
import { createStore, type Store } from './store.ts';

export const designs = {
  'get-redeems': getRedeems,
  'head-guard': headGuard,
  confirm,
  'confirm-bound': confirmBound,
} satisfies Record<string, Verify>;
export type Design = keyof typeof designs;

export type Mail = { to: string; subject: string; text: string };
export type AppOptions = {
  baseUrl: string;
  sendMail: (mail: Mail) => Promise<void> | void;
  design?: Design;
  now?: () => number;
};

export function createApp(options: AppOptions): RequestListener & { store: Store } {
  const store = createStore(options.now);
  const verify = designs[options.design ?? 'confirm-bound'];

  // #region login
  async function login(req: IncomingMessage, res: ServerResponse) {
    const email = ((await readForm(req)).get('email') ?? '').trim().toLowerCase();
    if (!/^[^\s@]+@[^\s@]+$/.test(email)) return page(res, 400, 'Enter an email address.');
    const { link, code, bind } = store.issue(email);
    const url = `${options.baseUrl}/auth/verify?token=${link}`;
    await options.sendMail({
      to: email,
      subject: 'Your sign-in link',
      text: `Sign in: ${url}\n\nOr type this code: ${code}\n\nBoth expire in 15 minutes.`,
    });
    // The browser that asked gets the binding secret; only its POST can redeem the link.
    page(res, 200, '<p>Check your email.</p>', {
      'set-cookie': `ml_bind=${bind}; Path=/auth; HttpOnly; Secure; SameSite=Lax; Max-Age=900`,
    });
  }
  // #endregion login

  async function code(req: IncomingMessage, res: ServerResponse) {
    const form = await readForm(req);
    const result = store.redeemCode(
      (form.get('email') ?? '').trim().toLowerCase(),
      form.get('code') ?? '',
    );
    if ('error' in result) return page(res, 400, '<p>That code did not work.</p>');
    redirect(res, '/', { 'set-cookie': sessionCookie(store.createSession(result.email)) });
  }

  const listener = async (req: IncomingMessage, res: ServerResponse) => {
    const url = new URL(req.url ?? '/', options.baseUrl);
    try {
      if (url.pathname === '/login' && req.method === 'POST') return await login(req, res);
      if (url.pathname === '/auth/verify') return await verify(store, req, res, url);
      if (url.pathname === '/auth/code' && req.method === 'POST') return await code(req, res);
      if (url.pathname === '/me' && req.method === 'GET') {
        const email = store.sessionEmail(cookies(req).sid);
        res.writeHead(email ? 200 : 401, { 'content-type': 'application/json' });
        return res.end(JSON.stringify(email ? { email } : { error: 'signed out' }));
      }
      page(res, 404, 'Not found');
    } catch {
      page(res, 500, 'Something went wrong');
    }
  };
  return Object.assign(listener, { store });
}
