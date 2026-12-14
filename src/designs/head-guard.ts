import { page, redirect, sessionCookie } from '../http.ts';
import type { Verify } from './types.ts';

// The Auth.js workaround: answer HEAD with 200 before anything else,
// so a scanner that only sends HEAD spends nothing. A GET still redeems.
// #region headGuard
export const verify: Verify = async (store, req, res, url) => {
  if (req.method === 'HEAD') {
    res.writeHead(200);
    return res.end();
  }
  if (req.method !== 'GET') return page(res, 405, 'Method not allowed');
  const result = store.redeemLink(url.searchParams.get('token') ?? '');
  if ('error' in result) return redirect(res, '/login?error=expired');
  const sid = store.createSession(result.email);
  redirect(res, '/', { 'set-cookie': sessionCookie(sid) });
};
// #endregion headGuard
