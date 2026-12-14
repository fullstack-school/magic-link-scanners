import { page, redirect, sessionCookie } from '../http.ts';
import type { Verify } from './types.ts';

// What a coding agent writes by default: opening the link signs you in.
// Like Express's app.get(), it answers HEAD with the same handler.
// #region getRedeems
export const verify: Verify = async (store, req, res, url) => {
  if (req.method !== 'GET' && req.method !== 'HEAD') return page(res, 405, 'Method not allowed');
  const result = store.redeemLink(url.searchParams.get('token') ?? '');
  if ('error' in result) return redirect(res, '/login?error=expired');
  const sid = store.createSession(result.email);
  redirect(res, '/', { 'set-cookie': sessionCookie(sid) });
};
// #endregion getRedeems
