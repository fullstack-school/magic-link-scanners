import { escapeHtml, page, readForm, redirect, sessionCookie } from '../http.ts';
import type { Verify } from './types.ts';

// GET and HEAD only read: they show a button and spend nothing. The POST
// from that button redeems. No script submits the form for the user.
// #region confirm
export const verify: Verify = async (store, req, res, url) => {
  if (req.method === 'GET' || req.method === 'HEAD') {
    const token = url.searchParams.get('token') ?? '';
    const state = store.peek(token);
    if ('error' in state) return page(res, 410, '<p>This link has expired. Ask for a new one.</p>');
    return page(
      res,
      200,
      `<form method="post" action="/auth/verify">
        <input type="hidden" name="token" value="${escapeHtml(token)}">
        <button>Sign in as ${escapeHtml(state.email)}</button>
      </form>`,
    );
  }
  if (req.method !== 'POST') return page(res, 405, 'Method not allowed');
  const form = await readForm(req);
  const result = store.redeemLink(form.get('token') ?? '');
  if ('error' in result) return redirect(res, '/login?error=expired');
  const sid = store.createSession(result.email);
  redirect(res, '/', { 'set-cookie': sessionCookie(sid) });
};
// #endregion confirm
