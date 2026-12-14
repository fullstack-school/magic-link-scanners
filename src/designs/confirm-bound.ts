import { cookies, escapeHtml, page, readForm, redirect, sessionCookie } from '../http.ts';
import type { Verify } from './types.ts';

const codeForm = `<form method="post" action="/auth/code">
  <p>Open the link in the browser where you asked for it, or type the code from the email.</p>
  <input name="email" type="email" autocomplete="email" required>
  <input name="code" inputmode="numeric" autocomplete="one-time-code" required>
  <button>Sign in</button>
</form>`;

// The confirm page, and the POST also needs the cookie set by the browser
// that asked for the link. A scanner that submits the form has no cookie,
// so it gets the code form and the link stays unspent.
// #region confirmBound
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
  const result = store.redeemLink(form.get('token') ?? '', cookies(req).ml_bind ?? '');
  if ('error' in result && result.error === 'browser') return page(res, 403, codeForm);
  if ('error' in result) return redirect(res, '/login?error=expired');
  const sid = store.createSession(result.email);
  redirect(res, '/', { 'set-cookie': [sessionCookie(sid), 'ml_bind=; Path=/auth; Max-Age=0'] });
};
// #endregion confirmBound
