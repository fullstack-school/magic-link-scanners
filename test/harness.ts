import { once } from 'node:events';
import { createServer, type RequestListener } from 'node:http';
import type { AddressInfo } from 'node:net';

export type Mail = { to: string; subject: string; text: string };
export type MakeApp = (options: {
  baseUrl: string;
  sendMail: (mail: Mail) => void;
}) => RequestListener;

// Starts an app on a free port and keeps every email it sends.
export async function start(makeApp: MakeApp) {
  let listener: RequestListener = (_req, res) => res.end();
  const server = createServer((req, res) => listener(req, res));
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  const base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  const outbox: Mail[] = [];
  listener = makeApp({ baseUrl: base, sendMail: (mail) => void outbox.push(mail) });
  return {
    base,
    outbox,
    lastLink: () => outbox.at(-1)?.text.match(/https?:\/\/\S+/)?.[0] ?? '',
    lastCode: () => outbox.at(-1)?.text.match(/\b\d{6}\b/)?.[0] ?? '',
    close: () => server.close(),
  };
}

// A browser: a cookie jar, redirects followed by hand, forms submitted
// the way a person clicking the only button on the page would.
export function browser(base: string) {
  const jar = new Map<string, string>();
  const keep = (res: Response) => {
    for (const c of res.headers.getSetCookie()) {
      const [pair] = c.split(';');
      const i = pair.indexOf('=');
      const value = pair.slice(i + 1);
      if (/Max-Age=0/i.test(c) || value === '') jar.delete(pair.slice(0, i));
      else jar.set(pair.slice(0, i), value);
    }
  };
  const cookie = () => [...jar].map(([k, v]) => `${k}=${v}`).join('; ');

  async function go(url: string, init: RequestInit = {}): Promise<Response> {
    // Like a browser submitting a form on the page it is on: same-origin headers on a POST.
    const sameOrigin: Record<string, string> =
      init.method === 'POST' ? { origin: base, 'sec-fetch-site': 'same-origin' } : {};
    let res = await fetch(new URL(url, base), {
      ...init,
      redirect: 'manual',
      headers: { ...(init.headers as Record<string, string>), ...sameOrigin, cookie: cookie() },
    });
    keep(res);
    for (let hops = 0; res.status >= 300 && res.status < 400 && hops < 5; hops++) {
      res = await fetch(new URL(res.headers.get('location') ?? '/', base), {
        redirect: 'manual',
        headers: { cookie: cookie() },
      });
      keep(res);
    }
    return res;
  }

  async function submitForm(html: string, fill: Record<string, string> = {}) {
    const action = html.match(/<form[^>]*action="([^"]+)"/)?.[1] ?? '';
    const fields = new URLSearchParams();
    for (const m of html.matchAll(/<input[^>]*name="([^"]+)"(?:[^>]*value="([^"]*)")?/g)) {
      fields.set(m[1], fill[m[1]] ?? m[2] ?? '');
    }
    return go(action, {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: fields.toString(),
    });
  }

  return {
    jar,
    go,
    submitForm,
    requestLink: (email: string) =>
      go('/login', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ email }),
      }),
    // A person opens the link and, if the page has a button, clicks it.
    async click(link: string) {
      const res = await go(link);
      const html = await res.text();
      return html.includes('<form') ? submitForm(html) : res;
    },
    async me() {
      const res = await go('/me');
      return res.status === 200 ? ((await res.json()) as { email: string }).email : null;
    },
  };
}
