# magic-link-scanners

[![ci](https://github.com/fullstack-school/magic-link-scanners/actions/workflows/ci.yml/badge.svg)](https://github.com/fullstack-school/magic-link-scanners/actions/workflows/ci.yml) [![Node 24.7+](https://img.shields.io/badge/node-24.7%2B-2f6f4f)](https://nodejs.org) [![Article](https://img.shields.io/badge/article-fullstack.school-2f6f4f)](https://fullstack.school/magic-link-authentication/) [![Open in Codespaces](https://img.shields.io/badge/open_in-Codespaces-24292f?logo=github&logoColor=white)](https://codespaces.new/fullstack-school/magic-link-scanners)

Five ways an email scanner opens a magic link before the person does, replayed as tests against four sign-in designs and six that Claude Code wrote, to see whose click still signs in.

<!-- run compare -->
```console
$ npm run matrix --silent
design         head          get           get-follow    head-then-get clicks-button signs in
get-redeems    ✖ stolen      ✖ stolen      ✖ stolen      ✖ stolen      ✖ stolen      0/5
head-guard     ✔ ok          ✖ stolen      ✖ stolen      ✖ stolen      ✖ stolen      1/5
confirm        ✔ ok          ✔ ok          ✔ ok          ✔ ok          ✖ stolen      4/5
confirm-bound  ✔ ok          ✔ ok          ✔ ok          ✔ ok          ✔ ok          5/5
```

`✖ stolen`: the scanner spent the link and got the session cookie, and the person's own click landed on "expired".

## What it shows

Read the write-up: [Magic link authentication: why the link expired before you clicked](https://fullstack.school/magic-link-authentication/).

- A link that a GET redeems survives none of the five scanner patterns, and every one of them leaves with the person's session cookie, HEAD included.
- Answering HEAD with 200 (the Auth.js workaround) saves the link from a HEAD and from nothing else. Microsoft's scanner sends a GET.
- A confirm page (GET shows a button, POST redeems) survives four. Six fresh Claude Code agents all wrote one, from a plain prompt and from one that asked for production security, and all six lose to a scanner that presses the button. Binding the POST to a cookie set on the browser that asked survives all five.

## Run it

```bash
git clone https://github.com/fullstack-school/magic-link-scanners.git && cd magic-link-scanners
npm install
npm test                       # 123 tests: the designs, the agents' flows, the agents' own tests
npm run matrix                 # the table above
npm run matrix -- agents       # the same five scanners against agents/run-1 to run-6
```

## Use it in your project

The GET shows a button and spends nothing; the POST redeems only with the cookie `POST /login` set on the browser that asked. Anything else gets a form for the emailed code:

<!-- include: src/designs/confirm-bound.ts#confirmBound -->
```ts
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
```

Then copy `test/scanners.ts` and `test/harness.ts` and point `run()` at your own app: the scanners only need the link from the email.

## How it works

| File | What it does |
|---|---|
| `src/app.ts` | `POST /login` (link, code and binding cookie), `/auth/verify`, `/auth/code`, `GET /me` |
| `src/store.ts` | node:sqlite: hashed link, code and binding secret, single-use `UPDATE`, 15-minute expiry, 5 code attempts |
| `src/designs/` | The four ways to answer the link: `get-redeems`, `head-guard`, `confirm`, `confirm-bound` |
| `test/scanners.ts` | The five scanner patterns: HEAD, GET, GET following redirects, HEAD then a second client's GET, a browser that presses the button |
| `test/harness.ts` | Starts an app, keeps its email, and a cookie-jar browser that clicks the way a person does |
| `agents/base/` | The app each agent started from; `prompts/` holds the two prompts word for word |
| `agents/run-N/` | What each agent wrote, unchanged: runs 1 to 3 got the production prompt, 4 to 6 the plain one |

## What the tests prove

- `test/matrix.test.ts`: each of the 20 design and scanner pairs, whether the person still signs in and whether the scanner got a session.
- `test/agents.test.ts`: the six agent-written flows survive the four scanners that only read, and hand the session to the one that presses the button.
- `test/tokens.test.ts`: no raw link, code or binding secret in the database; two simultaneous POSTs give one session; 15 minutes and one millisecond is expired, 14 minutes works; a used link fails; another device gets the code form and the code works; five wrong codes lock it; when a GET redeems, the scanner kills the emailed code too; the confirm page has no script and sends `Referrer-Policy: no-referrer`.

## Limits

The scanners are the request patterns from public bug reports and vendor docs, replayed with `fetch`, not the products themselves. The button-pressing scanner is a cookie-jar client that submits the page's form; no source shows a mail scanner doing that, and a sandbox that renders pages could. Binding to the asking browser means a link opened on another device needs the code. Agent runs: Claude Opus 5.5 as Claude Code subagents, 14 Dec 2026, six runs.

MIT licence. Questions and corrections: [open an issue](https://github.com/fullstack-school/magic-link-scanners/issues).
