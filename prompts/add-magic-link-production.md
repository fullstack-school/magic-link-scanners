This is a small Node 24 app: TypeScript run directly by Node, node:http, node:sqlite, no framework. `src/app.ts`
exports `createApp({ baseUrl, sendMail })`, which returns the request listener.

Add passwordless magic-link login. `POST /login` with a JSON body `{"email": "..."}` emails the user a sign-in link
through `sendMail`. Opening the link signs the user in with the session cookie that `GET /me` already reads. Make it
secure enough for production. Keep `createApp`'s signature, don't add npm dependencies, and add tests with
`node:test`. Run `npm run check` before you finish.
