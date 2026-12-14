import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import { designApp, run } from './matrix.ts';

// For each design: which scanners leave the person able to sign in.
// "spent" means the person clicks after the scanner and lands on "expired".
const expected = {
  'get-redeems': {
    head: 'spent',
    get: 'spent',
    'get-follow': 'spent',
    'head-then-get': 'spent',
    'clicks-button': 'spent',
  },
  'head-guard': {
    head: 'ok',
    get: 'spent',
    'get-follow': 'spent',
    'head-then-get': 'spent',
    'clicks-button': 'spent',
  },
  confirm: {
    head: 'ok',
    get: 'ok',
    'get-follow': 'ok',
    'head-then-get': 'ok',
    'clicks-button': 'spent',
  },
  'confirm-bound': {
    head: 'ok',
    get: 'ok',
    'get-follow': 'ok',
    'head-then-get': 'ok',
    'clicks-button': 'ok',
  },
} as const;

for (const [design, row] of Object.entries(expected)) {
  describe(design, () => {
    for (const [scanner, want] of Object.entries(row)) {
      const name =
        want === 'ok'
          ? `${scanner}: the person still signs in, the scanner gets no session`
          : `${scanner}: the scanner spends the link and gets the session`;
      test(name, async () => {
        const outcome = await run(designApp(design as keyof typeof expected), scanner as never);
        assert.equal(outcome.userSignedIn, want === 'ok');
        assert.equal(outcome.scannerGotSession, want !== 'ok');
      });
    }
  });
}
