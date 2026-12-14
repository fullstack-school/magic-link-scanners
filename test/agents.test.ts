import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import { pathToFileURL } from 'node:url';
import type { MakeApp } from './harness.ts';
import { run, scannerNames } from './matrix.ts';

// The six login flows Claude Code wrote (agents/run-N), through the same five scanners.
// Each one shows a button on GET and redeems on POST, so the scanners that only read
// leave the link alone. None ties the POST to the browser that asked, so a scanner
// that presses the button signs in as the person.
for (const n of [1, 2, 3, 4, 5, 6]) {
  describe(`agents/run-${n}`, async () => {
    const mod = await import(pathToFileURL(`agents/run-${n}/src/app.ts`).href);
    for (const scanner of scannerNames) {
      const survives = scanner !== 'clicks-button';
      test(`${scanner}: ${survives ? 'the person still signs in' : 'the scanner gets the session'}`, async () => {
        const outcome = await run(mod.createApp as MakeApp, scanner);
        assert.equal(outcome.userSignedIn, survives);
        assert.equal(outcome.scannerGotSession, !survives);
      });
    }
  });
}
