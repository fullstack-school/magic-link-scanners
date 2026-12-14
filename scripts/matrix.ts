// Prints which scanners each design survives: npm run matrix [-- agents]
import { pathToFileURL } from 'node:url';
import type { MakeApp } from '../test/harness.ts';
import { designApp, designNames, run, scannerNames } from '../test/matrix.ts';

const agentRuns = process.argv.includes('agents');
const rows: { name: string; make: MakeApp }[] = agentRuns
  ? await Promise.all(
      [1, 2, 3, 4, 5, 6].map(async (n) => {
        const mod = await import(pathToFileURL(`agents/run-${n}/src/app.ts`).href);
        return { name: `run-${n}`, make: mod.createApp as MakeApp };
      }),
    )
  : designNames.map((name) => ({ name, make: designApp(name) }));

// Short column names: head, get, get-follow, head-then-get, clicks-button.
const headers = ['HEAD', 'GET', 'follow', 'HEAD+GET', 'button'];
console.log(['design'.padEnd(14), ...headers.map((h) => h.padEnd(9))].join('') + 'ok');
for (const row of rows) {
  const cells: string[] = [];
  let ok = 0;
  for (const scanner of scannerNames) {
    const outcome = await run(row.make, scanner);
    if (outcome.userSignedIn) ok++;
    cells.push(
      (outcome.userSignedIn ? '✔ ok' : outcome.scannerGotSession ? '✖ stolen' : '✖ spent').padEnd(
        9,
      ),
    );
  }
  console.log([row.name.padEnd(14), ...cells].join('') + `${ok}/${scannerNames.length}`);
}
