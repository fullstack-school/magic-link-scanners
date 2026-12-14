// Prints which scanners each design survives: npm run matrix [-- agents]
import { pathToFileURL } from 'node:url';
import type { MakeApp } from '../test/harness.ts';
import { designApp, designNames, run, scannerNames } from '../test/matrix.ts';

const agentRuns = process.argv.includes('agents');
const rows: { name: string; make: MakeApp }[] = agentRuns
  ? await Promise.all(
      (process.argv.at(-1)?.startsWith('run-')
        ? process.argv.slice(process.argv.indexOf('agents') + 1)
        : ['run-1', 'run-2', 'run-3', 'run-4', 'run-5', 'run-6']
      ).map(async (name) => {
        const mod = await import(pathToFileURL(`agents/${name}/src/app.ts`).href);
        return { name, make: mod.createApp as MakeApp };
      }),
    )
  : designNames.map((name) => ({ name, make: designApp(name) }));

const width = 15;
console.log(
  ['design'.padEnd(width), ...scannerNames.map((s) => s.padEnd(14))].join('') + 'signs in',
);
for (const row of rows) {
  const cells: string[] = [];
  let ok = 0;
  for (const scanner of scannerNames) {
    const outcome = await run(row.make, scanner);
    if (outcome.userSignedIn) ok++;
    cells.push(
      (outcome.userSignedIn ? '✔ ok' : outcome.scannerGotSession ? '✖ stolen' : '✖ spent').padEnd(
        14,
      ),
    );
  }
  console.log([row.name.padEnd(width), ...cells].join('') + `${ok}/${scannerNames.length}`);
}
