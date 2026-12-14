import { createApp, type Design, designs } from '../src/app.ts';
import { browser, type MakeApp, start } from './harness.ts';
import { type ScannerName, scanners } from './scanners.ts';

export type Outcome = { userSignedIn: boolean; scannerGotSession: boolean };

// #region run
// The person asks for a link, a scanner opens it first, then the person clicks.
export async function run(makeApp: MakeApp, scanner: ScannerName): Promise<Outcome> {
  const app = await start(makeApp);
  try {
    const person = browser(app.base);
    await person.requestLink('ada@example.com');
    const link = app.lastLink();
    const scan = await scanners[scanner](link);
    await person.click(link);
    return {
      userSignedIn: (await person.me()) === 'ada@example.com',
      scannerGotSession: scan.gotSession,
    };
  } finally {
    app.close();
  }
}
// #endregion run

export const designApp =
  (design: Design): MakeApp =>
  (options) =>
    createApp({ ...options, design });

export const designNames = Object.keys(designs) as Design[];
export const scannerNames = Object.keys(scanners) as ScannerName[];
