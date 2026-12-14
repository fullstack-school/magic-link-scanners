import { browser } from './harness.ts';

// What a scanner got back: did any response hand it a session cookie?
export type Scan = { gotSession: boolean };

const sessionIn = (res: Response) => res.headers.getSetCookie().some((c) => /^sid=[^;]+/.test(c));

// #region scanners
// Five ways a mail scanner or link checker opens a link before the person does.
// None of them has the cookies of the browser that asked for the link.
export const scanners = {
  // Safe Links' check as Auth.js describes it
  head: async (link: string): Promise<Scan> => {
    const res = await fetch(link, { method: 'HEAD', redirect: 'manual' });
    return { gotSession: sessionIn(res) };
  },
  // A plain GET that reads the first response
  get: async (link: string): Promise<Scan> => {
    const res = await fetch(link, { redirect: 'manual' });
    await res.text();
    return { gotSession: sessionIn(res) };
  },
  // A GET that follows redirects to see where the link ends up
  'get-follow': async (link: string): Promise<Scan> => {
    const s = browser(new URL(link).origin);
    await s.go(link);
    return { gotSession: s.jar.has('sid') };
  },
  // A HEAD, then a second client's GET, as in the supabase/auth #713 logs
  'head-then-get': async (link: string): Promise<Scan> => {
    const head = await fetch(link, { method: 'HEAD', redirect: 'manual' });
    const res = await fetch(link, {
      redirect: 'manual',
      headers: { 'user-agent': 'Python/3.11 aiohttp/3.9.5' },
    });
    await res.text();
    return { gotSession: sessionIn(head) || sessionIn(res) };
  },
  // A sandbox that renders the page and presses the button it finds
  'clicks-button': async (link: string): Promise<Scan> => {
    const s = browser(new URL(link).origin);
    await s.click(link);
    return { gotSession: s.jar.has('sid') };
  },
};
// #endregion scanners

export type ScannerName = keyof typeof scanners;
