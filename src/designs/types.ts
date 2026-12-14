import type { IncomingMessage, ServerResponse } from 'node:http';
import type { Store } from '../store.ts';

export type Verify = (
  store: Store,
  req: IncomingMessage,
  res: ServerResponse,
  url: URL,
) => Promise<unknown>;
