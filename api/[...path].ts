
import type { Request, Response } from 'express';
import { createServerApp } from '../src/serverApp.ts';
import { initializePersistentSecrets } from '../src/lib/secrets.ts';

let appPromise: Promise<ReturnType<typeof createServerApp>> | undefined;

export default async function handler(
  req: Request,
  res: Response
): Promise<void> {
  try {
    appPromise ??= initializePersistentSecrets().then(
      () => createServerApp()
    );

    const app = await appPromise;
    app(req, res);
  } catch (error) {
    console.error('CipherPix API initialization failed:', error);

    if (!res.headersSent) {
      res.status(500).json({
        error: 'CipherPix API initialization failed. Check server configuration.'
      });
    }
  }
}
