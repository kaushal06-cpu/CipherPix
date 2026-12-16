import 'dotenv/config';
import express from 'express';
import fs from 'node:fs';
import path from 'node:path';
import { assertDatabaseConfiguredForProduction, isDatabaseConfigured } from './src/db/index.ts';
import { checkDatabaseReady } from './src/db/queries.ts';
import { initializePersistentSecrets } from './src/lib/secrets.ts';
import { createServerApp } from './src/serverApp.ts';

const PORT = Number(process.env['PORT']) || 3000;

async function startServer() {
  const isProd = process.env['NODE_ENV'] === 'production';
  const strictProd = process.env['STRICT_PRODUCTION_CHECKS'] === 'true';

  if (isProd && strictProd) {
    assertDatabaseConfiguredForProduction();
    const dbReady = await checkDatabaseReady();
    if (!dbReady) {
      throw new Error('PostgreSQL readiness check failed during production startup.');
    }
  } else if (isProd && isDatabaseConfigured()) {
    const dbReady = await checkDatabaseReady();
    if (!dbReady) {
      console.warn(
        '[CipherPix] PostgreSQL check failed on startup; verify DATABASE_URL connectivity.',
      );
    }
  }

  await initializePersistentSecrets();
  const app = createServerApp();

  if (!isProd) {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(process.cwd(), 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req, res) => {
      const indexFile = path.join(distDir, 'index.html');
      if (fs.existsSync(indexFile)) {
        res.sendFile(indexFile);
      } else {
        res.status(404).send('Frontend build missing. Run "npm run build" first.');
      }
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`CipherPix server running on http://0.0.0.0:${PORT}`);
  });
}

startServer().catch((err) => {
  console.error('Failed to start server:', err);
  process.exit(1);
});
