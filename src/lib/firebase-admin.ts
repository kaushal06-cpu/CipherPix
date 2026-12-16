import fs from 'node:fs';
import path from 'node:path';
import { getApp, getApps, initializeApp } from 'firebase-admin/app';
import { getAuth } from 'firebase-admin/auth';

function resolveFirebaseProjectId(): string | undefined {
  const fromEnv = process.env['FIREBASE_PROJECT_ID']?.trim();
  if (fromEnv) return fromEnv;

  const candidates = [
    path.resolve(process.cwd(), 'firebase-applet-config.json'),
    ...(import.meta.dirname
      ? [path.resolve(import.meta.dirname, '../../firebase-applet-config.json')]
      : []),
  ];

  for (const filePath of candidates) {
    try {
      if (fs.existsSync(filePath)) {
        const parsed = JSON.parse(fs.readFileSync(filePath, 'utf8')) as {
          projectId?: string;
        };
        if (parsed.projectId?.trim()) {
          return parsed.projectId.trim();
        }
      }
    } catch {
      // Ignore malformed/unreadable config files and try next candidate
    }
  }

  return undefined;
}

const projectId = resolveFirebaseProjectId();
const adminApp = getApps().length
  ? getApp()
  : initializeApp(projectId ? { projectId } : {});

export const adminAuth = getAuth(adminApp);
