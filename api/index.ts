import type { Request, Response } from 'express';
import { createAegisApp } from '../src/app.js';

let appPromise: ReturnType<typeof createAegisApp> | null = null;

export default async function handler(req: Request, res: Response) {
  if (!appPromise) {
    appPromise = createAegisApp({ storePath: null, seed: true });
  }
  const { app } = await appPromise;
  return app(req, res);
}
