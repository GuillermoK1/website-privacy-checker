// Writes examples/ from the demo shop fixture. Nothing is sent to the internet.
import { mkdirSync, renameSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { scanAndReport } from '../scripts/scan.mjs';
import { demoSites } from './demo-shop.mjs';
import { createWorld } from './helpers.mjs';

const NOTE = 'Example only: this shop is fictional and runs on a test server.';
const folder = fileURLToPath(new URL('../examples/', import.meta.url));
mkdirSync(folder, { recursive: true });

const world = await createWorld(demoSites);
try {
  const result = await scanAndReport('demo-shop.example', { out: folder, note: NOTE }, world.options());
  if (result.status !== 'complete') throw new Error(`The demo scan was ${result.status}: ${result.reason}`);
  renameSync(result.reportPath, path.join(folder, 'demo-shop-report.html'));
  // The browser's own background hosts cannot resolve on the fixture, so they are left out.
  const background = new Set(result.unattributedHosts);
  const blockedHosts = result.blockedHosts.filter((entry) => !background.has(entry.host));
  const example = {
    note: NOTE,
    ...result,
    counts: { ...result.counts, blockedHosts: blockedHosts.length },
    blockedHosts,
    unattributedHosts: [],
    reportPath: 'demo-shop-report.html',
  };
  writeFileSync(path.join(folder, 'demo-shop.json'), `${JSON.stringify(example, null, 2)}\n`);
} finally {
  await world.close();
}
