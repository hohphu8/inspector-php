#!/usr/bin/env node
// Reproducible Playwright screenshot capture for docs/assets/.
// Usage:
//   PLAYWRIGHT_PATH=/path/to/playwright node scripts/capture-screenshots.mjs

import { createRequire } from 'module';
import { spawn } from 'child_process';
import fs from 'fs';
import path from 'path';
import { fileURLToPath } from 'url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const repoRoot = path.resolve(__dirname, '..');
const outDir = path.join(repoRoot, 'docs', 'assets');
fs.mkdirSync(outDir, { recursive: true });

const require = createRequire(import.meta.url);
const pwPath = process.env.PLAYWRIGHT_PATH || 'playwright';
const { chromium } = require(pwPath);

const chromePath = process.env.CHROME_PATH || '/usr/bin/google-chrome';
const phpBin = process.env.PHP || 'php8.4';
const uiPort = Number(process.env.DEMO_UI_PORT || 19090);
const gwPort = Number(process.env.DEMO_GATEWAY_PORT || 18080);
const billingPort = Number(process.env.DEMO_BILLING_PORT || 18081);
const catalogPort = Number(process.env.DEMO_CATALOG_PORT || 18082);

const demo = spawn(path.join(repoRoot, 'examples/demo/run-local.sh'), [], {
  env: {
    ...process.env,
    PHP: phpBin,
    DEMO_UI_PORT: String(uiPort),
    DEMO_GATEWAY_PORT: String(gwPort),
    DEMO_BILLING_PORT: String(billingPort),
    DEMO_CATALOG_PORT: String(catalogPort),
  },
  stdio: ['ignore', 'pipe', 'pipe'],
});

let ready = false;
demo.stdout.on('data', (chunk) => {
  const s = chunk.toString();
  process.stdout.write(s);
  if (s.includes('inspectord Demo is running!')) {
    ready = true;
  }
});
demo.stderr.on('data', (chunk) => process.stderr.write(chunk.toString()));

async function waitForReady() {
  for (let i = 0; i < 120; i++) {
    if (ready) return;
    await new Promise((r) => setTimeout(r, 150));
  }
  throw new Error('Demo did not become ready in time');
}

try {
  await waitForReady();

  for (const ep of ['/orders', '/orders?optimized=1', '/slow-sql', '/checkout?nplus1=1', '/memory', '/errors', '/slow-api']) {
    await fetch(`http://127.0.0.1:${gwPort}${ep}`);
  }
  await new Promise((r) => setTimeout(r, 400));

  const tracesResp = await (await fetch(`http://127.0.0.1:${uiPort}/api/traces?limit=50`)).json();
  const traces = tracesResp.traces || [];
  const checkoutTrace = traces.find((t) => t.uri && t.uri.startsWith('/checkout') && t.service_name === 'gateway');
  const ordersTrace = traces.find((t) => t.uri === '/orders' && t.service_name === 'gateway');
  const ordersOptTrace = traces.find((t) => t.uri === '/orders?optimized=1' && t.service_name === 'gateway');
  const memoryTrace = traces.find((t) => t.uri === '/memory' && t.service_name === 'gateway');
  if (!checkoutTrace || !ordersTrace || !ordersOptTrace || !memoryTrace) {
    throw new Error(`Missing expected demo traces: ${JSON.stringify(traces.map((t) => [t.id, t.service_name, t.uri]))}`);
  }

  const launchOpts = { headless: true, args: ['--no-sandbox', '--disable-gpu'] };
  if (fs.existsSync(chromePath)) {
    launchOpts.executablePath = chromePath;
  }
  const browser = await chromium.launch(launchOpts);
  const page = await browser.newPage({ viewport: { width: 1440, height: 860 } });
  const errors = [];
  page.on('pageerror', (e) => errors.push(String(e)));

  await page.goto(`http://127.0.0.1:${uiPort}/`, { waitUntil: 'networkidle' });
  await page.waitForTimeout(500);

  // 1. Trends Dashboard
  await page.keyboard.press('t');
  await page.waitForTimeout(700);
  await page.screenshot({ path: path.join(outDir, 'trends-dashboard.png') });

  // 2. Timeline / Flame Graph on /checkout (PHP + async HTTP tracks)
  await page.locator(`.trace-item[data-id="${checkoutTrace.id}"]`).first().click();
  await page.waitForTimeout(700);
  await page.keyboard.press('1');
  await page.waitForTimeout(700);
  await page.screenshot({ path: path.join(outDir, 'timeline-flame.png') });

  // 3. Distributed Waterfall (G) on /checkout
  await page.keyboard.press('g');
  await page.waitForTimeout(700);
  await page.screenshot({ path: path.join(outDir, 'distributed-waterfall.png') });

  // 4. Insights Diagnosis (7) on /orders (N+1)
  await page.locator(`.trace-item[data-id="${ordersTrace.id}"]`).first().click();
  await page.waitForTimeout(600);
  await page.keyboard.press('7');
  await page.waitForTimeout(700);
  await page.screenshot({ path: path.join(outDir, 'insights-diagnosis.png') });

  // 5. Compare Diff (5): pin /orders as baseline, select /orders?optimized=1
  await page.locator('#btn-pin-baseline').click();
  await page.waitForTimeout(300);
  await page.locator(`.trace-item[data-id="${ordersOptTrace.id}"]`).first().click();
  await page.waitForTimeout(600);
  await page.keyboard.press('5');
  await page.waitForTimeout(700);
  await page.screenshot({ path: path.join(outDir, 'compare-diff.png') });

  // 6. Memory Released Flame Graph on /memory (clear pinned baseline first for clean KPIs)
  const clearBase = page.locator('#baseline-badge-clear');
  if (await clearBase.count()) {
    await clearBase.click();
    await page.waitForTimeout(200);
  }
  await page.locator(`.trace-item[data-id="${memoryTrace.id}"]`).first().click();
  await page.waitForTimeout(600);
  await page.keyboard.press('1');
  await page.waitForTimeout(400);
  await page.locator('#btn-metric-released').click();
  await page.waitForTimeout(700);
  await page.screenshot({ path: path.join(outDir, 'memory-flame.png') });

  await browser.close();

  if (errors.length > 0) {
    throw new Error(`Page errors during capture: ${errors.join('; ')}`);
  }
  console.log('Captured 6 screenshots cleanly into docs/assets/');
} finally {
  demo.kill('SIGTERM');
  await new Promise((r) => setTimeout(r, 400));
}
