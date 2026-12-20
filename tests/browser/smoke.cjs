// Test-only Playwright dependency. The report itself needs no Node.js or network.
const assert = require('node:assert/strict');
const fs = require('node:fs/promises');
const os = require('node:os');
const path = require('node:path');
const { pathToFileURL } = require('node:url');
const { chromium } = require('playwright');

(async () => {
    const temp = await fs.mkdtemp(path.join(os.tmpdir(), 'isr-browser-'));
    const browser = await chromium.launch({
        headless: true,
        ...(process.env.CHROMIUM_PATH ? { executablePath: process.env.CHROMIUM_PATH } : {}),
    });
    try {
        const sample = path.resolve(__dirname, '../../examples/SampleReport.html');
        const html = await fs.readFile(sample, 'utf8');
        const re = /(<script id="evidence" type="application\/octet-stream">)\s*([^<]+)<\/script>/;
        const match = html.match(re);
        assert.ok(match, 'Expected embedded evidence');
        const data = JSON.parse(Buffer.from(match[2].trim(), 'base64').toString('utf8'));
        const attack = '<img id="injected" src=x onerror="window.__injected=true">';
        data.Readiness[0].Title = attack;
        data.Readiness[0].Reference = 'javascript:window.__injected=true';
        const payload = Buffer.from(JSON.stringify(data), 'utf8').toString('base64');
        const fixture = path.join(temp, 'report.html');
        await fs.writeFile(fixture, html.replace(re, (_, opening) => `${opening}${payload}</script>`));
        const context = await browser.newContext({ viewport: { width: 1440, height: 900 }, offline: true });
        const page = await context.newPage();
        const errors = [];
        const externalRequests = [];
        page.on('pageerror', (error) => errors.push(error.message));
        page.on('request', (request) => {
            if (/^https?:/i.test(request.url())) externalRequests.push(request.url());
        });
        await page.goto(pathToFileURL(fixture).href);
        assert.equal(await page.locator('#pageTitle').textContent(), 'Assessment overview');
        for (const id of ['overview', 'readiness', 'findings', 'groups', 'policies', 'filters', 'enrollment', 'compliance', 'rbac', 'coverage']) {
            await page.locator(`#nav-${id}`).click();
            assert.ok(await page.locator(`#${id}`).isVisible(), `${id} must be visible`);
        }
        await page.locator('#nav-readiness').click();
        await page.getByLabel('Search action plan').fill('injected');
        assert.equal(await page.getByRole('heading', { name: attack, exact: true }).count(), 1);
        assert.equal(await page.locator('#injected').count(), 0);
        assert.equal(await page.locator('a[href^="javascript:"]').count(), 0);
        assert.equal(await page.evaluate(() => Boolean(window.__injected)), false);
        await page.getByLabel('Search action plan').fill('');
        await page.getByLabel('Readiness status').selectOption({ label: 'Manual' });
        assert.ok(await page.locator('#readiness .action-card.manual').count() > 0);
        await page.locator('#theme').click();
        assert.ok(await page.locator('body').evaluate((body) => body.classList.contains('dark')));
        await page.setViewportSize({ width: 390, height: 844 });
        assert.ok(await page.locator('#pageTitle').isVisible());
        assert.deepEqual(errors, [], 'No uncaught JavaScript errors');
        assert.deepEqual(externalRequests, [], 'No external asset requests');
        console.log('Offline report browser smoke passed: 10 sections, search, filters, theme, mobile, injection, network.');
    } finally {
        await browser.close();
        await fs.rm(temp, { recursive: true, force: true });
    }
})().catch((error) => {
    console.error(error);
    process.exitCode = 1;
});
