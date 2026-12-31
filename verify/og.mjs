// Makes site/og.jpg, the picture that a shared link shows, from the real first screen. Run: node verify/og.mjs
import { writeFileSync } from 'node:fs';
import { launch, serve, wait } from './browser.mjs';

const site = await serve(new URL('../site', import.meta.url));
const browser = await launch();
const page = await browser.page({ width: 1200, height: 630 });
await page.goto(site.url);
await page.eval(() => {
  const style = document.createElement('style');
  style.textContent = `
    .site-header, .gate-bar, .gate-note, .hero-actions, .facts, .hero .lead { display: none !important; }
    .hero-grid { align-content: center !important; min-height: 630px !important; padding: 0 !important; width: 1080px !important; }
    .hero h1 { margin: 0 !important; font-size: 92px !important; }
    .gate-scene { -webkit-mask: none !important; mask: none !important; }
    .hero h1::before { content: 'firestore-guard-mcp'; display: block; margin-bottom: 28px; color: #ff9a52; font: 700 30px/1 'JetBrains Mono'; letter-spacing: -0.03em; }
  `;
  document.head.append(style);
});
await wait(11_000); // Long enough for the open gate to do its damage.
const { data } = await page.send('Page.captureScreenshot', { format: 'jpeg', quality: 86 });
writeFileSync(new URL('../site/og.jpg', import.meta.url), Buffer.from(data, 'base64'));
await browser.close();
site.close();
