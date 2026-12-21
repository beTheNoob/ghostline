// Clicks through every dashboard page and action in headless Chrome and
// checks the result through the API. Usage: node ui-check.js <url-with-token> <shots-dir>
const puppeteer = require('puppeteer-core');
const [,, url, outDir] = process.argv;
const token = url.split('token=')[1];
const base = url.split('/#')[0];
const wait = ms => new Promise(r => setTimeout(r, ms));
let pass = 0, fail = 0;
const ok = (c, m) => { c ? pass++ : fail++; console.log((c ? 'PASS  ' : 'FAIL  ') + m); };
const api = async p => (await fetch(base + p, { headers: { Authorization: 'Bearer ' + token } })).json();
(async () => {
  const b = await puppeteer.launch({ executablePath: process.env.CHROME || '/usr/bin/google-chrome', args: ['--no-sandbox'], defaultViewport: { width: 1440, height: 900, deviceScaleFactor: 2 } });
  const p = await b.newPage();
  const errs = [], reqs = [];
  p.on('pageerror', e => errs.push(String(e)));
  p.on('console', m => { if (m.type() === 'error') errs.push(m.text()); });
  p.on('response', r => { if (r.url().includes('/api/')) reqs.push([r.request().method(), r.url().replace(base, ''), r.status()]); });
  const clickText = async (sel, text) => p.evaluate((sel, text) => { const el = [...document.querySelectorAll(sel)].find(e => e.textContent.trim().includes(text) && e.offsetParent !== null); if (el) { el.click(); return true; } return false; }, sel, text);
  const shot = async n => { await wait(800); await p.screenshot({ path: `${outDir}/${n}.png` }); };

  await p.goto(url, { waitUntil: 'networkidle0' }); await wait(2000);
  ok(await p.evaluate(() => !location.hash.includes('token')), 'token removed from the address bar after login');
  ok(await p.$eval('#tiles', e => e.textContent.includes('Open alerts')), 'overview tiles render');
  await shot('01-overview');

  // Map, live then history.
  await p.evaluate(() => setTab('map')); await wait(1500);
  const liveNodes = await p.$$eval('#map g', g => g.length);
  ok(liveNodes > 0, `map draws nodes (${liveNodes} svg groups)`);
  await shot('02-map');
  await p.evaluate(() => { const s = document.querySelector('#slider'); s.value = 5; s.dispatchEvent(new Event('input', { bubbles: true })); });
  await wait(2000);
  ok(reqs.some(r => r[1].startsWith('/api/map?at=') && r[2] === 200), 'time slider loads a past map (/api/map?at=...)');
  ok(!(await p.$eval('#slider-time', e => e.textContent.startsWith('Live'))), 'slider label leaves "Live" when scrubbed back');
  await shot('03-map-history');
  await p.click('#replay-btn'); await wait(2500);
  const replaying = await p.$eval('#replay-btn', e => e.textContent);
  ok(!replaying.includes('▶ Replay'), `replay starts (button now "${replaying.trim()}")`);
  await p.click('#replay-btn'); await wait(500);
  await p.click('#live-btn'); await wait(1500);
  ok(await p.$eval('#slider-time', e => e.textContent.startsWith('Live')), 'Live button returns to the live map');

  // Inbox: approve with a note, then reopen; reject; snooze.
  const alerts = await api('/api/alerts?status=open');
  const app = alerts.find(a => a.title.startsWith('New app: sync-agent'));
  await p.evaluate(() => setTab('inbox')); await wait(1000);
  await p.evaluate(id => openAlert(id), app.id); await wait(1500);
  await shot('04-inbox-detail');
  await p.type('#alert-view input[placeholder^="Note"]', 'UI check: our backup sync tool');
  ok(await clickText('#alert-view button', 'Approve'), 'Approve button clicked');
  await wait(1500);
  let a = (await api('/api/alerts/' + app.id)).alert;
  ok(a.status === 'approved', `alert #${app.id} is approved (status ${a.status})`);
  ok(/^dashboard \(/.test(a.decided_by || ''), `decided_by is set by the server: "${a.decided_by}"`);
  ok(a.note === 'UI check: our backup sync tool', 'note saved with the decision');
  await shot('05-approved');
  ok(await clickText('#alert-view button', 'Reopen'), 'Reopen button clicked'); await wait(1500);
  a = (await api('/api/alerts/' + app.id)).alert; ok(a.status === 'open', `reopened (status ${a.status})`);
  const other = alerts.find(x => x.title.startsWith('Process running from a hidden path'));
  ok(!!other, 'a second open alert to snooze and reject');
  await p.evaluate(id => openAlert(id), other.id); await wait(1200);
  ok(await clickText('#alert-view button', 'Snooze'), 'Snooze button clicked'); await wait(1500);
  a = (await api('/api/alerts/' + other.id)).alert; ok(a.status === 'snoozed', `snoozed (status ${a.status})`);
  await p.evaluate(id => openAlert(id), other.id); await wait(1200);
  await clickText('#alert-view button', 'Reopen'); await wait(1000);
  await p.evaluate(id => openAlert(id), other.id); await wait(1200);
  ok(await clickText('#alert-view button', 'Reject'), 'Reject button clicked'); await wait(1500);
  a = (await api('/api/alerts/' + other.id)).alert; ok(a.status === 'rejected', `rejected (status ${a.status})`);

  // Describe a program from the alert panel.
  await p.evaluate(id => openAlert(id), app.id); await wait(1500);
  ok(await clickText('#alert-view button', 'Describe this program') || await clickText('#alert-view button', 'Edit your team'), 'describe button opens the editor');
  await p.evaluate(() => { const t = document.querySelector('#alert-view .describe textarea'); t.value = 'Syncs /srv to backup. Set from the UI check.'; });
  ok(await clickText('#alert-view button', 'Save description'), 'Save description clicked'); await wait(1500);
  const ex = await api('/api/explain?key=app:sync-agent');
  ok((ex.note && ex.note.text || '').includes('Set from the UI check'), 'description saved and served by /api/explain');

  // Test alert button.
  await p.evaluate(() => setTab('inbox')); await wait(800);
  const before = reqs.length;
  await p.click('#alert-test-btn'); await wait(2500);
  ok(reqs.slice(before).some(r => r[1] === '/api/alert-test' && r[2] === 200), 'Send test alert posts /api/alert-test (200)');

  // Timeline: select commands and make a runbook, then export both formats.
  await p.evaluate(() => setTab('timeline')); await wait(1500);
  await shot('06-timeline');
  const n = await p.$$eval('#timeline input[type=checkbox]', cs => { cs.slice(0, 3).forEach(c => c.click()); return Math.min(3, cs.length); });
  ok(n > 0, `ticked ${n} commands in the timeline`);
  const rbBefore = (await api('/api/runbooks')).length;
  await p.click('#tl-runbook'); await wait(2500);
  const rbs = await api('/api/runbooks');
  ok(rbs.length === rbBefore + 1, `runbook created from the timeline (${rbBefore} -> ${rbs.length})`);
  await shot('07-runbook');
  const r0 = reqs.length;
  await clickText('#rb-editor button', 'Export Markdown'); await wait(1500);
  await clickText('#rb-editor button', 'Export script'); await wait(1500);
  const ex2 = reqs.slice(r0).filter(r => r[1].includes('/export'));
  ok(ex2.length >= 2 && ex2.every(r => r[2] === 200), `both exports return 200 (${ex2.map(r => r[1]).join(', ')})`);

  // Health page and theme.
  await p.evaluate(() => setTab('doctor')); await wait(1500);
  ok(await p.$eval('#doctor', e => e.textContent.includes('eBPF')), 'health page lists the checks');
  ok(await p.$eval('#doctor', e => /Audit log[\s\S]*intact/.test(e.textContent)), 'health page shows the audit log chain intact');
  await shot('08-health');
  await p.evaluate(() => setTab('overview')); await wait(800);
  const t0 = await p.evaluate(() => document.documentElement.dataset.theme);
  await p.click('#theme-btn'); await wait(800);
  const t1 = await p.evaluate(() => document.documentElement.dataset.theme);
  ok(t0 !== t1, `theme toggles (${t0} -> ${t1})`);
  await shot('09-overview-' + t1);

  // Wrong token shows the login box, not data.
  const p2 = await b.newPage();
  await p2.goto(base + '/#token=wrong', { waitUntil: 'networkidle0' }); await wait(1500);
  ok(await p2.$eval('#login', e => e.offsetParent !== null || !e.classList.contains('hidden')), 'a wrong token shows the login box');

  const bad = reqs.filter(r => r[2] >= 500);
  ok(bad.length === 0, `no 5xx API responses (${reqs.length} requests)`);
  ok(errs.length === 0, `no JavaScript errors${errs.length ? ': ' + errs.slice(0, 3).join(' | ') : ''}`);
  console.log(`UI CHECK: ${pass} passed, ${fail} failed`);
  await b.close();
  process.exit(fail ? 1 : 0);
})().catch(e => { console.log('FAIL  crashed: ' + e.message); process.exit(1); });
