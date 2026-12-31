import assert from 'node:assert/strict';import {readFile,readdir} from 'node:fs/promises';
const html=await readFile('dist/index.html','utf8');
for(const label of ['Know what’s hiding.','Metadata ≠ detector result','Recent detections','Agent activity','/analysis','/agents','/settings','/ui/_astro/'])assert.ok(html.includes(label),label);
const assets=await readdir('dist/_astro');const js=(await Promise.all(assets.filter(f=>f.endsWith('.js')).map(f=>readFile('dist/_astro/'+f,'utf8')))).join('');
for(const endpoint of ['/ui/summary','/api/chart_data','/api/recent_detections','/api/agents'])assert.ok(js.includes(endpoint),endpoint);
assert.ok(!js.includes('/triage_with_ai'),'No automatic content submission');assert.ok(!js.includes('innerHTML'),'Render untrusted data as text');
console.log('Astro static assets, metadata-only API wiring and legacy navigation verified');
