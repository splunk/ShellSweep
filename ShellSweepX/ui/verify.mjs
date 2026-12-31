import assert from 'node:assert/strict';import {readFile,readdir} from 'node:fs/promises';
const html=await readFile('dist/index.html','utf8');
for(const label of ['Know what’s hiding.','Metadata ≠ detector result','Recent detections','Agent activity','/analysis','/agents','/settings','/ui/_astro/'])assert.ok(html.includes(label),label);
const assets=await readdir('dist/_astro');const js=(await Promise.all(assets.filter(f=>f.endsWith('.js')).map(f=>readFile('dist/_astro/'+f,'utf8')))).join('');
for(const endpoint of ['/ui/summary','/api/chart_data','/api/recent_detections','/api/agents'])assert.ok(js.includes(endpoint),endpoint);
assert.ok(!js.includes('/triage_with_ai'),'No automatic content submission');assert.ok(!js.includes('innerHTML'),'Render untrusted data as text');
console.log('Astro static assets, metadata-only API wiring and legacy navigation verified');

import { access } from 'node:fs/promises';
await assert.rejects(access('dist/server-template'),'Jinja source must never be public');
const views={analysis:['upload-form','search-form','triageWithAI'],agents:['agent-table','config-form','agents.js'],settings:['gpt_api_key','claude_api_key','yara-rules-list','/save_settings','{{ settings.gpt_api_key }}']};
for(const [key,markers] of Object.entries(views)){
 const html=await readFile('server-templates/'+key+'.html','utf8');
 assert.ok(html.includes('data-astro-workspace="'+key+'"'),key);
 for(const marker of markers)assert.ok(html.includes(marker),key+' missing '+marker);
 const source=await readFile('../templates/'+key+'.html','utf8');
 const scripts=source.match(/<script(?:\s[^>]*)?>[\s\S]*?<\/script>/g)||[];
 for(const script of scripts)assert.ok(html.includes(script),key+' original action script changed');
}
console.log('All Astro server workspace templates preserve original scripts and stay outside public assets');
