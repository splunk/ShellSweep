// Build in a private staging directory, extract server-only templates, then publish static assets.
import {readFile,mkdir,rm,writeFile,rename} from 'node:fs/promises';
import assert from 'node:assert/strict';
const keys=['analysis','agents','settings'];
const build='.astro-build';
const generated=await Promise.all(keys.map(key=>readFile(build+'/server-template/'+key+'/index.html','utf8')));
for(let i=0;i<keys.length;i++)assert.ok(generated[i].includes('data-astro-workspace="'+keys[i]+'"'),'Missing generated workspace '+keys[i]);
await rm('server-templates',{force:true,recursive:true});
await mkdir('server-templates');
for(let i=0;i<keys.length;i++)await writeFile('server-templates/'+keys[i]+'.html',generated[i]);
await rm(build+'/server-template',{force:true,recursive:true});
await rm('dist',{force:true,recursive:true});
await rename(build,'dist');
console.log('Generated Astro-backed Jinja views kept outside public dist.');
