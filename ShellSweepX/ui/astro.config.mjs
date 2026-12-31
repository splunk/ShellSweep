import { defineConfig } from 'astro/config';
export default defineConfig({ output:'static', compressHTML:false, outDir:'./.astro-build', base:'/ui', trailingSlash:'always', build:{ format:'directory' } });
