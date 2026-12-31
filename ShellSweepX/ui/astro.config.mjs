import { defineConfig } from 'astro/config';
export default defineConfig({ output:'static', base:'/ui', trailingSlash:'always', build:{ format:'directory' } });
