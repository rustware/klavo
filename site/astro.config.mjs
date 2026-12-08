import { defineConfig } from 'astro/config';
import { SITE_URL } from './src/site.config.mjs';

export default defineConfig({
  site: SITE_URL,
  trailingSlash: 'always',
  build: { format: 'directory' },
  // The homepage relies on whitespace in white-space: pre blocks that aren't <pre>s.
  compressHTML: false,
});
