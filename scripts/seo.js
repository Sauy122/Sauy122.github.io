'use strict';

// Asset-directory notes are not article landing pages.
hexo.extend.filter.register('before_generate', async function () {
  const pages = this.model('Page');
  await pages.update({ source: /^images\// }, { sitemap: false, robots: 'noindex,follow', indexing: false });
  return pages.update({ source: /^(?:tags|categories)\/index\.md$/ }, { sitemap: false, indexing: false });
});
