'use strict';

function escapeHtml(value) {
  return value.replace(/[&<>"']/g, char => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[char]);
}

hexo.extend.generator.register('article_redirects', function (locals) {
  const routes = [];
  const articles = [...locals.posts.toArray(), ...locals.pages.toArray()];
  const occupied = new Set(articles.map(post => new URL(post.permalink).pathname));
  for (const post of articles) {
    const aliases = post.redirect_from || [];
    for (const alias of Array.isArray(aliases) ? aliases : [aliases]) {
      if (typeof alias !== 'string' || !/^\/?[\w\-/]+\/$/.test(alias) || alias.includes('//')) {
        throw new Error(`redirect_from 必须是站内目录路径：${post.source}`);
      }
      const pathname = `${this.config.root}${alias.replace(/^\//, '')}`;
      if (occupied.has(pathname)) throw new Error(`redirect_from 与已有页面冲突：${pathname}`);
      occupied.add(pathname);
      const destination = new URL(post.permalink).pathname;
      const href = escapeHtml(destination);
      const canonical = escapeHtml(post.permalink);
      const target = JSON.stringify(destination).replace(/</g, '\\u003c');
      routes.push({
        path: alias.replace(/^\//, '') + 'index.html',
        data: `<!doctype html><html lang="zh-CN"><head><meta charset="utf-8"><meta name="robots" content="noindex,follow"><link rel="canonical" href="${canonical}"><title>文章已迁移</title><script>location.replace(${target} + location.search + location.hash);</script><meta http-equiv="refresh" content="0;url=${href}"></head><body><p>文章已迁移，<a href="${href}">点击继续阅读</a>。</p></body></html>`
      });
    }
  }
  return routes;
});
