'use strict';

const cheerio = require('cheerio');

hexo.extend.filter.register('after_render:html', function (html) {
  if (!this.theme.config.plugins?.fancybox?.enable || !html.includes('md-text') || !/<!doctype|<html[\s>]/i.test(html)) return html;
  const $ = cheerio.load(html);
  $('.md-text.content img:not([class])').each((_, element) => {
    const image = $(element);
    if (image.closest('a, button, pre, code, .tag-plugin, .no-fancybox, [data-fancybox]').length || image.is('[no-fancybox]')) return;
    const src = image.attr('src');
    // Keep existing links, theme widgets and non-image protocols unchanged.
    if (!src || !/^(?:https?:\/\/|\/(?!\/))/i.test(src)) return;
    const link = $('<a></a>').attr({
      class: 'article-image',
      href: src,
      'data-fancybox': 'article',
      'aria-label': '查看原图'
    });
    image.wrap(link);
  });
  return $.html();
}, 40);
