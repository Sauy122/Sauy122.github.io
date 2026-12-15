'use strict';

const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const sharp = require('sharp');
const cheerio = require('cheerio');
const probe = require('probe-image-size');
const { imageSource } = require('../tools/image-source.cjs');

const variants = new Map();
const bodyVariants = new Map();
const dimensions = new Map();
let favicon;

const BODY_IMAGE_MIN_BYTES = 100 * 1024;
const BODY_IMAGE_MAX_WIDTH = 1600;

function localFile(url) {
  return imageSource(url, hexo.config, hexo.source_dir);
}

function imageSize(file) {
  const stat = fs.statSync(file);
  const key = `${file}:${stat.size}:${stat.mtimeMs}`;
  if (!dimensions.has(key)) {
    try {
      dimensions.set(key, probe.sync(fs.readFileSync(file)));
    } catch {
      dimensions.set(key, null);
    }
  }
  return dimensions.get(key);
}

hexo.extend.generator.register('optimized_images', async function (locals) {
  variants.clear();
  bodyVariants.clear();
  favicon = null;
  const covers = new Set();
  const bodyUrls = new Set();
  const collectBodyUrls = content => {
    if (!content) return;
    for (const match of content.matchAll(/(?:src|data-src)=["'](\/(?!\/)[^"']+\.(?:png|jpe?g|webp))["']/gi)) {
      bodyUrls.add(match[1]);
    }
  };
  locals.posts.forEach(post => {
    if (post.cover) covers.add(post.cover);
    collectBodyUrls(post.content);
  });
  locals.pages.forEach(page => {
    if (page.cover) covers.add(page.cover);
    collectBodyUrls(page.content);
  });
  if (this.config.avatar) covers.add(this.config.avatar);
  const routes = new Map();
  const cacheDir = path.join(this.base_dir, '.cache', 'image-variants');
  fs.mkdirSync(cacheDir, { recursive: true });

  async function encode(file, width, format) {
    const source = fs.readFileSync(file);
    const hash = crypto.createHash('sha256').update(source)
      .update(`rotate:${width}:${format}:q80:${sharp.versions.sharp}`).digest('hex').slice(0, 16);
    const name = `${hash}-${width}.${format}`;
    const route = `images/optimized/${name}`;
    const cached = path.join(cacheDir, name);
    if (!fs.existsSync(cached)) {
      let image = sharp(source).rotate().resize({ width, withoutEnlargement: true });
      image = format === 'png' ? image.png() : image.webp({ quality: 80 });
      fs.writeFileSync(cached, await image.toBuffer());
    }
    const buffer = fs.readFileSync(cached);
    routes.set(route, { path: route, data: buffer });
    const metadata = await sharp(buffer).metadata();
    return { src: this.config.root + route, width: metadata.width, height: metadata.height };
  }
  const encodeImage = encode.bind(this);

  for (const url of covers) {
    const file = localFile(url);
    if (!file || !/\.(jpe?g|png|webp)$/i.test(file)) continue;
    let metadata;
    try {
      metadata = await sharp(file).metadata();
    } catch {
      this.log.warn('封面文件无法解码，保留原路径: %s', url);
      continue;
    }
    if (metadata.pages > 1) continue;
    const naturalWidth = metadata.orientation >= 5 ? metadata.height : metadata.width;
    const widths = url === this.config.avatar ? [96, 192] : [480, 960, 1200];
    const sizes = [...new Set(widths.map(width => Math.min(width, naturalWidth)))];
    const images = [];
    for (const width of sizes) images.push(await encodeImage(file, width, 'webp'));
    variants.set(file, images);
  }

  for (const url of bodyUrls) {
    const file = localFile(url);
    if (!file || variants.has(file) || bodyVariants.has(file) || !/\.(jpe?g|png)$/i.test(file)) continue;
    let stat;
    try {
      stat = fs.statSync(file);
    } catch {
      continue;
    }
    if (stat.size < BODY_IMAGE_MIN_BYTES) continue;
    let metadata;
    try {
      metadata = await sharp(file).metadata();
    } catch {
      continue;
    }
    if (metadata.pages > 1) continue;
    const naturalWidth = metadata.orientation >= 5 ? metadata.height : metadata.width;
    const width = Math.min(BODY_IMAGE_MAX_WIDTH, naturalWidth);
    const encoded = await encodeImage(file, width, 'webp');
    const encodedRoute = encoded.src.slice(this.config.root.length);
    const encodedBytes = routes.get(encodedRoute)?.data.length || Infinity;
    if (encodedBytes < stat.size) {
      bodyVariants.set(file, encoded);
    } else {
      routes.delete(encodedRoute);
    }
  }

  const icon = localFile(this.config.favicon);
  if (icon && /\.(jpe?g|png|webp)$/i.test(icon)) favicon = await encodeImage(icon, 32, 'png');
  return [...routes.values()];
});

hexo.extend.filter.register('after_render:html', function (html) {
  if (!/<img\b|rel=["'](?:shortcut )?icon/i.test(html)) return html;
  const document = /<!doctype|<html[\s>]/i.test(html);
  const $ = cheerio.load(html, {}, document);
  let firstCover = true;
  $('img').each((_, element) => {
    const image = $(element);
    const url = image.attr('src') || image.attr('data-src');
    const file = localFile(url);
    const cover = image.closest('.post-cover, .post-card .cover').length > 0;
    const avatar = file && file === localFile(this.config.avatar);
    const eager = image.attr('no-lazy') !== undefined || avatar || (document && cover && firstCover);
    if (cover) firstCover = false;
    if (!image.attr('loading')) image.attr('loading', eager ? 'eager' : 'lazy');
    if (!image.attr('decoding')) image.attr('decoding', 'async');
    if (document && cover && eager) image.attr('fetchpriority', 'high');

    if (file) {
      let size = imageSize(file);
      const optimized = variants.get(file);
      if ((cover || avatar) && optimized?.length) {
        const selected = optimized.find(item => item.width >= (avatar ? 192 : 960)) || optimized[optimized.length - 1];
        image.attr('src', selected.src);
        image.attr('srcset', optimized.map(item => `${item.src} ${item.width}w`).join(', '));
        image.attr('sizes', avatar ? '48px' : '(max-width: 767px) calc(100vw - 32px), 640px');
        if (image.attr('data-src')) image.attr('data-src', selected.src);
        size = selected;
      } else if (url?.startsWith('/') && bodyVariants.has(file)) {
        const selected = bodyVariants.get(file);
        image.attr('src', selected.src);
        if (image.attr('data-src')) image.attr('data-src', selected.src);
        size = selected;
      }
      if (size?.width && size?.height && !image.attr('width') && !image.attr('height')) {
        image.attr('width', String(size.width));
        image.attr('height', String(size.height));
      }
    }
    if (!image.attr('alt')) {
      if (cover) image.attr('alt', image.closest('.post-card').find('.post-title').text() || '文章封面');
      else if (avatar) image.attr('alt', `${this.config.author} 的头像`);
    }
  });

  if (favicon) {
    $('link[rel="icon"], link[rel="shortcut icon"]').each((_, element) => {
      const icon = $(element);
      if (localFile(icon.attr('href')) === localFile(this.config.favicon)) {
        icon.attr('href', favicon.src).attr('type', 'image/png').attr('sizes', '32x32');
      }
    });
  }
  return $.html();
}, 30);
