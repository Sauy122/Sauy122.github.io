'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const yaml = require('js-yaml');
const cheerio = require('cheerio');
const sharp = require('sharp');
const Hexo = require('hexo');

test('a fresh build produces working SEO, categories and optimized image routes', async () => {
  process.env.STELLAR_VERSION_CHECKED = '1';
  const temp = fs.mkdtempSync(path.join(os.tmpdir(), 'sauy-blog-test-'));
  const hexo = new Hexo(process.cwd(), { output: temp, silent: true });
  await hexo.init();
  hexo.public_dir = path.join(temp, 'public') + path.sep;
  hexo.config.public_dir = hexo.public_dir;
  try {
    await hexo.call('generate', { force: true, bail: true });
    const read = file => fs.readFileSync(path.join(hexo.public_dir, file), 'utf8');
    const $ = cheerio.load(read('index.html'));
    assert.equal($('html').attr('lang'), 'zh-CN');
    assert.equal($('link[rel="canonical"]').attr('href'), 'https://sauy.top/');
    assert.equal($('meta[property="og:url"]').attr('content'), 'https://sauy.top/');
    assert.ok($('a[href="/categories/"]').length);
    assert.equal($('a[href="/atom.xml"]').length, 0);

    const covers = $('.post-cover img').toArray();
    assert.equal(covers.length, 10);
    let optimizedBytes = 0;
    covers.forEach((element, index) => {
      const image = $(element);
      assert.match(image.attr('src'), /^\/images\/optimized\/.*\.webp$/);
      assert.ok(Number(image.attr('width')) > 0 && Number(image.attr('height')) > 0);
      assert.ok(image.attr('srcset'));
      assert.equal(image.attr('loading'), index === 0 ? 'eager' : 'lazy');
      assert.equal(image.attr('fetchpriority'), index === 0 ? 'high' : undefined);
      optimizedBytes += fs.statSync(path.join(hexo.public_dir, image.attr('src'))).size;
      for (const variant of image.attr('srcset').split(', ')) {
        assert.ok(fs.existsSync(path.join(hexo.public_dir, variant.split(' ')[0])));
      }
    });
    assert.ok(optimizedBytes < 1000000, `Homepage covers too large: ${optimizedBytes}`);
    const icon = $('link[rel="icon"], link[rel="shortcut icon"]').attr('href');
    assert.ok(fs.statSync(path.join(hexo.public_dir, icon)).size < 10000);

    for (const file of fs.readdirSync('source/_posts').filter(file => file.endsWith('.md'))) {
      const text = fs.readFileSync(path.join('source/_posts', file), 'utf8');
      const frontmatter = yaml.load(text.match(/^---\r?\n([\s\S]*?)\r?\n---/)[1]);
      assert.ok(typeof frontmatter.description === 'string' && frontmatter.description.trim().length > 0, file);
      assert.equal(frontmatter.categories.length, 1, file);
    }
    assert.equal(hexo.locals.get('categories').length, 5);
    assert.ok(fs.existsSync(path.join(hexo.public_dir, 'categories/index.html')));

    const article = cheerio.load(read('2026/09/18/BTC系统解析/index.html'));
    assert.equal(new URL(article('link[rel="canonical"]').attr('href')).origin, 'https://sauy.top');
    assert.match(article('meta[name="description"]').attr('content'), /Merkle Proof/);
    article('.md-text.content img[src]').each((_, element) => {
      assert.equal(article(element).attr('loading'), 'lazy');
    });

    const writeup = cheerio.load(read('2026/11/12/四川省赛2026 WRITEUP-web部分/index.html'));
    const content = writeup('.md-text.content');
    assert.equal(writeup('h1').length, 1, 'The theme already renders the article title');
    assert.deepEqual(content.find('h2').map((_, e) => writeup(e).text()).get(), ['Day1 CTF', 'Day2 AWDP', '结语']);
    assert.ok(content.find('h3').toArray().some(e => writeup(e).text() === 'FIX'));
    assert.ok(content.text().includes('<?xmftypavif'));
    assert.ok(content.find('h2#结语').nextAll('p').length > 0, 'Closing paragraphs must still render as Markdown');
    assert.equal(content.find('img').length, 6);
    content.find('img').each((_, element) => {
      assert.match(writeup(element).attr('src'), /^https:\/\/raw\.githubusercontent\.com\/Sauy122\/Sauy122\.github\.io\/master\/images\/sichuan2026\//);
      assert.ok(Number(writeup(element).attr('width')) > 0 && Number(writeup(element).attr('height')) > 0);
      assert.equal(writeup(element).parent().attr('data-fancybox'), 'article');
      assert.equal(writeup(element).parent().attr('href'), writeup(element).attr('src'));
    });
    assert.equal(content.find('form, script, style, svg').length, 0, 'Challenge markup must remain inside code examples');
    assert.match(writeup('title').text(), /四川省赛 Web WriteUp/);
    assert.equal(writeup('h1').text(), '深信服杯-2026年四川省大学生信息安全技术大赛');
    assert.match(writeup('meta[name="description"]').attr('content'), /Day1 CTF.*Day2 AWDP/);
    const schema = JSON.parse(writeup('script[type="application/ld+json"]').text());
    assert.equal(schema.description, writeup('meta[name="description"]').attr('content'));
    assert.ok(Array.isArray(schema.image) && schema.image.length > 0);
    assert.ok(schema.image.every(url => new URL(url).protocol === 'https:'));
    assert.equal(schema.thumbnailUrl, 'https://sauy.top/images/sed.jpeg');

    for (const page of [writeup, article, cheerio.load(read('about/index.html'))]) {
      const comments = page('#comments');
      assert.equal(comments.length, 1);
      assert.equal(comments.find('.cmt-title').text().trim(), '留言与讨论');
      const giscus = comments.find('#giscus');
      assert.equal(giscus.attr('src'), 'https://giscus.app/client.js');
      assert.equal(giscus.attr('data-repo'), 'Sauy122/Sauy122.github.io');
      assert.equal(giscus.attr('data-repo-id'), 'R_kgDOOU0_tg');
      assert.equal(giscus.attr('data-category-id'), 'DIC_kwDOOU0_ts4DK-zf');
      assert.equal(giscus.attr('data-mapping'), 'pathname');
      assert.equal(giscus.attr('data-lang'), 'zh-CN');
      assert.equal(giscus.attr('data-strict'), '1');
      assert.equal(giscus.attr('data-loading'), 'eager');
      assert.ok(page.html().includes('util.viewportLazyload(el, load_discus, false)'));
      assert.equal(page('head link[rel="preconnect"][href="https://giscus.app"]').length, 1);
    }
    assert.equal($('#comments').length, 0, 'The homepage should not create an article discussion');

    const htb = cheerio.load(read('2026/11/16/HTB-Practice/index.html'));
    assert.equal(htb('link[rel="canonical"]').attr('href'), 'https://sauy.top/2026/11/16/HTB-Practice/');
    const screenshots = htb('.md-text.content img');
    assert.ok(screenshots.length >= 29);
    screenshots.each((_, element) => {
      const image = htb(element);
      assert.ok(Number(image.attr('width')) > 0 && Number(image.attr('height')) > 0, image.attr('src'));
      assert.equal(image.parent().attr('data-fancybox'), 'article');
      assert.equal(image.parent().attr('href'), image.attr('src'));
      assert.equal(image.attr('loading'), 'lazy');
    });
    assert.equal($('.article-image').length, 0, 'Homepage covers must keep their existing links');
    const redirect = cheerio.load(read('2026/09/15/HTB-Practice/index.html'));
    assert.equal(redirect('link[rel="canonical"]').attr('href'), 'https://sauy.top/2026/11/16/HTB-Practice/');
    assert.equal(redirect('meta[name="robots"]').attr('content'), 'noindex,follow');
    assert.match(redirect('script').text(), /location\.search \+ location\.hash/);
    assert.equal(redirect('a').attr('href'), '/2026/11/16/HTB-Practice/');
    const fixedPost = hexo.locals.get('posts').findOne({ source: '_posts/HTB-Practice.md' });
    assert.equal(hexo.execFilterSync('post_permalink', { __permalink: fixedPost.__permalink, date: fixedPost.date.clone().add(1, 'day') }, { context: hexo }), '/2026/11/16/HTB-Practice/');

    for (const file of ['images/3.JPG', 'images/wweweewqewqewqew.jpg']) {
      const data = fs.readFileSync(path.join(hexo.public_dir, file));
      const metadata = await sharp(data).metadata();
      assert.ok(metadata.width > 0 && metadata.height > 0);
      await sharp(data).raw().toBuffer();
    }

    const fixture = '<!doctype html><html><body><div class="md-text content"><p><img src="/images/3.JPG" alt="截图"></p><p><a href="/about/"><img src="/images/3.JPG"></a></p><div class="tag-plugin image"><img src="/images/3.JPG"></div><p class="no-fancybox"><img src="/images/3.JPG"></p><p><img no-fancybox src="/images/3.JPG"></p></div></body></html>';
    const gallery = cheerio.load(hexo.execFilterSync('_after_html_render', fixture, { context: hexo }));
    assert.equal(gallery('a.article-image').length, 1);
    assert.equal(gallery('a[href="/about/"] img').length, 1);
    assert.equal(gallery('a a').length, 0);
    assert.equal(gallery('img[alt="截图"]').attr('alt'), '截图');

    const sitemap = cheerio.load(read('sitemap.xml'), { xml: true });
    const urls = sitemap('loc').toArray().map(element => sitemap(element).text());
    assert.ok(urls.length >= 40);
    assert.ok(urls.every(url => new URL(url).origin === 'https://sauy.top'));
    assert.ok(urls.every(url => !new URL(url).pathname.startsWith('/images/')));
    assert.ok(urls.every(url => !/^\/(?:tags|categories)\//.test(new URL(url).pathname)));
    assert.ok(!urls.includes('https://sauy.top/2026/09/15/HTB-Practice/'));
    assert.equal(urls.filter(url => url === 'https://sauy.top/2026/11/16/HTB-Practice/').length, 1);

    const secondHome = cheerio.load(read('page/2/index.html'));
    assert.match(secondHome('title').text(), /第 2 页/);
    assert.notEqual(secondHome('title').text(), $('title').text());
    const april = cheerio.load(read('archives/2025/04/index.html'));
    assert.match(april('title').text(), /2025 年 4 月文章归档/);
    const aprilLinks = april('.archives a.post');
    assert.ok(aprilLinks.length > 0);
    aprilLinks.each((_, link) => assert.match(april(link).attr('href'), /^\/2025\/04\//));
    for (const file of ['categories/CTF/page/2/index.html', 'tags/CTF-wp/page/2/index.html']) {
      assert.match(cheerio.load(read(file))('title').text(), /第 2 页/);
    }

    const titles = new Map();
    const walkHtml = directory => fs.readdirSync(directory, { withFileTypes: true }).flatMap(entry => {
      const file = path.join(directory, entry.name);
      return entry.isDirectory() ? walkHtml(file) : entry.name.endsWith('.html') ? [file] : [];
    });
    for (const file of walkHtml(hexo.public_dir)) {
      const page = cheerio.load(fs.readFileSync(file, 'utf8'));
      if (!page('title').length) continue; // Search verification files are intentionally bare.
      const title = page('title').text();
      assert.ok(!titles.has(title), `Duplicate title: ${title} (${titles.get(title)}, ${file})`);
      titles.set(title, file);
      const robots = page('meta[name="robots"]').attr('content') || '';
      if (/noindex|none/i.test(robots)) continue;
      assert.equal(page('meta[name="description"]').length, 1, file);
      assert.ok(page('meta[name="description"]').attr('content').trim().length > 0, file);
      assert.equal(page('meta[property="og:title"]').attr('content'), title, file);
      assert.equal(page('meta[property="og:description"]').attr('content'), page('meta[name="description"]').attr('content'), file);
    }
    const assets = cheerio.load(read('images/AWDP-waf/index.html'));
    assert.match(assets('meta[name="robots"]').attr('content'), /noindex/);
    const searchData = JSON.parse(read('search.json'));
    assert.ok(searchData.length >= 40);
    assert.ok(searchData.every(entry => !entry.path.startsWith('/images/')), 'Asset-directory notes must not appear in search.json');

    // Verify SEO, accessibility, on-demand MathJax, headings, links, and zero broken local/Feishu images
    assert.equal(writeup('meta[property="og:image"]').attr('content'), 'https://sauy.top/images/sed.jpeg');
    assert.doesNotMatch($('meta[name="viewport"]').attr('content'), /maximum-scale=1/);
    assert.equal($('.rightbar-toggle').length, 0, 'Homepage without rightbar widgets must hide rightbar-toggle');
    assert.equal(writeup('.rightbar-toggle').length, 1, 'Post page with TOC must keep rightbar-toggle');
    assert.equal(writeup('script#MathJax-script').length, 0, 'MathJax must not load on posts without mathjax: true');
    for (const mathFile of [
      '2025/04/27/CBC字节翻转攻击/index.html',
      '2025/12/04/HeroCTF v7-WEB/index.html',
      '2026/09/15/区块链基础/index.html'
    ]) {
      const mathPage = cheerio.load(read(mathFile));
      assert.equal(mathPage('script#MathJax-script').length, 1, mathFile);
      assert.match(mathPage('script#MathJax-script').attr('src'), /mathjax\/3\./);
    }

    const linksPage = cheerio.load(read('links/index.html'));
    assert.equal(linksPage('a[href="https://lily2663.top/"] img').attr('alt'), 'lily2663');

    const buu = cheerio.load(read('2025/06/09/BUU-刷题/index.html'));
    assert.ok(buu('.md-text.content img').length >= 8);
    buu('.md-text.content img').each((_, element) => {
      const src = buu(element).attr('src');
      assert.match(src, /^\/images\//, src);
      assert.ok(fs.existsSync(path.join(hexo.public_dir, src)), src);
    });

    for (const file of walkHtml(hexo.public_dir)) {
      const rel = path.relative(hexo.public_dir, file).replaceAll('\\', '/');
      if (!/^\d{4}\/\d{2}\/\d{2}\//.test(rel)) continue;
      const postPage = cheerio.load(fs.readFileSync(file, 'utf8'));
      const robots = postPage('meta[name="robots"]').attr('content') || '';
      if (/noindex|none/i.test(robots)) continue;
      assert.equal(postPage('h1').length, 1, `Expected single h1 in ${rel}`);
      postPage('.md-text.content img').each((_, element) => {
        const src = postPage(element).attr('src') || '';
        assert.doesNotMatch(src, /^[a-z]:\\/i, `Local Windows path in ${rel}: ${src}`);
        assert.doesNotMatch(src, /feishu\.cn/i, `Expiring Feishu image in ${rel}: ${src}`);
      });
    }

    const feed = cheerio.load(read('atom.xml'), { xml: true });
    assert.equal(feed('entry').length, 20);
    assert.match(read('robots.txt'), /Sitemap: https:\/\/sauy\.top\/sitemap\.xml/);
    console.log(JSON.stringify({ output: hexo.public_dir, homepageCoverBytes: optimizedBytes, sitemapURLs: urls.length }));
  } finally {
    await hexo.exit();
  }
});
