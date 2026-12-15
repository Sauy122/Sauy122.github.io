'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { syncImages } = require('../tools/github-images.cjs');

function fixture(t) {
  const base = fs.mkdtempSync(path.join(os.tmpdir(), 'sauy-images-test-'));
  t.after(() => {
    assert.equal(path.dirname(path.resolve(base)), path.resolve(os.tmpdir()));
    assert.ok(path.basename(base).startsWith('sauy-images-test-'));
    fs.rmSync(base, { recursive: true, force: true });
  });
  const posts = path.join(base, 'source', '_posts');
  fs.mkdirSync(posts, { recursive: true });
  fs.writeFileSync(path.join(base, '_config.yml'), 'deploy:\n  repo: https://github.com/Sauy122/Sauy122.github.io.git\n  branch: master\ngithub_images:\n  since: "2026-11-12"\n  directory: images/posts\n');
  const png = Buffer.from('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+jRZkAAAAASUVORK5CYII=', 'base64');
  const image = path.join(base, '中文 screenshot.png');
  fs.writeFileSync(image, png);
  const write = (name, body, date = '2026-11-12 23:21:58') => {
    const file = path.join(posts, name + '.md');
    fs.writeFileSync(file, `---\r\ntitle: ${name}\r\ndate: ${date}\r\ncover: /images/cover.png\r\n---\r\n\r\n${body}`);
    return file;
  };
  return { base, posts, png, image, write };
}

test('image migration preserves screenshot bytes, code examples, older posts and remote links', t => {
  const f = fixture(t);
  const gif = Buffer.from('R0lGODlhAQABAIAAAAAAAP///yH5BAEAAAAALAAAAAABAAEAAAIBRAA7', 'base64');
  fs.writeFileSync(path.join(f.posts, 'demo.gif'), gif);
  fs.mkdirSync(path.join(f.base, 'source', 'images'), { recursive: true });
  fs.writeFileSync(path.join(f.base, 'source', 'images', 'existing.png'), f.png);
  const external = '![remote](https://example.com/image.png)';
  const inline = '`![example](/images/missing-inline.png)`';
  const fenced = '```md\r\n![example](/images/missing-fenced.png)\r\n```';
  const file = f.write('new', [
    `![screen](<${f.image}>)`,
    '![animation](demo.gif "keep title")',
    '![same bytes](/images/existing.png)',
    '![reference][picture]',
    '[picture]: /images/existing.png',
    '<img src="/images/existing.png" alt="HTML screenshot">',
    external, inline, fenced
  ].join('\r\n\r\n'));
  const old = f.write('old', '![old](/images/missing-old.png)', '2026-11-11 23:59:59');
  const oldText = fs.readFileSync(old, 'utf8');
  const original = fs.readFileSync(file, 'utf8');
  assert.deepEqual(syncImages(f.base, { dryRun: true }), { posts: 1, references: 5, copies: 2 });
  assert.equal(fs.readFileSync(file, 'utf8'), original);
  assert.equal(fs.existsSync(path.join(f.base, 'source', 'images', 'posts')), false);
  assert.deepEqual(syncImages(f.base), { posts: 1, references: 5, copies: 2 });
  const updated = fs.readFileSync(file, 'utf8');
  const raw = 'https://raw.githubusercontent.com/Sauy122/Sauy122.github.io/master/';
  assert.ok(updated.includes(raw + 'images/existing.png'));
  assert.ok(updated.includes('[picture]: ' + raw + 'images/existing.png'));
  assert.ok(updated.includes('<img src="' + raw + 'images/existing.png"'));
  assert.ok(updated.includes(' "keep title")'));
  assert.ok(updated.includes(external) && updated.includes(inline) && updated.includes(fenced));
  assert.ok(updated.includes('cover: /images/cover.png\r\n'));
  assert.equal(fs.readFileSync(old, 'utf8'), oldText);
  const dir = path.join(f.base, 'source', 'images', 'posts', '2026-11-12');
  const images = fs.readdirSync(dir);
  assert.equal(images.length, 2);
  assert.deepEqual(fs.readFileSync(path.join(dir, images.find(file => file.endsWith('.png')))), f.png);
  assert.deepEqual(fs.readFileSync(path.join(dir, images.find(file => file.endsWith('.gif')))), gif);
  const backups = path.join(f.base, '.cache', 'github-images-backup');
  assert.equal(fs.readFileSync(path.join(backups, fs.readdirSync(backups)[0]), 'utf8'), original);
  assert.deepEqual(syncImages(f.base), { posts: 0, references: 0, copies: 0 });
});

test('a missing image aborts all posts before any Markdown is rewritten or images copied', t => {
  const f = fixture(t);
  const valid = f.write('a-valid', `![screen](<${f.image}>)`);
  const missing = f.write('z-missing', '![missing](/images/does-not-exist.png)');
  const originals = [valid, missing].map(file => fs.readFileSync(file, 'utf8'));
  assert.throws(() => syncImages(f.base), /本地图片不存在/);
  [valid, missing].forEach((file, i) => assert.equal(fs.readFileSync(file, 'utf8'), originals[i]));
  assert.equal(fs.existsSync(path.join(f.base, 'source', 'images', 'posts')), false);
});
