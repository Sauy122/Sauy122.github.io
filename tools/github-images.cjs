'use strict';

const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { fileURLToPath } = require('node:url');
const yaml = require('js-yaml');

// Preserve offsets while excluding fenced blocks, inline code and HTML code examples.
function maskCode(text) {
  const blank = value => value.replace(/[^\r\n]/g, ' ');
  let fence;
  let masked = '';
  for (const line of text.match(/[^\n]*(?:\n|$)/g) || []) {
    const match = line.match(/^\s{0,3}(`{3,}|~{3,})(.*)/);
    if (fence) {
      masked += blank(line);
      if (match && match[1][0] === fence[0] && match[1].length >= fence.length && !match[2].trim()) fence = null;
    } else if (match) {
      fence = match[1];
      masked += blank(line);
    } else {
      masked += line;
    }
  }
  return masked
    .replace(/<(pre|code|script|style)\b[^>]*>[\s\S]*?<\/\1\s*>/gi, blank)
    .replace(/(`+)([^`]|(?!\1)`)*?\1/g, blank);
}

function imageReferences(text) {
  const masked = maskCode(text);
  const references = [];
  // Markdown destinations may be angle-wrapped, include a title or contain balanced parentheses.
  const inline = /!\[(?:\\.|[^\]\\])*\]\(\s*(?:<([^>\r\n]+)>|((?:\\.|[^\s()\\]|\([^()\r\n]*\))+))(?:\s+["'][^\r\n]*?["'])?\s*\)/g;
  for (const match of masked.matchAll(inline)) {
    const url = match[1] || match[2];
    const start = match.index + match[0].indexOf(url, match[0].indexOf('](') + 2);
    references.push({ start, end: start + url.length, url });
  }
  const labels = new Set();
  const normalize = label => label.trim().replace(/\s+/g, ' ').toLowerCase();
  for (const match of masked.matchAll(/!\[([^\]]*)\](?:\[([^\]]*)\])?(?!\()/g)) {
    labels.add(normalize(match[2] || match[1]));
  }
  for (const match of masked.matchAll(/^ {0,3}\[([^\]]+)\]:\s*(?:<([^>\r\n]+)>|(\S+))/gm)) {
    if (!labels.has(normalize(match[1]))) continue;
    const url = match[2] || match[3];
    const start = match.index + match[0].indexOf(url, match[0].indexOf(']:') + 2);
    references.push({ start, end: start + url.length, url });
  }
  for (const tag of masked.matchAll(/<img\b[^>]*>/gi)) {
    for (const match of tag[0].matchAll(/\b(?:src|data-src)\s*=\s*(["'])(.*?)\1/gi)) {
      const start = tag.index + match.index + match[0].indexOf(match[1]) + 1;
      references.push({ start, end: start + match[2].length, url: match[2] });
    }
  }
  return references.sort((a, b) => a.start - b.start);
}

function localImage(url, post, source) {
  if (/^(?:https?:|data:|\/\/|#)/i.test(url)) return;
  let file;
  try {
    const decoded = decodeURIComponent(url);
    if (/^file:/i.test(decoded)) file = fileURLToPath(url);
    else if (/^[a-z]:[\\/]/i.test(decoded) || decoded.startsWith('\\\\')) file = decoded;
    else if (decoded.startsWith('/')) {
      const siteFile = path.join(source, decoded.slice(1));
      file = fs.existsSync(siteFile)
        ? siteFile
        : (process.platform !== 'win32' && fs.existsSync(decoded) ? decoded : siteFile);
    }
    else file = path.resolve(path.dirname(post), decoded);
  } catch {
    throw new Error(`图片路径无法解析：${url}（${post}）`);
  }
  if (!/\.(?:png|jpe?g|gif|webp|avif|svg|ico|bmp)$/i.test(file)) {
    throw new Error(`不支持的本地图片路径：${url}（${post}）`);
  }
  if (!fs.existsSync(file) || !fs.statSync(file).isFile()) throw new Error(`本地图片不存在：${file}（${post}）`);
  return path.resolve(file);
}

function listPosts(dir) {
  if (!fs.existsSync(dir)) return [];
  return fs.readdirSync(dir, { withFileTypes: true }).flatMap(entry => {
    const file = path.join(dir, entry.name);
    return entry.isDirectory() ? listPosts(file) : /\.md$/i.test(entry.name) ? [file] : [];
  });
}

function syncImages(base, { dryRun = false } = {}) {
  const config = yaml.load(fs.readFileSync(path.join(base, '_config.yml'), 'utf8'));
  const settings = config.github_images;
  if (!settings) return { posts: 0, references: 0, copies: 0 };
  const deployment = Array.isArray(config.deploy) ? config.deploy.find(item => item.type === 'git') : config.deploy;
  const repo = (deployment?.repo || '').match(/^https:\/\/github\.com\/([^/]+\/[^/]+?)(?:\.git)?\/?$/i)?.[1];
  if (!repo || !deployment.branch) throw new Error('github_images 需要配置 GitHub HTTPS 部署仓库和分支');
  const source = path.resolve(base, config.source_dir || 'source');
  const directory = settings.directory || 'images/posts';
  const targetDir = path.resolve(source, directory);
  const within = path.relative(source, targetDir);
  if (within.startsWith('..') || path.isAbsolute(within)) throw new Error('图床图片目录必须位于 source 内');
  if (!/^\d{4}-\d{2}-\d{2}$/.test(settings.since || '')) throw new Error('github_images.since 必须是 YYYY-MM-DD');
  const rawBase = `https://raw.githubusercontent.com/${repo}/${encodeURIComponent(deployment.branch)}/`;
  const copies = new Map();
  const edits = [];
  let count = 0;

  // Preflight every eligible post before changing any Markdown or copying images.
  for (const file of listPosts(path.join(source, '_posts'))) {
    const original = fs.readFileSync(file, 'utf8');
    const header = original.match(/^---\r?\n([\s\S]*?)\r?\n---(?:\r?\n|$)/);
    if (!header) continue;
    const metadata = yaml.load(header[1]);
    const date = metadata.date instanceof Date ? metadata.date.toISOString().slice(0, 10) : String(metadata.date || '').slice(0, 10);
    if (!/^\d{4}-\d{2}-\d{2}$/.test(date) || date < settings.since) continue;
    const content = original.slice(header[0].length);
    const replacements = [];
    for (const reference of imageReferences(content)) {
      const image = localImage(reference.url, file, source);
      if (!image) continue;
      const buffer = fs.readFileSync(image);
      const relative = path.relative(source, image);
      let route;
      if (!relative.startsWith('..') && !path.isAbsolute(relative) && relative.replaceAll('\\', '/').startsWith('images/')) {
        route = relative.replaceAll('\\', '/');
      } else {
        const hash = crypto.createHash('sha256').update(buffer).digest('hex').slice(0, 20);
        route = `${directory.replaceAll('\\', '/')}/${date}/${hash}${path.extname(image).toLowerCase()}`;
        const target = path.resolve(source, route);
        if (fs.existsSync(target) && !fs.readFileSync(target).equals(buffer)) throw new Error(`图片内容冲突：${target}`);
        copies.set(target, buffer);
      }
      const url = rawBase + route.split('/').map(encodeURIComponent).join('/');
      replacements.push({ ...reference, url });
      count++;
    }
    let updated = content;
    for (const item of replacements.reverse()) updated = updated.slice(0, item.start) + item.url + updated.slice(item.end);
    if (updated !== content) edits.push({ file, original, updated: header[0] + updated });
  }
  if (!dryRun) {
    for (const [file, buffer] of copies) {
      fs.mkdirSync(path.dirname(file), { recursive: true });
      if (!fs.existsSync(file)) fs.writeFileSync(file, buffer);
    }
    for (const edit of edits) {
      const hash = crypto.createHash('sha256').update(edit.original).digest('hex');
      const backup = path.join(base, '.cache', 'github-images-backup', `${hash}.md`);
      fs.mkdirSync(path.dirname(backup), { recursive: true });
      if (!fs.existsSync(backup)) fs.writeFileSync(backup, edit.original);
      fs.writeFileSync(edit.file, edit.updated);
    }
  }
  return { posts: edits.length, references: count, copies: copies.size };
}

module.exports = { imageReferences, syncImages };

if (require.main === module) {
  try {
    const dryRun = process.argv.includes('--dry-run');
    const result = syncImages(path.resolve(__dirname, '..'), { dryRun });
    console.log(`${dryRun ? '预览' : '已整理'} GitHub 配图：${result.posts} 篇文章，${result.references} 处引用，${result.copies} 张外部本地图片。`);
    if (result.posts) console.log('图片将在 npm run deploy 时随站点上传到 GitHub。');
  } catch (error) {
    console.error(error.message);
    process.exitCode = 1;
  }
}
