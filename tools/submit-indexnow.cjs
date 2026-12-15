'use strict';

const fs = require('node:fs');
const path = require('node:path');
const { execFileSync } = require('node:child_process');
const yaml = require('js-yaml');
const cheerio = require('cheerio');

function main() {
  const root = path.resolve(__dirname, '..');
  const config = yaml.load(fs.readFileSync(path.join(root, '_config.yml'), 'utf8'));
  const origin = new URL(config.url).origin;
  const key = fs.readFileSync(path.join(root, 'source/indexnow-key.txt'), 'utf8').trim();
  if (!/^[a-zA-Z0-9-]{8,128}$/.test(key)) throw new Error('IndexNow 验证文件格式错误');

  const sitemapFile = path.join(root, 'public/sitemap.xml');
  if (!fs.existsSync(sitemapFile)) throw new Error('请先运行 npm run build');
  const $ = cheerio.load(fs.readFileSync(sitemapFile, 'utf8'), { xml: true });
  const pages = new Map();
  $('urlset > url').each((_, element) => {
    const url = new URL($(element).find('loc').text());
    if (url.origin !== origin) throw new Error('站点地图包含其他域名');
    pages.set(url.href, $(element).find('lastmod').text());
  });
  if (!pages.size) throw new Error('站点地图没有可提交的页面');

  const cacheDir = path.join(root, '.cache');
  const stateFile = path.join(cacheDir, 'indexnow-submitted.json');
  const previous = fs.existsSync(stateFile)
    ? JSON.parse(fs.readFileSync(stateFile, 'utf8')) : {};
  const submitted = previous.origin === origin ? previous.pages || {} : {};
  const urls = [...pages.keys()].filter(url => submitted[url] !== pages.get(url));
  if (!urls.length) {
    console.log('没有新增或更新的页面，无需重复提交。');
    return;
  }
  if (urls.length > 10000) throw new Error('超过 IndexNow 单次提交上限');
  if (process.argv.includes('--dry-run')) {
    console.log(`待提交 ${urls.length} 个页面（仅预览，未发送请求）。`);
    urls.slice(0, 5).forEach(url => console.log(url));
    return;
  }

  const curl = process.platform === 'win32' ? 'curl.exe' : 'curl';
  const curlArgs = ['--silent', '--show-error', '--max-time', '30'];
  const keyLocation = `${origin}/indexnow-key.txt`;
  const liveKey = execFileSync(curl, [...curlArgs, '--fail', '--location', keyLocation], {
    encoding: 'utf8', timeout: 35000, stdio: ['ignore', 'pipe', 'pipe']
  }).trim();
  if (liveKey !== key) throw new Error('线上验证文件不匹配，请先运行 npm run deploy 并等待发布完成');

  fs.mkdirSync(cacheDir, { recursive: true });
  const requestFile = path.join(cacheDir, 'indexnow-request.json');
  fs.writeFileSync(requestFile, JSON.stringify({
    host: new URL(origin).host, key, keyLocation, urlList: urls
  }));
  const responseFile = path.join(cacheDir, 'indexnow-response.txt');
  const status = execFileSync(curl, [
    ...curlArgs, '--header', 'Content-Type: application/json; charset=utf-8',
    '--data-binary', `@${requestFile}`, '--output', responseFile,
    '--write-out', '%{http_code}', 'https://api.indexnow.org/indexnow'
  ], { encoding: 'utf8', timeout: 35000, stdio: ['ignore', 'pipe', 'pipe'] }).trim();
  if (!['200', '202'].includes(status)) {
    throw new Error(`IndexNow 提交失败（HTTP ${status}）：${fs.readFileSync(responseFile, 'utf8').slice(0, 500)}`);
  }
  fs.writeFileSync(stateFile, JSON.stringify({
    origin, submittedAt: new Date().toISOString(), status,
    pages: { ...submitted, ...Object.fromEntries(urls.map(url => [url, pages.get(url)])) }
  }, null, 2) + '\n');
  console.log(`IndexNow 已接收 ${urls.length} 个页面（HTTP ${status}）。${status === '202' ? '站点验证待处理。' : ''}提交不代表已收录。`);
}

try {
  main();
} catch (error) {
  console.error(error.message);
  process.exitCode = 1;
}
