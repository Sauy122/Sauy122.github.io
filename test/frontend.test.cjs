'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const { JSDOM } = require('jsdom');

const searchCode = fs.readFileSync('themes/stellar/source/js/search/local-search.js', 'utf8');
const utilsCode = fs.readFileSync('themes/stellar/layout/_partial/scripts/utils.ejs', 'utf8')
  .replace(/^<script[^>]*>/, '').replace(/<\/script>\s*$/, '');
const tick = () => new Promise(resolve => setImmediate(resolve));

function searchPage(fetch, cached) {
  const dom = new JSDOM('<div id="search-wrapper"><input id="search-input"><div id="search-result"></div></div>', {
    url: 'https://sauy.top/', runScripts: 'outside-only'
  });
  const window = dom.window;
  window.ctx = { root: '/', search: { path: '/search.json' } };
  window.fetch = fetch;
  window.console.warn = () => {};
  if (cached) window.localStorage.setItem('search_cache_v2:/search.json', JSON.stringify(cached));
  window.eval(searchCode);
  return { dom, window, input: window.document.querySelector('input'), results: window.document.getElementById('search-result') };
}

test('concurrent script loads share one element; a failed load can be retried', async t => {
  const dom = new JSDOM('', { url: 'https://sauy.top/', runScripts: 'outside-only' });
  t.after(() => dom.window.close());
  const window = dom.window;
  window.ctx = { root: '/' };
  window.eval(utilsCode + '\nwindow.testUtils = utils;');
  const utils = window.testUtils;
  const first = utils.js('/js/example.js');
  const second = utils.js('https://sauy.top/js/example.js');
  assert.equal(first, second);
  assert.equal(window.document.scripts.length, 1);
  window.document.scripts[0].dispatchEvent(new window.Event('load'));
  await Promise.all([first, second]);
  assert.equal(utils.js('/js/example.js'), first);

  const failure = utils.js('/js/retry.js');
  const rejected = assert.rejects(failure, /脚本加载失败/);
  window.document.scripts[1].dispatchEvent(new window.Event('error'));
  await rejected;
  const retry = utils.js('/js/retry.js');
  assert.notEqual(retry, failure);
  assert.equal(window.document.scripts.length, 2);
  window.document.scripts[1].dispatchEvent(new window.Event('load'));
  await retry;
});

test('search waits for first use, shares the pending request, and renders the current query', async t => {
  let calls = 0;
  let resolve;
  const page = searchPage(() => { calls++; return new Promise(done => { resolve = done; }); });
  t.after(() => page.dom.window.close());
  assert.equal(calls, 0);
  page.input.value = 'SSRF';
  page.input.focus();
  page.input.dispatchEvent(new page.window.Event('focus'));
  assert.equal(calls, 1);
  assert.match(page.results.textContent, /正在加载/);
  resolve({ ok: true, json: async () => [
    { title: '其他笔记', path: '/other/index.html', content: 'SSRF 基础' },
    { title: 'SSRF 总结', path: '/ssrf/index.html', content: '服务端请求伪造' }
  ] });
  await tick();
  assert.equal(page.results.querySelector('a').textContent.includes('SSRF 总结'), true);
  assert.equal(page.results.querySelector('a').getAttribute('href'), '/ssrf/');
  assert.equal(page.input.getAttribute('aria-busy'), 'false');
  page.input.value = '   ';
  page.input.dispatchEvent(new page.window.Event('input'));
  assert.equal(page.results.children.length, 0);
  assert.equal(page.window.document.getElementById('search-wrapper').getAttribute('searching'), 'false');
});

test('HTTP failures show feedback and a later focus retries successfully', async t => {
  let calls = 0;
  const page = searchPage(async () => ++calls === 1
    ? { ok: false, status: 503 }
    : { ok: true, json: async () => [{ title: 'SSRF', path: '/ssrf/', content: '' }] });
  t.after(() => page.dom.window.close());
  page.input.value = 'ssrf';
  page.input.focus();
  await tick();
  assert.match(page.results.textContent, /搜索加载失败/);
  page.input.blur();
  page.input.focus();
  await tick();
  assert.equal(calls, 2);
  assert.equal(page.results.querySelectorAll('li').length, 1);
});

test('cached results remain searchable offline and code snippets stay text', async t => {
  const page = searchPage(async () => { throw new Error('offline'); }, [
    { title: 'C++', path: '/cpp/', content: 'C++ <img src=x onerror=alert(1)> 示例' }
  ]);
  t.after(() => page.dom.window.close());
  page.input.value = 'c++';
  page.input.focus();
  await tick();
  assert.equal(page.results.querySelectorAll('li').length, 1);
  assert.equal(page.results.querySelectorAll('img').length, 0);
  assert.match(page.results.textContent, /<img src=x/);
  assert.match(page.results.textContent, /本地缓存/);
  assert.equal(page.results.querySelector('.search-keyword').textContent, 'C++');
});

test('a stalled search request times out and releases the loading state', async t => {
  let timeout;
  const page = searchPage((_, options) => new Promise((resolve, reject) => {
    options.signal.addEventListener('abort', () => reject(new Error('aborted')));
  }));
  t.after(() => page.dom.window.close());
  const originalTimeout = page.window.setTimeout.bind(page.window);
  page.window.setTimeout = (fn, delay) => {
    if (delay === 8000) { timeout = fn; return 0; }
    return originalTimeout(fn, delay);
  };
  page.input.value = 'ssrf';
  page.input.focus();
  timeout();
  await tick();
  assert.equal(page.input.getAttribute('aria-busy'), 'false');
  assert.match(page.results.textContent, /搜索加载失败/);
});
