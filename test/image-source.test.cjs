'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const path = require('node:path');
const { imageSource } = require('../tools/image-source.cjs');

const source = path.resolve('source');
const config = { root: '/', deploy: { type: 'git', repo: 'https://github.com/Sauy122/Sauy122.github.io.git', branch: 'master' } };
const hosted = 'https://raw.githubusercontent.com/Sauy122/Sauy122.github.io/master/';

test('only our deployed image URLs resolve to local image sources', () => {
  const expected = path.join(source, 'images', '3.JPG');
  assert.equal(imageSource('/images/3.JPG?x=1#test', config, source), expected);
  assert.equal(imageSource(hosted + 'images/3.JPG', config, source), expected);
  assert.equal(imageSource('/blog/images/3.JPG', { ...config, root: '/blog/' }, source), expected);
  for (const url of [
    hosted.replace('/master/', '/other/') + 'images/3.JPG',
    hosted.replace('/Sauy122/', '/someone/') + 'images/3.JPG',
    hosted.replace('raw.githubusercontent.com', 'example.com') + 'images/3.JPG',
    hosted + 'images/%2e%2e%2f../package.json',
    hosted + 'images/%5c..%5c..%5cpackage.json',
    '/%2e%2e/package.json',
    hosted + 'images/does-not-exist.png',
    '//example.com/image.png',
    'file:///D:/Blog/source/images/3.JPG'
  ]) assert.equal(imageSource(url, config, source), undefined, url);
});
