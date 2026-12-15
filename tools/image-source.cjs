'use strict';

const fs = require('node:fs');
const path = require('node:path');

// Resolve our image host against the deployment sources without fetching remote URLs.
function imageSource(url, config, sourceDir) {
  if (typeof url !== 'string' || !url) return;
  let relative;
  try {
    if (url.startsWith('/') && !url.startsWith('//')) {
      const pathname = decodeURIComponent(url.split(/[?#]/)[0]);
      const root = config.root || '/';
      if (!pathname.startsWith(root)) return;
      relative = pathname.slice(root.length);
    } else {
      const deployment = Array.isArray(config.deploy) ? config.deploy.find(item => item.type === 'git') : config.deploy;
      const repo = (deployment?.repo || '').match(/^https:\/\/github\.com\/([^/]+\/[^/]+?)(?:\.git)?\/?$/i)?.[1];
      if (!repo || !deployment.branch) return;
      const remote = new URL(url);
      const prefix = `/${repo}/${encodeURIComponent(deployment.branch)}/`;
      if (remote.origin !== 'https://raw.githubusercontent.com' || !remote.pathname.startsWith(prefix)) return;
      relative = decodeURIComponent(remote.pathname.slice(prefix.length));
      if (!relative.startsWith('images/')) return;
    }
    if (relative.includes('\\') || relative.includes('\0') || relative.split('/').some(part => part === '..' || part === '.')) return;
    const file = path.resolve(sourceDir, relative);
    const within = path.relative(sourceDir, file);
    if (within.startsWith('..') || path.isAbsolute(within) || !fs.existsSync(file) || !fs.statSync(file).isFile()) return;
    return file;
  } catch {
    return;
  }
}

module.exports = { imageSource };
