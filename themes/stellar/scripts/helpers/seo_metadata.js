'use strict';

const path = require('node:path');
const { stripHTML, truncate } = require('hexo-util');

hexo.extend.helper.register('seo_metadata', function () {
  const { page, config } = this;
  const clean = value => stripHTML(String(value || '')).replace(/\s+/g, ' ').trim();
  const siteDescription = clean(config.description);
  const current = Number(page.current) || 1;
  const pagination = current > 1 ? ` - 第 ${current} 页` : '';
  const paginationDescription = current > 1 ? `当前为第 ${current} 页。` : '';
  const source = (page.source || '').replace(/\\/g, '/');
  let headline = clean(page.seo_title || page.title);
  let description = clean(page.description || page.excerpt);
  let title;

  if (page.wiki) {
    const project = this.theme.wiki.tree[page.wiki];
    const wiki = project?.name || page.wiki;
    headline = headline ? `${wiki}：${headline}` : wiki;
    description ||= clean(project?.description);
  } else if (this.is_post()) {
    description ||= clean(page.content) || siteDescription;
  } else if (this.is_category()) {
    headline = `${clean(page.category)} 分类文章`;
    description = `浏览 ${config.author} 在“${clean(page.category)}”分类下的技术文章、学习笔记与实践记录，按发布时间查找相关内容。${paginationDescription}${siteDescription}`;
  } else if (this.is_tag()) {
    headline = `${clean(page.tag)} 标签文章`;
    description = `浏览 ${config.author} 标记为“${clean(page.tag)}”的技术文章与学习笔记，查找同一主题的题解、分析与实践记录。${paginationDescription}${siteDescription}`;
  } else if (this.is_archive()) {
    const period = page.year ? `${page.year} 年${page.month ? ` ${page.month} 月` : ''}` : '全部';
    headline = `${period}文章归档`;
    description = `按时间浏览 ${config.author} 的${period}技术文章，查看各篇文章的发布日期与标题，查找比赛题解、漏洞分析和学习记录。${paginationDescription}${siteDescription}`;
  } else if (this.is_home()) {
    headline = 'CTF 题解、Web 安全与渗透学习';
    title = `${config.title} - ${headline}${pagination}`;
    description = `${paginationDescription}${siteDescription}`;
  } else if (source.startsWith('images/')) {
    headline ||= `${path.posix.basename(source, path.posix.extname(source))} 附件笔记`;
    description = `${headline}，作为博客文章的补充资料与实验记录，正文阅读入口请使用对应文章。`;
  } else if (page.layout === 'tags') {
    headline = '文章标签与主题导航';
    description = `通过主题标签浏览 ${config.author} 的博客文章，按比赛、技术方向与学习主题查找相关记录。${siteDescription}`;
  } else if (page.layout === 'categories') {
    headline = '技术文章分类导航';
    description = `按 CTF、漏洞研究、渗透笔记、Web3 与开发笔记浏览 ${config.author} 的技术文章，选择分类查找题解与实践记录。${siteDescription}`;
  } else if (/^404(?:\.html|\/|$)/.test(page.path || '')) {
    headline = '页面未找到';
    description = `当前地址不存在，请返回 ${config.title} 首页，或使用搜索、分类和归档查找文章。`;
  }

  return {
    headline: headline || config.title,
    title: title || `${headline || config.title}${pagination} - ${config.title}`,
    description: truncate(description || siteDescription, { length: 200 })
  };
});
