# Sauy's corner

基于 Hexo 7 和 Stellar 1.33.1 的个人博客，主站为 <https://sauy.top/>。

使用 Node.js 24 安装依赖和构建：

```sh
npm ci
npm test
npm run build
npm run server
```

`npm test` 包含前端加载、搜索失败重试及独立临时目录中的完整构建检查。

文章放在 `source/_posts/`，新文章模板含 `description`、`categories` 和 `tags`。
`description` 同时用于首页摘要、页面描述和订阅摘要；每篇文章选择一个主要分类，细分主题使用标签。
现有分类为 CTF、漏洞研究、渗透笔记、Web3 和开发笔记。

文章可以选填 `seo_title`，用更明确的主题说明生成浏览器标题、搜索标题与分享标题，
文章正文标题和地址仍由原有配置决定。摘要应简要说明文章内容，无需为固定字符数堆砌关键词。
首页分页、归档年月、分类和标签会生成各自的标题与摘要；归档列表按所在日期和页码展示文章。
站点地图仅提交首页、文章和可收录的独立页面，主题设置为 `noindex` 的分类、标签及附件笔记不提交。
必应站长工具需要单独登记 `https://sauy.top/`，在“站点地图”中提交 `https://sauy.top/sitemap.xml`；
Google 的提交记录不会自动成为必应的提交记录。已于 2026-11-24 在现有微软账户下向必应提交此站点地图。
提交被接收不代表已收录，后台建议需要等待搜索引擎重新抓取后更新。

更新旧文章时保留 `date`（首次发布日期），需要手动指定更新时间时使用 `updated`，
不填则沿用文件修改时间。HTB 长期更新文章已用 `permalink` 固定现有地址，
并用 `redirect_from` 保留 `/2026/09/15/HTB-Practice/` 的旧入口。
其他文章如果确实需要迁移，可在 front matter 中添加 `redirect_from` 路径列表；
旧入口生成独立跳转页，不进入站点地图，启用 JavaScript 时保留查询参数和章节锚点。

从 2026-11-12 的四川省赛 WriteUp 开始，正文配图使用 GitHub 图床：
`https://raw.githubusercontent.com/Sauy122/Sauy122.github.io/master/images/`。
在 Typora 中照常插入图片即可。`npm run build` 和 `npm run deploy` 会自动扫描当天及之后发布的文章，
将 Typora、下载目录等位置的本地图片复制到 `source/images/posts/日期/`，按内容哈希命名，
并把 Markdown 中的图片地址改成 GitHub 链接；已在 `source/images/` 下的图片沿用原路径。
支持 Markdown、引用式图片和 HTML `<img>`；代码示例中的图片语法保留原样。
旧文章和已有网络图片链接保持原样，封面继续使用下面的本地优化流程。

`npm run deploy` 会先重新构建，再将图片和页面一起上传到现有仓库的 `master` 分支，
使用已有 Git 登录状态，无需另填 Token。首次添加的图片在部署成功后才能通过 GitHub 链接访问。
图片缺失会中止构建，避免发布失效路径。原 Markdown 备份保存在 `.cache/github-images-backup/`。
可用 `npm run images:sync -- --dry-run` 只预览整理结果，或 `npm run images:sync` 单独整理。
直接运行 `hexo` 命令时，需先运行 `npm run images:sync`。

构建时，`scripts/image-optimization.js` 自动为本地封面生成 480、960、1200 像素以内的 WebP 版本，并优化头像和站点图标。
原图和正文截图保持原文件，输出的图片路径带内容指纹；编码缓存位于 `.cache/image-variants/`，删除缓存后可重新生成。
HTML 自动补充本地图片和自有 GitHub 图床图片的尺寸及原生懒加载，列表中的第一张封面优先加载。
图床图片的尺寸直接读取本地原文件，原图地址保持不变，不增加远程探测请求。
普通正文截图支持点击放大、方向键切换和 Esc 关闭；已有链接和主题图片组件沿用原设置。

构建会生成 `sitemap.xml`、`robots.txt` 和最近 20 篇文章的 Atom 订阅 `atom.xml`。
源码托管在 `Sauy122/Sauy122.github.io` 的 `source` 分支。日常写作后：

```sh
npm run images:sync # 若新文章插入了本机 Typora 等外部图片，先同步到 source/images/
git add .
git commit -m "你的提交说明"
git push origin source
```

推送到 `source` 分支后，GitHub Actions（`.github/workflows/deploy.yml`）会自动使用 Node.js 24 执行 `npm ci`、`npm test`、`npm run build`，并将 `public/` 部署到 `master` 分支。
本地仍可按需使用 `npm run deploy` 手动发布；本地构建和测试不会自动发布网站。

文章和关于页面的评论使用 Giscus，访客通过 GitHub 登录后留言，支持回复和表情回应。
评论存放在 `Sauy122/Sauy122.github.io` 仓库的 Discussions → Announcements 分类中，
每个页面按 pathname 单独关联讨论；第一条评论会自动创建对应讨论。
配置位于 `_config.stellar.yml` 的 `comments`，使用中文界面，打开文章后即异步加载评论，
并通过 `preconnect` 提前建立与 `giscus.app` 的连接，减少滚动到评论区时的等待。
仓库需保持公开、开启 Discussions，并安装 Giscus GitHub App，仅授权此博客仓库即可。
关闭某一页面的评论可在其 front matter 中添加 `comments: false`。
文章地址改变后需迁移对应讨论的标题或映射，避免原评论关联丢失。

IndexNow 的验证文件为 `source/indexnow-key.txt`。构建、部署并等待线上文件更新后，
运行 `npm run submit:indexnow`，向 IndexNow 提交站点地图中的页面；参与该协议的搜索引擎会共享通知。
提交记录保存在 `.cache/indexnow-submitted.json`，后续按站点地图的更新时间提交新增和更新页面。
`npm run submit:indexnow -- --dry-run` 只预览，不发送请求。提交不代表已经收录。
Google Search Console 已通过 `source/google774fd33b04db8da9.html` 验证站点，并提交
`https://sauy.top/sitemap.xml`。请保留此验证文件；`_config.yml` 中的 `skip_render` 确保它不被主题包装。
其他站长平台仍需分别登录、验证站点并提交站点地图。
