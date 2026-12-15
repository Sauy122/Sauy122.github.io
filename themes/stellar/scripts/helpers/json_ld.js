/**
 * Builds JSON-LD structured data for current page according to its type (page or post).
 *
 * @returns {string} - JSON-LD structured data
 */
'use strict';

const util = require('hexo-util');
  
hexo.extend.helper.register('json_ld', function(args) {
  const page = this.page;
  const config = this.config;
  const metadata = this.seo_metadata();
  const structured_data = this.theme.structured_data;
  const authorEmail = config.email;
  const authorImagePath = config.avatar || (authorEmail ? this.gravatar(authorEmail) : null);
  const authorImage = authorImagePath ? new URL(authorImagePath, config.url).href : null;
  const isPage = page.layout == 'page';

  const author = {
    '@type': 'Person',
    name: config.author,
    sameAs: structured_data.sameAs || []
  };
  // Google does not accept `Person` as item type for the publisher property
  const publisher = Object.assign({}, author, {'@type': 'Organization'});
  let schema = {};

  if (authorImage) {
    author.image = authorImage;
    publisher.image = authorImage;
    publisher.logo = {
      '@type': 'ImageObject',
      url: authorImage
    };
  }

  if (this.is_post()) {
    schema = {
      '@context': 'https://schema.org',
      '@type': 'BlogPosting',
      author: author,
      // articleBody: this.strip_html(page.content),
      dateCreated: page.date.format(),
      dateModified: page.updated.format(),
      datePublished: page.date.format(),
      description: metadata.description,
      headline: metadata.headline,
      mainEntityOfPage: {
        '@type': 'WebPage',
        '@id': this.pretty_url(page.permalink)
      },
      publisher,
      url: this.pretty_url(page.permalink)
    };

    if (page.tags && page.tags.length > 0) {
      schema.keywords = page.tags.map((tag) => tag.name).join(', ');
    }

    let images = [];
    if (page.photos && page.photos.length > 0) {
      images = images.concat(page.photos);
    }

    if (page.cover?.length > 0) {
      images.unshift(page.cover);
    } else if (page.banner?.length > 0) {
      images.unshift(page.banner);
    }

    if (page.cover || page.banner) schema.thumbnailUrl = new URL(page.cover || page.banner, page.permalink).href;
    schema.image = [...new Set(images.map(image => new URL(image, page.permalink).href))];
  
  } else if (isPage || this.is_home()) {
    
    const url = this.is_home() ? config.url : this.pretty_url(page.permalink);
    schema = {
      '@context': 'https://schema.org',
      '@type': 'Website',
      '@id': url,
      author: author,
      name: metadata.title,
      description: metadata.description,
      url: url
    };

    if (config.keywords && config.keywords.length) {
      if (Array.isArray(args)) {
        schema.keywords = config.keywords.join(', ');
      } else {
        schema.keywords = config.keywords;
      }
    }
    if (!this.is_home()) {

      if (page.excerpt || page.description) {
        schema.description = metadata.description;
      } else {
        schema.description = util.truncate(this.strip_html(page.content), {length: 200});
      }

    }
    
  } else {
    
    // default to WebPage for other layouts
    schema = {
      '@context': 'https://schema.org',
      '@type': 'Website',
      '@id': config.url,
      author: author,
      name: config.title,
      description: config.description,
      url: config.url
    };
    
  }

  return `<script type="application/ld+json">${JSON.stringify(schema)}</script>`;
});
