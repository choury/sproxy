(function(scope) {
  scope.RProxy = scope.RProxy || {};

  scope.RProxy.parseContext = function(url) {
    if (!url || typeof url !== 'string' || !url.trim()) {
      return null;
    }
    var u;
    try {
      u = new URL(url, scope.location ? scope.location.href : undefined);
    } catch (_) {
      return null;
    }
    if (!u.pathname.startsWith('/rproxy/')) {
      return null;
    }
    var rest = u.pathname.slice('/rproxy/'.length);
    var slash = rest.indexOf('/');
    if (slash === -1) {
      return null;
    }
    var name = rest.slice(0, slash);
    var target = rest.slice(slash + 1);
    var base;
    try {
      if (target.indexOf('http:/') === 0 && target.indexOf('http://') !== 0) {
        target = 'http://' + target.slice('http:/'.length);
      } else if (target.indexOf('https:/') === 0 && target.indexOf('https://') !== 0) {
        target = 'https://' + target.slice('https:/'.length);
      } else if (target.indexOf('http://http/') === 0) {
        target = 'http://' + target.slice('http://http/'.length);
      } else if (target.indexOf('https://https/') === 0) {
        target = 'https://' + target.slice('https://https/'.length);
      }
      if (target.indexOf('://') === -1) {
        base = new URL('http://' + target + u.search + u.hash);
      } else {
        base = new URL(target + u.search + u.hash);
      }
    } catch (_) {
      return null;
    }
    return {
      prefix: '/rproxy/' + name + '/',
      base: base,
    };
  };

  scope.RProxy.rewriteUrl = function(raw, ctx) {
    if (!raw || typeof raw !== 'string') return raw;
    var originalRaw = raw;
    var trimmedRaw = raw.trim();
    if (!trimmedRaw) return trimmedRaw;
    if (trimmedRaw.indexOf('#') === 0) return originalRaw;
    raw = trimmedRaw;
    // Fix browser-normalized proxy paths like /rproxy/<name>/http:/... -> /rproxy/<name>/http://...
    raw = scope.RProxy.normalizeProxyPath(raw);
    var rawLower = raw.toLowerCase();
    if (rawLower.indexOf('http://http/') === 0) {
      raw = 'http://' + raw.slice('http://http/'.length);
    } else if (rawLower.indexOf('https://https/') === 0) {
      raw = 'https://' + raw.slice('https://https/'.length);
    }
    if (ctx && ctx.prefix && raw.indexOf(ctx.prefix) === 0) {
      var rest = raw.slice(ctx.prefix.length);
      var restLower = rest.toLowerCase();
      if (restLower.indexOf('http://http/') === 0) {
        rest = 'http://' + rest.slice('http://http/'.length);
      } else if (restLower.indexOf('https://https/') === 0) {
        rest = 'https://' + rest.slice('https://https/'.length);
      }
      if (rest.indexOf('http:/') === 0 && rest.indexOf('http://') !== 0) {
        raw = ctx.prefix + 'http://' + rest.slice('http:/'.length);
      } else if (rest.indexOf('https:/') === 0 && rest.indexOf('https://') !== 0) {
        raw = ctx.prefix + 'https://' + rest.slice('https:/'.length);
      } else {
        raw = ctx.prefix + rest;
      }
    }
    if (raw.indexOf('http:/') === 0 && raw.indexOf('http://') !== 0) {
      raw = 'http://' + raw.slice('http:/'.length);
    } else if (raw.indexOf('https:/') === 0 && raw.indexOf('https://') !== 0) {
      raw = 'https://' + raw.slice('https:/'.length);
    }
    if (raw.indexOf('/webui/') === 0 ||
        raw.indexOf('data:') === 0 || raw.indexOf('mailto:') === 0 ||
        raw.indexOf('javascript:') === 0 || raw.indexOf('about:') === 0 || raw.indexOf('#') === 0) {
      return raw;
    }

    if (raw.indexOf(ctx.prefix) === 0 || raw.indexOf('/rproxy/') === 0) {
      return scope.RProxy.cleanLeakedProxyUrl(raw, ctx);
    }

    if (raw.indexOf('//') === 0) {
      // Handle cases where JS generates URL using current location (proxy host)
      if (scope.location && raw.indexOf('//' + scope.location.host) === 0) {
         return ctx.prefix + ctx.base.protocol + '//' + ctx.base.host + raw.slice(2 + scope.location.host.length);
      }
      return ctx.prefix + ctx.base.protocol + raw;
    }

    var parsed;
    try {
      // Use document.baseURI if available (browser context), otherwise ctx.base (sw context or fallback)
      var baseURI = (typeof document !== 'undefined' && document.baseURI) ? document.baseURI : ctx.base;
      parsed = new URL(raw, baseURI);
    } catch (_) {
      return raw;
    }

    if (scope.location && parsed.host === scope.location.host) {
       if (parsed.pathname.indexOf('/rproxy/') === 0) {
         // Keep original to avoid normalizing double slashes inside /rproxy/<name>/http://...
         return raw;
       }
       // Rebase path to target
       parsed = new URL(ctx.base.origin + parsed.pathname + parsed.search + parsed.hash);
    }

    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      return raw;
    }

    // Clean leaked proxy prefixes in query string (e.g. redirectURL)
    // This handles cases where scripts read unmasked location.href and append it to params
    if (parsed.search) {
        parsed.search = scope.RProxy.cleanLeakedProxyUrl(parsed.search, ctx);
    }

    return ctx.prefix + parsed.href;
  };

  scope.RProxy.normalizeProxyPath = function(value) {
    if (!value || typeof value !== 'string') return value;
    return value.replace(/(\/rproxy\/[^/]+\/)(https?):\/(?!\/)/ig, '$1$2://');
  };

  scope.RProxy.cleanLeakedProxyUrl = function(value, ctx) {
    if (typeof value !== 'string' || typeof location === 'undefined') {
        return value;
    }

    var originsToCheck = [];
    // Always check current origin (strip trailing slash)
    var curr = location.origin;
    if (curr.endsWith('/')) curr = curr.slice(0, -1);
    originsToCheck.push(curr);

    var safeSuffixRaw = '/rproxy/';
    var safeSuffixEnc = encodeURIComponent(safeSuffixRaw);

    var esc = function(s) { return s.replace(/[-\/\\^$*+?.()|[\]{}]/g, '\\$&'); };

    var checks = [];
    originsToCheck.forEach(function(proxyOrigin) {
        checks.push({
            type: 'Encoded (' + proxyOrigin + ')',
            pOrigin: encodeURIComponent(proxyOrigin),
            tOrigin: encodeURIComponent(ctx.base.origin),
            prefix: encodeURIComponent(ctx.prefix),
            suffix: safeSuffixEnc
        });

        // Mixed case (Protocol Encoded, Host Raw) - mainly for current location
        if (proxyOrigin === location.origin || proxyOrigin === curr) {
            checks.push({
                type: 'Mixed (' + proxyOrigin + ')',
                pOrigin: encodeURIComponent(location.protocol + '//') + location.host,
                tOrigin: encodeURIComponent(ctx.base.protocol + '//') + ctx.base.host,
                prefix: encodeURIComponent(ctx.prefix),
                suffix: safeSuffixEnc
            });
        }

        checks.push({
            type: 'Raw (' + proxyOrigin + ')',
            pOrigin: proxyOrigin,
            tOrigin: ctx.base.origin,
            prefix: ctx.prefix,
            suffix: safeSuffixRaw
        });
    });

    checks.forEach(function(c) {
         // 1. Remove full proxy path: origin + /rproxy/name/
         var fullPrefix = c.pOrigin + c.prefix;
         if (value.indexOf(fullPrefix) !== -1) {
             var re = new RegExp(esc(fullPrefix), 'g');
             value = value.replace(re, '');
         } else {
             // No-op.
         }

         // 2. Replace standalone proxy origin
         if (value.indexOf(c.pOrigin) !== -1) {
             var pattern = esc(c.pOrigin);
             var re = new RegExp(pattern, 'g');
             value = value.replace(re, c.tOrigin);
         }
    });

    return value;
  };

  scope.RProxy.patchWindow = function(ctx) {
    if (!ctx || !ctx.base || !ctx.prefix || scope.RProxy._windowPatched) {
      return;
    }
    if (typeof scope.Document === 'undefined') {
      return;
    }
    scope.RProxy._windowPatched = true;

    var unwrap = function(u) {
      if (!u || typeof u !== 'string') return u;
      var c = scope.RProxy.parseContext(u);
      if (c && c.base) return c.base.href;
      return u;
    };
    // location.href/host等是[LegacyUnforgeable]属性(实例自有且不可配置)，无法被patch，
    // 所有浏览器都一样；window.origin也保持原生值，避免与无法伪装的location.origin
    // 不一致(如postMessage的targetOrigin匹配会失败)。document.baseURI定义在
    // Node.prototype上，同样不在此处理。因此只伪装Document.prototype上存在的属性。
    var docProps = ['URL', 'documentURI', 'referrer', 'domain', 'cookie'];
    docProps.forEach(function(prop) {
      var proto = Document.prototype;
      var desc = Object.getOwnPropertyDescriptor(proto, prop);
      if (!desc) { desc = Object.getOwnPropertyDescriptor(HTMLDocument.prototype, prop); proto = HTMLDocument.prototype; }
      if (!desc && (prop === 'referrer' || prop === 'cookie')) { desc = Object.getOwnPropertyDescriptor(document, prop); proto = document; }

      if (desc && desc.get) {
        Object.defineProperty(proto, prop, {
          configurable: true,
          enumerable: true,
          get: function() {
            var raw = desc.get.call(this);
            if (prop === 'cookie') return raw;
            if (prop === 'domain') {
              var c = scope.RProxy.parseContext(scope.location ? scope.location.href : '');
              return (c && c.base) ? c.base.hostname : raw;
            }
            return unwrap(raw);
          },
          set: desc.set ? function(v) {
            if (prop === 'domain') return;
            if (prop === 'cookie' && typeof v === 'string') {
              var parts = v.split(';');
              var newParts = [];
              var c = scope.RProxy.parseContext(scope.location ? scope.location.href : '');
              for (var i = 0; i < parts.length; i++) {
                var part = parts[i].trim();
                var lower = part.toLowerCase();
                if (lower.startsWith('domain=')) continue;
                if (lower.startsWith('path=') && c) {
                  var p = part.split('=')[1] || '/';
                  if (p[0] !== '/') p = '/' + p;
                  newParts.push('path=' + c.prefix + c.base.origin + p);
                  continue;
                }
                newParts.push(part);
              }
              v = newParts.join('; ');
            }
            return desc.set.call(this, v);
          } : undefined
        });
      }
    });
  };

  scope.RProxy.rewriteSrcset = function(value, ctx) {
    return value.split(',').map(function(part) {
      var seg = part.trim();
      if (!seg) return seg;
      var space = seg.search(/\s/);
      if (space === -1) {
        return scope.RProxy.rewriteUrl(seg, ctx);
      }
      var url = seg.slice(0, space);
      var desc = seg.slice(space);
      return scope.RProxy.rewriteUrl(url, ctx) + desc;
    }).join(', ');
  };

  scope.RProxy.rewritePing = function(value, ctx) {
    if (!value || typeof value !== 'string') return value;
    return value.split(/\s+/).map(function(item) {
      return scope.RProxy.rewriteUrl(item, ctx);
    }).join(' ');
  };

  scope.RProxy.rewriteCss = function(text, ctx) {
    if (!text || typeof text !== 'string') return text;
    var out = text;
    out = out.replace(/@import\s+(?:url\()?['"]?([^'")\s]+)['"]?\)?/gi, function(match, url) {
      var rewritten = scope.RProxy.rewriteUrl(url, ctx);
      return match.replace(url, rewritten);
    });
    out = out.replace(/url\(\s*(['"]?)([^'")\s]+)\1\s*\)/gi, function(match, quote, url) {
      var rewritten = scope.RProxy.rewriteUrl(url, ctx);
      if (quote) {
        return 'url(' + quote + rewritten + quote + ')';
      }
      return 'url(' + rewritten + ')';
    });
    return out;
  };

  scope.RProxy.rewriteJs = function(text, ctx) {
    if (!text || typeof text !== 'string') return text;
    var out = text;
    // 1. import(...)
    out = out.replace(/(\bimport\s*\(\s*)(["'])([^"']+)\2(\s*\))/g, function(match, pre, quote, url, post) {
        return pre + quote + scope.RProxy.rewriteUrl(url, ctx) + quote + post;
    });
    // 2. import/export ... from "..."
    out = out.replace(/(\b(?:import|export)\s(?:[\s\S]*?)\s+from\s+)(["'])([^"']+)\2/g, function(match, prefix, quote, url) {
        return prefix + quote + scope.RProxy.rewriteUrl(url, ctx) + quote;
    });
    // 3. import "..."
    out = out.replace(/(\bimport\s+)(["'])([^"']+)\2/g, function(match, prefix, quote, url) {
        return prefix + quote + scope.RProxy.rewriteUrl(url, ctx) + quote;
    });
    return out;
  };

  scope.RProxy.rewriteBaseTag = function(tag, ctx, fallbackBase) {
    let baseUrl = fallbackBase;
    const hrefMatch = tag.match(/\bhref\s*=\s*(?:(['"])([^'"]*)\1|([^\s>]+))/i);
    if (hrefMatch) {
      const href = hrefMatch[2] || hrefMatch[3];
      const quote = hrefMatch[1] || '"';
      try {
        baseUrl = new URL(href, ctx.base);
      } catch (_) {
        baseUrl = ctx.base;
      }
      const rewritten = scope.RProxy.rewriteUrl(href, ctx, ctx.base);
      if (hrefMatch[1]) {
        return {
          tag: tag.replace(/\bhref\s*=\s*(['"])([^'"]*)\1/i, 'href=' + hrefMatch[1] + rewritten + hrefMatch[1]),
          baseUrl: baseUrl,
        };
      }
      return {
        tag: tag.replace(/\bhref\s*=\s*([^\s>]+)/i, 'href=' + quote + rewritten + quote),
        baseUrl: baseUrl,
      };
    }
    const rewritten = scope.RProxy.rewriteUrl('/', ctx, ctx.base);
    const endsWithSlash = tag.endsWith('/>');
    const cutLen = endsWithSlash ? 2 : 1;
    const suffix = endsWithSlash ? ' />' : '>';
    let prefix = tag.slice(0, tag.length - cutLen);
    if (!prefix.endsWith(' ')) {
        prefix += ' ';
    }
    return {
      tag: prefix + 'href="' + rewritten + '"' + suffix,
      baseUrl: baseUrl,
    };
  };

  scope.RProxy.rewriteHtmlContent = function(text, ctx) {
    let baseUrl = ctx.base;
    let out = text.replace(/<meta[^>]+http-equiv\s*=\s*(['"]?)content-security-policy\1[^>]*>/gi, '');
    out = out.replace(/<link\b([^>]*\brel\s*=\s*(['"]?)[^'">]*manifest[^'">]*\2[^>]*)>/gi, function(all, attrs) {
      if (/\bcrossorigin\s*=/i.test(attrs)) return all;
      const slash = attrs.endsWith('/') ? ' /' : '';
      if (slash) attrs = attrs.slice(0, -1).trimEnd();
      return '<link' + attrs + ' crossorigin="use-credentials"' + slash + '>';
    });
    out = out.replace(/<base\b[^>]*>/i, (tag) => {
      const rewritten = scope.RProxy.rewriteBaseTag(tag, ctx, baseUrl);
      baseUrl = rewritten.baseUrl;
      return rewritten.tag;
    });
    //属性名锚定在空白边界：\b会匹配data-action/data-src等连字符属性的后缀导致误改写
    out = out.replace(/(^|\s)(style)\s*=\s*(['"])([^'"]*)\3/gi,
      (match, pre, attr, quote, value) => {
        const rewritten = scope.RProxy.rewriteCss(value, ctx, baseUrl);
        return pre + attr + '=' + quote + rewritten + quote;
      });
    out = out.replace(/(^|\s)(ping)\s*=\s*(['"])([^'"]*)\3/gi,
      (match, pre, attr, quote, value) => {
        const rewritten = scope.RProxy.rewritePing(value, ctx, baseUrl);
        return pre + attr + '=' + quote + rewritten + quote;
      });
    out = out.replace(/(^|\s)((?:xlink:)?(?:href|src|action|formaction|poster))\s*=\s*(['"])([^'"]+)\3/gi,
      (match, pre, attr, quote, url) => {
        const rewritten = scope.RProxy.rewriteUrl(url, ctx, baseUrl);
        return pre + attr + '=' + quote + rewritten + quote;
      });
    out = out.replace(/(^|\s)(srcset)\s*=\s*(['"])([^'"]+)\3/gi,
      (match, pre, attr, quote, value) => {
        return pre + attr + '=' + quote + scope.RProxy.rewriteSrcset(value, ctx, baseUrl) + quote;
      });
    out = out.replace(/<style\b[^>]*>([\s\S]*?)<\/style>/gi,
      (match, css) => {
        const rewritten = scope.RProxy.rewriteCss(css, ctx, baseUrl);
        return match.replace(css, rewritten);
      });
    out = out.replace(/<script\b([^>]*)>([\s\S]*?)<\/script\b[^<>]*>/gi, (match, attrs, content) => {
        const typeMatch = attrs.match(/\btype\s*=\s*(?:(['"])(.*?)\1|([^\s>]+))/i);
        const type = typeMatch ? (typeMatch[2] || typeMatch[3]).toLowerCase() : 'text/javascript';
        if (type === 'application/json' || type === 'application/ld+json' || type.indexOf('template') !== -1) {
            return match;
        }
        const rewritten = scope.RProxy.rewriteJs(content, ctx);
        return match.replace(content, rewritten);
    });
    return out;
  };

})(typeof self !== 'undefined' ? self : window);
