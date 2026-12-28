(function(){
  var ctx = RProxy.parseContext(location.href);
  if (ctx && window.console && console.log) {
    console.log('[rproxy] ctx', ctx.prefix, ctx.base && ctx.base.href);
  }
  if (!ctx) return;
  
  function rewrite(url) {
    return RProxy.rewriteUrl(url, ctx);
  }
  function toLower(name) {
    return typeof name === 'string' ? name.toLowerCase() : '';
  }
  var attrRewriters = {
    href: RProxy.rewriteUrl,
    src: RProxy.rewriteUrl,
    action: RProxy.rewriteUrl,
    formaction: RProxy.rewriteUrl,
    poster: RProxy.rewriteUrl,
    srcset: RProxy.rewriteSrcset,
    ping: RProxy.rewritePing,
    style: RProxy.rewriteCss,
  };
  function rewriteAttrValue(name, value) {
    var lower = toLower(name);
    if (lower === 'href') {
      value = RProxy.cleanLeakedProxyUrl(value, ctx);
    }
    var handler = attrRewriters[lower];
    if (handler) return handler(value, ctx);
    return value;
  }
  function shouldUnwrapAttr(name) {
    var lower = toLower(name);
    return lower === 'href' || lower === 'src' || lower === 'action' || lower === 'formaction' || lower === 'poster';
  }

  // 在任何对外伪装 patch 之前保存原生 getter/方法，代理内部判断一律读取真实值，
  // 避免读取到自己 unwrap 后的伪装值导致比较失真或重复改写。
  var origGetAttr = Element.prototype.getAttribute;
  var origSetAttr = Element.prototype.setAttribute;
  var navDestUrlDesc = (window.NavigationDestination && NavigationDestination.prototype)
    ? Object.getOwnPropertyDescriptor(NavigationDestination.prototype, 'url')
    : null;
  var origNavDestUrl = (navDestUrlDesc && typeof navDestUrlDesc.get === 'function')
    ? navDestUrlDesc.get
    : null;

  function rewriteRawAttr(el, name) {
    if (!el || typeof origGetAttr !== 'function' || typeof origSetAttr !== 'function') return;
    var rawVal = origGetAttr.call(el, name);
    if (typeof rawVal !== 'string' || !rawVal) return;
    var trimmed = rawVal.trim();
    if (!trimmed || trimmed.indexOf('#') === 0 || trimmed.toLowerCase().indexOf('javascript:') === 0) return;
    var rewritten = rewrite(rawVal);
    if (rewritten !== rawVal) {
      origSetAttr.call(el, name, rewritten);
    }
  }

  function rewriteFormTarget(form, submitter) {
    if (submitter && typeof origGetAttr === 'function') {
      var rawFormAction = origGetAttr.call(submitter, 'formaction');
      if (typeof rawFormAction === 'string') {
        if (rawFormAction) rewriteRawAttr(submitter, 'formaction');
        return;
      }
    }
    if (form && form.tagName === 'FORM') {
      rewriteRawAttr(form, 'action');
    }
  }

  function isSubmitControl(node) {
    if (!node || !node.tagName) return false;
    var tag = node.tagName;
    if (tag === 'BUTTON') {
      var btnType = (typeof node.type === 'string' ? node.type : '').toLowerCase();
      return !btnType || btnType === 'submit';
    }
    if (tag === 'INPUT') {
      var inpType = (typeof node.type === 'string' ? node.type : '').toLowerCase();
      return inpType === 'submit' || inpType === 'image';
    }
    return false;
  }

  try {
    if (window.navigation && navigation.addEventListener) {
      navigation.addEventListener('navigate', function(event){
        try {
          if (!event || event.hashChange || event.downloadRequest || event.formData) return;
          if (event.navigationType === 'reload' || event.navigationType === 'traverse') return;

          var dest = event.destination;
          if (!dest || dest.sameDocument) return;

          var rawDestUrl = origNavDestUrl ? origNavDestUrl.call(dest) : dest.url;
          if (!rawDestUrl) return;
          var rewritten = rewrite(rawDestUrl);
          var absRewritten = rewritten;
          try {
            absRewritten = new URL(rewritten, window.location.href).href;
            if (absRewritten === rawDestUrl) return;
          } catch (e) {
            if (rewritten === rawDestUrl) return;
          }
          if (!event.cancelable) return;
          event.preventDefault();
          if (event.navigationType === 'replace') {
            window.location.replace(rewritten);
          } else {
            window.location.href = rewritten;
          }
        } catch (e) {}
      });
    }
  } catch (e) {}
  var origFetch = window.fetch;
  if (origFetch) {
    //与fetch语义一致：init成员存在时覆盖Request的对应项
    function mergeReqInit(req, init) {
      var newInit = Object.assign({}, init);
      ['method', 'mode', 'credentials', 'cache', 'redirect', 'referrer', 'referrerPolicy',
       'integrity', 'keepalive', 'signal', 'priority'].forEach(function(k) {
        if (newInit[k] === undefined && req[k] !== undefined) {
          newInit[k] = req[k];
        }
      });
      return newInit;
    }
    //Origin是禁止头无法直接设置，把页面真实源捎在标记头里，由服务端改写Origin
    function markerHeaders(src) {
      var headers = new Headers(src);
      if (ctx && ctx.base && !headers.has('X-Rproxy-Origin')) {
        headers.set('X-Rproxy-Origin', ctx.base.origin);
      }
      return headers;
    }
    window.fetch = function(input, init){
      try {
        if (typeof input === 'string') {
          input = rewrite(input);
        } else if (input && typeof input === 'object' && input.url) {
          var rewrittenUrl = rewrite(input.url);
          if (!input.body) {
            input = new Request(rewrittenUrl, input);
          } else if (rewrittenUrl !== input.url) {
            //URL要变且带body：body流不能跨Request二次传输(流式上传的fetch在
            //Chromium上不可用)，缓冲成blob后以字符串URL+init重建；
            //init.body为非null值时按覆盖语义无需缓冲(null与缺省一样保留原body)
            var req = input;
            var self = this;
            var rebuild = function(blob) {
              try {
                var newInit = mergeReqInit(req, init);
                if (blob !== null) newInit.body = blob;
                var src = (init && init.headers !== undefined && init.headers !== null)
                  ? init.headers : req.headers;
                newInit.headers = markerHeaders(src);
                return origFetch.call(self, rewrittenUrl, newInit);
              } catch (e) {
                //退回原生调用，按原生语义处理
                return origFetch.call(self, req, init);
              }
            };
            if (init && init.body !== undefined && init.body !== null) {
              return rebuild(null);
            }
            return req.blob().then(rebuild, function() {
              //body读取失败(已被使用等)时退回原生调用
              return origFetch.call(self, req, init);
            });
          }
          //URL无需改写的带body Request落空到下方公共逻辑：原Request直接透传
          //(fetch(req,init)会保留body)，不重新缓冲
        }
        if (ctx && ctx.base) {
          init = Object.assign({}, init);
          //与fetch语义一致：init.headers存在时整体覆盖Request自带headers
          var src = (init.headers !== undefined && init.headers !== null) ? init.headers
            : ((input && typeof input === 'object' && input.headers) ? input.headers : undefined);
          init.headers = markerHeaders(src);
        }
      } catch (e) {}
      return origFetch.call(this, input, init);
    };
  }
  var origOpen = XMLHttpRequest.prototype.open;
  if (origOpen) {
    XMLHttpRequest.prototype.open = function(method, url){
      try { url = rewrite(url); } catch (e) {}
      return origOpen.apply(this, arguments);
    };
    //setRequestHeader只能在open之后send之前调用，故在send前补标记头
    var origSend = XMLHttpRequest.prototype.send;
    XMLHttpRequest.prototype.send = function(){
      try {
        if (ctx && ctx.base) this.setRequestHeader('X-Rproxy-Origin', ctx.base.origin);
      } catch (e) {}
      return origSend.apply(this, arguments);
    };
  }
  var origWinOpen = window.open;
  if (origWinOpen) {
    window.open = function(url, target, features){
      if (url && typeof url === 'string') {
        try { url = rewrite(url); } catch(e){}
      }
      return origWinOpen.call(this, url, target, features);
    };
  }
  var origPushState = history.pushState;
  if (origPushState && (!window.History || !window.History.prototype || !window.History.prototype.__rproxy_patched)) {
    history.pushState = function(state, unused, url){
      if (url && typeof url === 'string') {
        try { url = RProxy.normalizeProxyPath(rewrite(url)); } catch(e){}
      } else if (url && typeof url === 'object' && url.toString) {
         try { url = RProxy.normalizeProxyPath(rewrite(url.toString())); } catch(e){}
      }
      return origPushState.call(this, state, unused, url);
    };
  }
  var origReplaceState = history.replaceState;
  if (origReplaceState && (!window.History || !window.History.prototype || !window.History.prototype.__rproxy_patched)) {
    history.replaceState = function(state, unused, url){
      if (url && typeof url === 'string') {
        try { url = RProxy.normalizeProxyPath(rewrite(url)); } catch(e){}
      } else if (url && typeof url === 'object' && url.toString) {
         try { url = RProxy.normalizeProxyPath(rewrite(url.toString())); } catch(e){}
      }
      return origReplaceState.call(this, state, unused, url);
    };
  }

  window.addEventListener('click', function(e){
      if (e.defaultPrevented) return;
      
      var path = e.composedPath ? e.composedPath() : [];
      var linkTarget = null;
      var submitterTarget = null;
      
      // Use composedPath to find anchor tags and form submit controls even inside Shadow DOM
      for (var i = 0; i < path.length; i++) {
          var node = path[i];
          if (!linkTarget && node.tagName === 'A' && node.href) {
              linkTarget = node;
          }
          if (!submitterTarget && isSubmitControl(node)) {
              submitterTarget = node;
          }
          if (node === document || (linkTarget && submitterTarget)) break;
      }
      
      if (path.length === 0) {
           // Fallback for browsers without composedPath
           var cur = e.target;
           while(cur && cur !== document){
               if(!linkTarget && cur.tagName === 'A' && cur.href){
                   linkTarget = cur;
               }
               if(!submitterTarget && isSubmitControl(cur)){
                   submitterTarget = cur;
               }
               if (linkTarget && submitterTarget) break;
               cur = cur.parentNode;
           }
      }

      if (linkTarget) {
          rewriteRawAttr(linkTarget, 'href');
      }
      if (submitterTarget) {
          try {
              rewriteFormTarget(submitterTarget.form, submitterTarget);
          } catch (err) {}
      }
  }, true);

  function onFormSubmit(e) {
      if (e.defaultPrevented) return;
      try {
          rewriteFormTarget(e.target, e.submitter);
      } catch (err) {}
  }

  window.addEventListener('submit', onFormSubmit, true);

  if (Element.prototype.attachShadow) {
      var origAttachShadow = Element.prototype.attachShadow;
      Element.prototype.attachShadow = function(init) {
          var shadow = origAttachShadow.call(this, init);
          try {
              if (shadow && shadow.addEventListener) {
                  shadow.addEventListener('submit', onFormSubmit, true);
              }
          } catch (e) {}
          return shadow;
      };
  }

  if (window.HTMLFormElement && HTMLFormElement.prototype) {
      var origFormSubmit = HTMLFormElement.prototype.submit;
      if (typeof origFormSubmit === 'function') {
          HTMLFormElement.prototype.submit = function() {
              try { rewriteFormTarget(this, null); } catch (e) {}
              return origFormSubmit.apply(this, arguments);
          };
      }
      var origRequestSubmit = HTMLFormElement.prototype.requestSubmit;
      if (typeof origRequestSubmit === 'function') {
          HTMLFormElement.prototype.requestSubmit = function(submitter) {
              try { rewriteFormTarget(this, submitter); } catch (e) {}
              return origRequestSubmit.apply(this, arguments);
          };
      }
  }
  var origBeacon = navigator.sendBeacon;
  if (origBeacon) {
    navigator.sendBeacon = function(url, data){
      try { url = rewrite(url); } catch (e) {}
      return origBeacon.call(this, url, data);
    };
  }

  function unwrap(url) {
    if (!url || typeof url !== 'string') return url;
    var c = RProxy.parseContext(url);
    if (c && c.base) return c.base.href;
    return url;
  }

  Element.prototype.getAttribute = function(name) {
    var val = origGetAttr.call(this, name);
    if (typeof val === 'string' && shouldUnwrapAttr(name)) {
       if (val.trim().indexOf('#') === 0) return val;
       return unwrap(val);
    }
    return val;
  };

  Element.prototype.setAttribute = function(name, value){
    if (typeof value === 'string') {
      value = rewriteAttrValue(name, value);
      if (toLower(name) === 'sandbox' && this.tagName === 'IFRAME') {
        if (!/\ballow-scripts\b/i.test(value)) value = (value ? value + ' ' : '') + 'allow-scripts';
      }
    }
    return origSetAttr.call(this, name, value);
  };

  if (RProxy.patchWindow) {
    RProxy.patchWindow(ctx);
  }

  function patchProp(proto, prop, handler){
    if (!proto) return;
    var desc = Object.getOwnPropertyDescriptor(proto, prop);
    if (!desc || desc.__rproxy_patched) return;
    var newDesc = {
      configurable: true,
      enumerable: desc.enumerable,
    };
    if (desc.get) {
      newDesc.get = function() {
        var val = desc.get.call(this);
        if (typeof val === 'string' && shouldUnwrapAttr(prop)) {
          if (prop === 'href' && typeof origGetAttr === 'function') {
            var rawHref = origGetAttr.call(this, 'href');
            if (typeof rawHref === 'string') {
              var trimmedRawHref = rawHref.trim();
              if (trimmedRawHref.indexOf('#') === 0) return val;
            }
          }
          return unwrap(val);
        }
        return val;
      };
    }
    if (desc.set) {
      newDesc.set = function(value) {
        if (typeof value === 'string') {
          value = handler(value, ctx);
        }
        return desc.set.call(this, value);
      };
    }
    Object.defineProperty(proto, prop, newDesc);
    Object.defineProperty(newDesc.get || newDesc.set, '__rproxy_patched', { value: true, enumerable: false });
  }

  function patchGetter(proto, prop, mapper){
    if (!proto) return;
    var desc = Object.getOwnPropertyDescriptor(proto, prop);
    if (!desc || !desc.get || desc.__rproxy_patched) return;
    var newDesc = {
      configurable: true,
      enumerable: desc.enumerable,
      get: function() {
        return mapper(desc.get.call(this));
      },
      set: desc.set,
    };
    Object.defineProperty(proto, prop, newDesc);
    Object.defineProperty(newDesc.get, '__rproxy_patched', { value: true, enumerable: false });
  }

  function wrapCtor(name) {
      var Orig = window[name];
      if (!Orig) return;
      var Wrapped = function(url, options) {
          return new Orig(rewrite(url), options);
      };
      Wrapped.prototype = Orig.prototype;
      try { Object.setPrototypeOf(Wrapped, Orig); } catch(e) {}
      try {
          Object.getOwnPropertyNames(Orig).forEach(function(key) {
              if (key in Wrapped) return;
              try { Wrapped[key] = Orig[key]; } catch(e) {}
          });
      } catch(e) {}
      window[name] = Wrapped;
  }
  wrapCtor('Worker');
  wrapCtor('SharedWorker');
  if (window.PerformanceResourceTiming) {
      patchGetter(PerformanceResourceTiming.prototype, 'name', unwrap);
  }
  if (window.PerformanceNavigationTiming) {
      patchGetter(PerformanceNavigationTiming.prototype, 'name', unwrap);
  }
  if (window.performance) {
      var origGetEntriesByType = performance.getEntriesByType;
      if (origGetEntriesByType) {
          performance.getEntriesByType = function(type) {
              var entries = origGetEntriesByType.call(this, type);
              if (type === 'navigation' && Array.isArray(entries)) {
                  entries.forEach(function(entry) {
                      if (!entry || typeof entry.name !== 'string') return;
                      var fixed = unwrap(entry.name);
                      if (fixed === entry.name) return;
                      try {
                          Object.defineProperty(entry, 'name', {
                              configurable: true,
                              enumerable: true,
                              get: function() { return fixed; }
                          });
                      } catch (e) {
                          try { entry.name = fixed; } catch (e2) {}
                      }
                  });
              }
              return entries;
          };
      }
      var origGetEntriesByName = performance.getEntriesByName;
      if (origGetEntriesByName) {
          performance.getEntriesByName = function(name, type) {
              var entries = origGetEntriesByName.call(this, name, type);
              if (type === 'navigation' && Array.isArray(entries)) {
                  entries.forEach(function(entry) {
                      if (!entry || typeof entry.name !== 'string') return;
                      var fixed = unwrap(entry.name);
                      if (fixed === entry.name) return;
                      try {
                          Object.defineProperty(entry, 'name', {
                              configurable: true,
                              enumerable: true,
                              get: function() { return fixed; }
                          });
                      } catch (e) {
                          try { entry.name = fixed; } catch (e2) {}
                      }
                  });
              }
              return entries;
          };
      }
  }
  if (window.NavigationHistoryEntry) {
      patchGetter(NavigationHistoryEntry.prototype, 'url', unwrap);
  }
  if (window.NavigationDestination) {
      patchGetter(NavigationDestination.prototype, 'url', unwrap);
  }
  if (window.WebSocket) {
      var origWS = window.WebSocket;

      // Wrap WebSocket to rewrite URL for rproxy, but preserve static constants
      // (WebSocket.OPEN/CONNECTING/CLOSING/CLOSED) and other static props.
      // NOTE: Avoid block-scoped function declarations for broad browser compatibility
      // (Annex B semantics can differ). Use a function expression instead.
      var WrappedWS = function(url, protocols) {
          return new origWS(rewrite(url), protocols);
      };
      WrappedWS.prototype = origWS.prototype;

      // Preserve WebSocket static constants and other static properties.
      // Prefer copying full descriptors (writable/configurable/enumerable) to better match native API surface.
      try {
          var skip = { length: 1, name: 1, prototype: 1, arguments: 1, caller: 1 };
          Object.getOwnPropertyNames(origWS).forEach(function(k){
              if (Object.prototype.hasOwnProperty.call(WrappedWS, k)) return;
              if (skip[k]) return;
              var desc;
              try { desc = Object.getOwnPropertyDescriptor(origWS, k); } catch (e) { desc = null; }
              if (!desc) return;
              try {
                  Object.defineProperty(WrappedWS, k, desc);
              } catch (e) {
                  // Fallback: best-effort assignment.
                  try { WrappedWS[k] = origWS[k]; } catch (e2) {}
              }
          });
      } catch (e) {}

      // Preserve prototype chain where possible (after defining own props).
      try { Object.setPrototypeOf(WrappedWS, origWS); } catch (e) {}

      // Preserve the constructor name when possible.
      try { Object.defineProperty(WrappedWS, 'name', { value: 'WebSocket' }); } catch (e) {}

      window.WebSocket = WrappedWS;
  }
  ['HTMLAnchorElement', 'HTMLAreaElement'].forEach(function(cls){
      var proto = window[cls] && window[cls].prototype;
      if (!proto) return;
      var origHrefDesc = Object.getOwnPropertyDescriptor(proto, 'href');
      var origHrefGet = (origHrefDesc && typeof origHrefDesc.get === 'function') ? origHrefDesc.get : null;
      ['protocol', 'host', 'hostname', 'port', 'pathname', 'search', 'hash', 'origin'].forEach(function(prop){
          var desc = Object.getOwnPropertyDescriptor(proto, prop);
          if (desc && desc.get) {
              Object.defineProperty(proto, prop, {
                  configurable: true,
                  enumerable: true,
                  get: function() {
                      var val = desc.get.call(this);
                      var rawHref = origHrefGet ? origHrefGet.call(this) : this.href;
                      if (!rawHref) return val;
                      var c = RProxy.parseContext(rawHref);
                      if (c && c.base) return c.base[prop];
                      return val;
                  },
                  set: desc.set ? function(v) { return desc.set.call(this, v); } : undefined
              });
          }
      });
  });

  patchProp(HTMLAnchorElement && HTMLAnchorElement.prototype, 'href', RProxy.rewriteUrl);
  patchProp(HTMLAreaElement && HTMLAreaElement.prototype, 'href', RProxy.rewriteUrl);
  patchProp(HTMLLinkElement && HTMLLinkElement.prototype, 'href', RProxy.rewriteUrl);
  patchProp(HTMLBaseElement && HTMLBaseElement.prototype, 'href', RProxy.rewriteUrl);
  patchProp(HTMLFormElement && HTMLFormElement.prototype, 'action', RProxy.rewriteUrl);
  patchProp(HTMLButtonElement && HTMLButtonElement.prototype, 'formAction', RProxy.rewriteUrl);
  patchProp(HTMLInputElement && HTMLInputElement.prototype, 'formAction', RProxy.rewriteUrl);
  patchProp(HTMLImageElement && HTMLImageElement.prototype, 'src', RProxy.rewriteUrl);
  patchProp(HTMLScriptElement && HTMLScriptElement.prototype, 'src', RProxy.rewriteUrl);
  patchProp(HTMLIFrameElement && HTMLIFrameElement.prototype, 'src', RProxy.rewriteUrl);
  patchProp(HTMLVideoElement && HTMLVideoElement.prototype, 'poster', RProxy.rewriteUrl);
  patchProp(HTMLVideoElement && HTMLVideoElement.prototype, 'src', RProxy.rewriteUrl);
  patchProp(HTMLAudioElement && HTMLAudioElement.prototype, 'src', RProxy.rewriteUrl);
  patchProp(HTMLSourceElement && HTMLSourceElement.prototype, 'src', RProxy.rewriteUrl);
  patchProp(HTMLAnchorElement && HTMLAnchorElement.prototype, 'ping', RProxy.rewritePing);
  // patchProp(CSSStyleDeclaration && CSSStyleDeclaration.prototype, 'cssText', RProxy.rewriteCss);
  var origSetProp = CSSStyleDeclaration && CSSStyleDeclaration.prototype && CSSStyleDeclaration.prototype.setProperty;
  if (origSetProp) {
    CSSStyleDeclaration.prototype.setProperty = function(name, value, priority){
      try {
        if (typeof value === 'string') value = RProxy.rewriteCss(value, ctx);
      } catch (e) {}
      return origSetProp.call(this, name, value, priority);
    };
  }
  function patchAttr(el, name, handler){
    var val = (typeof origGetAttr === 'function') ? origGetAttr.call(el, name) : el.getAttribute(name);
    if (!val) return;
    var rewritten = handler ? handler(val, ctx) : val;
    if (rewritten !== val) {
      if (typeof origSetAttr === 'function') origSetAttr.call(el, name, rewritten);
      else el.setAttribute(name, rewritten);
    }
  }
  function patchStyleEl(el){
    if (!el || el.tagName !== 'STYLE') return;
    var css = el.textContent || '';
    var rewritten = RProxy.rewriteCss(css, ctx);
    if (rewritten !== css) el.textContent = rewritten;
  }
  function patchNode(node){
    if (!node || node.nodeType !== 1) return;
    var el = node;
    if (el.tagName === 'A') {
      patchAttr(el, 'href', RProxy.rewriteUrl);
      patchAttr(el, 'ping', RProxy.rewritePing);
    }
    if (el.tagName === 'IMG' || el.tagName === 'SCRIPT' || el.tagName === 'IFRAME') {
      patchAttr(el, 'src', RProxy.rewriteUrl);
    }
    if (el.tagName === 'FORM') patchAttr(el, 'action', RProxy.rewriteUrl);
    if ((el.tagName === 'BUTTON' || el.tagName === 'INPUT') && el.hasAttribute && el.hasAttribute('formaction')) {
      patchAttr(el, 'formaction', RProxy.rewriteUrl);
    }
    if (el.tagName === 'VIDEO' || el.tagName === 'AUDIO') patchAttr(el, 'poster', RProxy.rewriteUrl);
    if (el.hasAttribute && el.hasAttribute('srcset')) patchAttr(el, 'srcset', RProxy.rewriteSrcset);
    if (el.hasAttribute && el.hasAttribute('style')) patchAttr(el, 'style', RProxy.rewriteCss);
    if (el.tagName === 'BASE') patchAttr(el, 'href', RProxy.rewriteUrl);
    if (el.tagName === 'STYLE') patchStyleEl(el);
    if (el.tagName === 'IFRAME' && el.hasAttribute && el.hasAttribute('sandbox')) {
      var sb = (typeof origGetAttr === 'function' ? origGetAttr.call(el, 'sandbox') : el.getAttribute('sandbox')) || '';
      if (!/\ballow-scripts\b/i.test(sb)) {
        var nextSb = (sb ? sb + ' ' : '') + 'allow-scripts';
        if (typeof origSetAttr === 'function') origSetAttr.call(el, 'sandbox', nextSb);
        else el.setAttribute('sandbox', nextSb);
      }
    }
  }
  var mo = new MutationObserver(function(muts){
    muts.forEach(function(m){
      m.addedNodes && m.addedNodes.forEach(function(n){
        patchNode(n);
        if (n.querySelectorAll) {
          n.querySelectorAll('[href],[src],[action],[formaction],[poster],[srcset],[ping],base[href]').forEach(patchNode);
          n.querySelectorAll('style').forEach(patchStyleEl);
        }
      });
    });
  });
  mo.observe(document.documentElement, { childList: true, subtree: true });
  document.querySelectorAll('[href],[src],[action],[formaction],[poster],[srcset],[ping],base[href],style').forEach(patchNode);
})();
