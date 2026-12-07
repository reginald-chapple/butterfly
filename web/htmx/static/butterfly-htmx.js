// Copyright © 2026 Reginald Chapple (Butterfly)
// Licensed under the Apache License, Version 2.0.
//
// Butterfly HTMX runtime helper:
// 1. Automatically attaches X-CSRF-Token on mutating HTMX requests from the
//    butterfly_csrf cookie (falling back to <meta name="csrf-token">).
// 2. Enables HTMX fragment swapping on HTTP 422 validation error responses.
// 3. Renders accessible toast notifications from HX-Trigger {"toast": ...} events.
// 4. Wires native EventSource SSE listeners for elements carrying
//    data-bf-sse-url and data-bf-sse-event under strict script-src 'self' CSP.
(function () {
  "use strict";

  function readCookie(name) {
    var prefix = name + "=";
    var parts = document.cookie ? document.cookie.split(";") : [];
    for (var i = 0; i < parts.length; i++) {
      var c = parts[i].trim();
      if (c.indexOf(prefix) === 0) {
        return decodeURIComponent(c.substring(prefix.length));
      }
    }
    return "";
  }

  function getCSRFToken() {
    var fromCookie = readCookie("bf_csrf") || readCookie("butterfly_csrf") || readCookie("XSRF-TOKEN");
    if (fromCookie) {
      return fromCookie;
    }
    var meta = document.querySelector('meta[name="csrf-token"]');
    return meta ? (meta.getAttribute("content") || "") : "";
  }

  document.addEventListener("htmx:configRequest", function (evt) {
    var verb = (evt.detail.verb || "get").toUpperCase();
    if (verb === "GET" || verb === "HEAD" || verb === "OPTIONS") {
      return;
    }
    if (!evt.detail.headers["X-CSRF-Token"] && !evt.detail.headers["X-XSRF-Token"]) {
      var token = getCSRFToken();
      if (token) {
        evt.detail.headers["X-CSRF-Token"] = token;
      }
    }
  });

  document.addEventListener("htmx:beforeSwap", function (evt) {
    if (evt.detail.xhr && evt.detail.xhr.status === 422) {
      evt.detail.shouldSwap = true;
      evt.detail.isError = false;
    }
  });

  document.addEventListener("toast", function (evt) {
    var detail = evt.detail || {};
    var message = typeof detail === "string" ? detail : (detail.message || "");
    if (!message) {
      return;
    }
    var level = (typeof detail === "object" && detail.level) ? String(detail.level) : "info";
    var allowed = { info: true, success: true, warning: true, error: true };
    if (!allowed[level]) {
      level = "info";
    }

    var container = document.getElementById("butterfly-toasts");
    if (!container) {
      container = document.createElement("div");
      container.id = "butterfly-toasts";
      container.className = "bf-toasts";
      container.setAttribute("aria-live", "polite");
      document.body.appendChild(container);
    }

    var el = document.createElement("div");
    el.className = "bf-toast bf-toast-" + level;
    el.setAttribute("role", "status");
    el.textContent = message;
    container.appendChild(el);

    window.setTimeout(function () {
      if (el.parentNode) {
        el.parentNode.removeChild(el);
      }
    }, 4000);
  });

  // ---------------------------------------------------------------------------
  // Built-in SSE bridge (data-bf-sse-url + data-bf-sse-event -> htmx.trigger)
  // ---------------------------------------------------------------------------
  var activeSSE = [];

  function closeSSE(el) {
    if (!el || !el.__bfSSE) {
      return;
    }
    try {
      el.__bfSSE.source.close();
    } catch (_) {
      // ignore close errors
    }
    var idx = activeSSE.indexOf(el);
    if (idx !== -1) {
      activeSSE.splice(idx, 1);
    }
    delete el.__bfSSE;
  }

  function dispatchSSEEvent(el, eventName, rawData) {
    var detail = rawData;
    if (typeof rawData === "string" && rawData.length > 0) {
      try {
        detail = JSON.parse(rawData);
      } catch (_) {
        detail = { raw: rawData };
      }
    }
    if (window.htmx && typeof window.htmx.trigger === "function") {
      window.htmx.trigger(el, eventName, detail);
      return;
    }
    el.dispatchEvent(new CustomEvent(eventName, { bubbles: true, detail: detail }));
  }

  function bindSSEElement(el) {
    if (typeof window.EventSource !== "function" || !el || !el.getAttribute) {
      return;
    }
    var url = (el.getAttribute("data-bf-sse-url") || "").trim();
    if (!url) {
      return;
    }
    if (el.__bfSSE && el.__bfSSE.url === url) {
      return;
    }
    closeSSE(el);

    var rawEvents = (el.getAttribute("data-bf-sse-event") || "message").trim();
    var events = rawEvents.split(",").map(function (s) {
      return s.trim();
    }).filter(function (s) {
      return s.length > 0;
    });
    if (events.length === 0) {
      events = ["message"];
    }

    var source = new window.EventSource(url, { withCredentials: true });
    for (var i = 0; i < events.length; i++) {
      (function (evName) {
        source.addEventListener(evName, function (msg) {
          dispatchSSEEvent(el, evName, msg ? msg.data : null);
        });
      })(events[i]);
    }

    el.__bfSSE = { url: url, source: source };
    activeSSE.push(el);
  }

  function scanSSE(root) {
    var scope = root && root.querySelectorAll ? root : document;
    if (scope !== document && scope.hasAttribute && scope.hasAttribute("data-bf-sse-url")) {
      bindSSEElement(scope);
    }
    var nodes = scope.querySelectorAll("[data-bf-sse-url]");
    for (var i = 0; i < nodes.length; i++) {
      bindSSEElement(nodes[i]);
    }
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", function () {
      scanSSE(document);
    });
  } else {
    scanSSE(document);
  }

  document.addEventListener("htmx:afterSettle", function (evt) {
    if (evt.detail && evt.detail.elt) {
      scanSSE(evt.detail.elt);
    }
  });

  document.addEventListener("htmx:beforeCleanupElement", function (evt) {
    var elt = evt.detail && evt.detail.elt;
    if (!elt) {
      return;
    }
    closeSSE(elt);
    if (elt.querySelectorAll) {
      var children = elt.querySelectorAll("[data-bf-sse-url]");
      for (var i = 0; i < children.length; i++) {
        closeSSE(children[i]);
      }
    }
  });

  window.addEventListener("beforeunload", function () {
    for (var i = activeSSE.length - 1; i >= 0; i--) {
      closeSSE(activeSSE[i]);
    }
  });
})();
