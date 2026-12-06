// Copyright © 2026 Reginald Chapple (Butterfly)
// Licensed under the Apache License, Version 2.0.
//
// Butterfly HTMX runtime helper:
// 1. Automatically attaches X-CSRF-Token on mutating HTMX requests from the
//    butterfly_csrf cookie (falling back to <meta name="csrf-token">).
// 2. Enables HTMX fragment swapping on HTTP 422 validation error responses.
// 3. Renders accessible toast notifications from HX-Trigger {"toast": ...} events.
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
})();
