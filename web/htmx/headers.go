// Copyright © 2026 Reginald Chapple (Butterfly)
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

// Package htmx provides Butterfly's stdlib html/template + HTMX server-rendered
// web layer: layout/partial rendering, HTMX request/response header helpers,
// RFC 9457 Problem-to-form error binding, strict HTML CSP middleware, browser
// auth guards, and zero-CDN embedded HTMX static assets.
package htmx

import (
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
)

// Standard HTMX request header names.
const (
	HeaderHXRequest     = "HX-Request"
	HeaderHXBoosted     = "HX-Boosted"
	HeaderHXTarget      = "HX-Target"
	HeaderHXTrigger     = "HX-Trigger"
	HeaderHXTriggerName = "HX-Trigger-Name"
	HeaderHXCurrentURL  = "HX-Current-URL"
	HeaderHXPrompt      = "HX-Prompt"
)

// Standard HTMX response header names.
const (
	HeaderHXLocation           = "HX-Location"
	HeaderHXPushURL            = "HX-Push-Url"
	HeaderHXRedirect           = "HX-Redirect"
	HeaderHXRefresh            = "HX-Refresh"
	HeaderHXReplaceURL         = "HX-Replace-Url"
	HeaderHXReswap             = "HX-Reswap"
	HeaderHXRetarget           = "HX-Retarget"
	HeaderHXReselect           = "HX-Reselect"
	HeaderHXTriggerResp        = "HX-Trigger"
	HeaderHXTriggerAfterSettle = "HX-Trigger-After-Settle"
	HeaderHXTriggerAfterSwap   = "HX-Trigger-After-Swap"
)

// IsHTMX reports whether r was initiated by HTMX (`HX-Request: true`).
func IsHTMX(r *http.Request) bool {
	if r == nil {
		return false
	}
	return strings.EqualFold(strings.TrimSpace(r.Header.Get(HeaderHXRequest)), "true")
}

// IsBoosted reports whether r is an HTMX boosted navigation (`HX-Boosted: true`).
func IsBoosted(r *http.Request) bool {
	if r == nil {
		return false
	}
	return strings.EqualFold(strings.TrimSpace(r.Header.Get(HeaderHXBoosted)), "true")
}

// Target returns the DOM ID of the HTMX target element (`HX-Target`), if present.
func Target(r *http.Request) string {
	if r == nil {
		return ""
	}
	return strings.TrimSpace(r.Header.Get(HeaderHXTarget))
}

// CurrentURL returns the browser URL reported by HTMX (`HX-Current-URL`), if present.
func CurrentURL(r *http.Request) string {
	if r == nil {
		return ""
	}
	return strings.TrimSpace(r.Header.Get(HeaderHXCurrentURL))
}

// SetTrigger sets a simple HX-Trigger client-side event name on w.
func SetTrigger(w http.ResponseWriter, event string) {
	if w == nil || strings.TrimSpace(event) == "" {
		return
	}
	w.Header().Set(HeaderHXTriggerResp, strings.TrimSpace(event))
}

// SetTriggerDetail encodes structured HX-Trigger events as JSON on w.
// If w already contains a JSON object in HX-Trigger, the new event keys are merged.
func SetTriggerDetail(w http.ResponseWriter, events map[string]any) error {
	if w == nil || len(events) == 0 {
		return nil
	}
	merged := make(map[string]any, len(events))
	if existing := strings.TrimSpace(w.Header().Get(HeaderHXTriggerResp)); existing != "" {
		if strings.HasPrefix(existing, "{") {
			_ = json.Unmarshal([]byte(existing), &merged)
		} else {
			for name := range strings.SplitSeq(existing, ",") {
				if trimmed := strings.TrimSpace(name); trimmed != "" {
					merged[trimmed] = true
				}
			}
		}
	}
	for k, v := range events {
		merged[k] = v
	}
	raw, err := json.Marshal(merged)
	if err != nil {
		return err
	}
	w.Header().Set(HeaderHXTriggerResp, string(raw))
	return nil
}

// SetToast attaches a structured "toast" HX-Trigger event consumed by butterfly-htmx.js.
// Supported levels are "info", "success", "warning", and "error".
func SetToast(w http.ResponseWriter, level, message string) {
	if w == nil || strings.TrimSpace(message) == "" {
		return
	}
	lvl := strings.ToLower(strings.TrimSpace(level))
	switch lvl {
	case "info", "success", "warning", "error":
	default:
		lvl = "info"
	}
	_ = SetTriggerDetail(w, map[string]any{
		"toast": map[string]string{
			"level":   lvl,
			"message": message,
		},
	})
}

// SetTriggerAfterSwap sets the HX-Trigger-After-Swap header on w.
func SetTriggerAfterSwap(w http.ResponseWriter, event string) {
	if w == nil || strings.TrimSpace(event) == "" {
		return
	}
	w.Header().Set(HeaderHXTriggerAfterSwap, strings.TrimSpace(event))
}

// SetTriggerAfterSettle sets the HX-Trigger-After-Settle header on w.
func SetTriggerAfterSettle(w http.ResponseWriter, event string) {
	if w == nil || strings.TrimSpace(event) == "" {
		return
	}
	w.Header().Set(HeaderHXTriggerAfterSettle, strings.TrimSpace(event))
}

// SetRetarget overrides the CSS selector targeted by an HTMX swap (`HX-Retarget`).
func SetRetarget(w http.ResponseWriter, selector string) {
	if w == nil || strings.TrimSpace(selector) == "" {
		return
	}
	w.Header().Set(HeaderHXRetarget, strings.TrimSpace(selector))
}

// SetReswap overrides how HTMX swaps the response (`HX-Reswap`, e.g. "outerHTML").
func SetReswap(w http.ResponseWriter, strategy string) {
	if w == nil || strings.TrimSpace(strategy) == "" {
		return
	}
	w.Header().Set(HeaderHXReswap, strings.TrimSpace(strategy))
}

// SetPushURL pushes a new URL into the browser history stack (`HX-Push-Url`).
func SetPushURL(w http.ResponseWriter, target string) {
	if w == nil || strings.TrimSpace(target) == "" {
		return
	}
	w.Header().Set(HeaderHXPushURL, strings.TrimSpace(target))
}

// SetReplaceURL replaces the current browser URL (`HX-Replace-Url`).
func SetReplaceURL(w http.ResponseWriter, target string) {
	if w == nil || strings.TrimSpace(target) == "" {
		return
	}
	w.Header().Set(HeaderHXReplaceURL, strings.TrimSpace(target))
}

// SetRefresh instructs HTMX to perform a full page reload (`HX-Refresh: true`).
func SetRefresh(w http.ResponseWriter) {
	if w == nil {
		return
	}
	w.Header().Set(HeaderHXRefresh, "true")
}

// Redirect navigates the browser to target, using `HX-Redirect` (HTTP 200) for
// HTMX requests and standard `303 See Other` for non-HTMX browser requests.
// Targets containing CR/LF control characters are sanitized via SafeRedirectTarget.
func Redirect(w http.ResponseWriter, r *http.Request, target string) {
	safe := sanitizeRedirectLocation(target)
	if IsHTMX(r) {
		w.Header().Set(HeaderHXRedirect, safe)
		w.WriteHeader(http.StatusOK)
		return
	}
	http.Redirect(w, r, safe, http.StatusSeeOther)
}

// SafeRedirectTarget validates that raw is a safe local relative path on this
// origin (starts with '/', does not start with '//' or '/\', has no scheme/host
// and no control characters). Unsafe or empty values return fallback (or "/").
func SafeRedirectTarget(raw, fallback string) string {
	if fallback == "" {
		fallback = "/"
	}
	s := strings.TrimSpace(raw)
	if s == "" || !strings.HasPrefix(s, "/") {
		return fallback
	}
	if strings.HasPrefix(s, "//") || strings.HasPrefix(s, "/\\") {
		return fallback
	}
	if strings.ContainsAny(s, "\r\n\x00\\") {
		return fallback
	}
	u, err := url.Parse(s)
	if err != nil || u.Scheme != "" || u.Host != "" || u.User != nil {
		return fallback
	}
	return s
}

func sanitizeRedirectLocation(target string) string {
	s := strings.TrimSpace(target)
	if s == "" || strings.ContainsAny(s, "\r\n\x00") {
		return "/"
	}
	return s
}
