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

package htmx

import (
	"bytes"
	"errors"
	"fmt"
	"html"
	"html/template"
	"io/fs"
	"net/http"
	"os"
	"path"
	"slices"
	"strings"
	"sync"
	"time"

	"butterfly/auth/session"
)

// ContentTypeHTML is the standard media type emitted by Renderer responses.
const ContentTypeHTML = "text/html; charset=utf-8"

// Renderer compiles and renders stdlib html/template pages (paired with a base
// layout and shared partials) and standalone HTMX fragments. Templates are
// compiled once and cached safely for concurrent use unless dev reload is enabled.
type Renderer struct {
	fsys         fs.FS
	layoutPath   string
	partialGlobs []string
	funcs        template.FuncMap
	devReloadDir string

	mu    sync.RWMutex
	cache map[string]*template.Template
}

// RendererOption customizes a Renderer created via NewRenderer.
type RendererOption func(*Renderer)

// WithLayout overrides the default base layout template path ("layouts/base.html").
func WithLayout(layoutPath string) RendererOption {
	return func(r *Renderer) {
		if trimmed := strings.TrimSpace(layoutPath); trimmed != "" {
			r.layoutPath = path.Clean(trimmed)
		}
	}
}

// WithPartials sets one or more fs.Glob patterns for shared partial templates
// included in every page and partial render (default: "partials/*.html").
func WithPartials(globs ...string) RendererOption {
	return func(r *Renderer) {
		r.partialGlobs = nil
		for _, g := range globs {
			if trimmed := strings.TrimSpace(g); trimmed != "" {
				r.partialGlobs = append(r.partialGlobs, trimmed)
			}
		}
	}
}

// WithFuncs merges additional template functions into DefaultFuncs().
func WithFuncs(funcs template.FuncMap) RendererOption {
	return func(r *Renderer) {
		for k, v := range funcs {
			r.funcs[k] = v
		}
	}
}

// WithDevReload instructs the Renderer to re-read and re-parse templates from
// dir on disk on every render call for instant local iteration. Leave empty in
// production so templates remain cached in memory.
func WithDevReload(dir string) RendererOption {
	return func(r *Renderer) {
		r.devReloadDir = strings.TrimSpace(dir)
	}
}

// NewRenderer constructs a Renderer backed by fsys (typically an embed.FS).
func NewRenderer(fsys fs.FS, opts ...RendererOption) (*Renderer, error) {
	r := &Renderer{
		fsys:         fsys,
		layoutPath:   "layouts/base.html",
		partialGlobs: []string{"partials/*.html"},
		funcs:        DefaultFuncs(),
		cache:        make(map[string]*template.Template),
	}
	for _, opt := range opts {
		if opt != nil {
			opt(r)
		}
	}
	if r.fsys == nil && r.devReloadDir == "" {
		return nil, errors.New("htmx: template filesystem or dev reload directory is required")
	}
	return r, nil
}

// PageData is a convenience envelope for full-page templates that carries
// session auth state, verified CSRF token, validation errors, and page payload.
type PageData struct {
	Title         string
	CSRFToken     string
	CurrentPath   string
	Authenticated bool
	UserEmail     string
	UserID        string
	IsStaff       bool
	IsSuperuser   bool
	Errors        FormErrors
	Data          any
}

// NewPageData builds a PageData populated from r's request context (verified
// CSRF token, authenticated identity, and current request path).
func NewPageData(r *http.Request, title string, data any) PageData {
	pd := PageData{
		Title: title,
		Data:  data,
	}
	if r == nil {
		return pd
	}
	pd.CurrentPath = r.URL.Path
	pd.CSRFToken = session.CSRFTokenFromContext(r.Context())
	if id, ok := session.IdentityFromContext(r.Context()); ok && id != nil {
		pd.Authenticated = true
		pd.UserID = id.ID
		pd.UserEmail = id.PrimaryEmail()
		pd.IsStaff = id.IsStaff
		pd.IsSuperuser = id.IsSuperuser
	}
	return pd
}

// RenderPage renders pagePath inside the Renderer's base layout along with all
// shared partials, buffering the HTML before writing headers so template errors
// never produce a truncated 200 OK response.
func (r *Renderer) RenderPage(w http.ResponseWriter, req *http.Request, status int, pagePath string, data any) error {
	cleanPage, err := cleanTemplatePath(pagePath)
	if err != nil {
		return err
	}
	tmpl, err := r.loadPageTemplate(cleanPage)
	if err != nil {
		return err
	}

	execName := path.Base(r.layoutPath)
	if tmpl.Lookup("base") != nil {
		execName = "base"
	}

	var buf bytes.Buffer
	if err := tmpl.ExecuteTemplate(&buf, execName, data); err != nil {
		return fmt.Errorf("htmx: executing page %q: %w", cleanPage, err)
	}

	if status == 0 {
		status = http.StatusOK
	}
	w.Header().Set("Content-Type", ContentTypeHTML)
	w.Header().Add("Vary", HeaderHXRequest)
	w.WriteHeader(status)
	_, err = w.Write(buf.Bytes())
	return err
}

// RenderPartial renders an HTMX HTML fragment from partialPath along with shared
// partials. When blockName is non-empty, that named {{ define }} block is
// executed; otherwise path.Base(partialPath) is executed.
func (r *Renderer) RenderPartial(w http.ResponseWriter, _ *http.Request, status int, partialPath, blockName string, data any) error {
	cleanPartial, err := cleanTemplatePath(partialPath)
	if err != nil {
		return err
	}
	tmpl, err := r.loadPartialTemplate(cleanPartial)
	if err != nil {
		return err
	}

	execName := strings.TrimSpace(blockName)
	if execName == "" {
		execName = path.Base(cleanPartial)
	}

	var buf bytes.Buffer
	if err := tmpl.ExecuteTemplate(&buf, execName, data); err != nil {
		return fmt.Errorf("htmx: executing partial %q (%q): %w", cleanPartial, execName, err)
	}

	if status == 0 {
		status = http.StatusOK
	}
	w.Header().Set("Content-Type", ContentTypeHTML)
	w.WriteHeader(status)
	_, err = w.Write(buf.Bytes())
	return err
}

// RenderValidationError renders a form fragment with HTTP 422 Unprocessable Entity
// (or the appropriate 4xx/5xx status from ValidationStatus(err)) so butterfly-htmx.js
// swaps the updated form containing inline field errors cleanly.
func (r *Renderer) RenderValidationError(w http.ResponseWriter, req *http.Request, partialPath, blockName string, data any, err error) error {
	status := ValidationStatus(err)
	if status < 400 {
		status = http.StatusUnprocessableEntity
	}
	return r.RenderPartial(w, req, status, partialPath, blockName, data)
}

func (r *Renderer) activeFS() fs.FS {
	if r.devReloadDir != "" {
		return os.DirFS(r.devReloadDir)
	}
	return r.fsys
}

func (r *Renderer) loadPageTemplate(cleanPage string) (*template.Template, error) {
	cacheKey := "page:" + cleanPage
	if r.devReloadDir == "" {
		r.mu.RLock()
		if cached, ok := r.cache[cacheKey]; ok {
			r.mu.RUnlock()
			return cached, nil
		}
		r.mu.RUnlock()
	}

	fsys := r.activeFS()
	files, err := r.collectFiles(fsys, r.layoutPath, cleanPage)
	if err != nil {
		return nil, err
	}
	tmpl, err := template.New(path.Base(r.layoutPath)).Funcs(r.funcs).ParseFS(fsys, files...)
	if err != nil {
		return nil, fmt.Errorf("htmx: parsing page %q: %w", cleanPage, err)
	}

	if r.devReloadDir == "" {
		r.mu.Lock()
		r.cache[cacheKey] = tmpl
		r.mu.Unlock()
	}
	return tmpl, nil
}

func (r *Renderer) loadPartialTemplate(cleanPartial string) (*template.Template, error) {
	cacheKey := "partial:" + cleanPartial
	if r.devReloadDir == "" {
		r.mu.RLock()
		if cached, ok := r.cache[cacheKey]; ok {
			r.mu.RUnlock()
			return cached, nil
		}
		r.mu.RUnlock()
	}

	fsys := r.activeFS()
	files, err := r.collectFiles(fsys, "", cleanPartial)
	if err != nil {
		return nil, err
	}
	tmpl, err := template.New(path.Base(cleanPartial)).Funcs(r.funcs).ParseFS(fsys, files...)
	if err != nil {
		return nil, fmt.Errorf("htmx: parsing partial %q: %w", cleanPartial, err)
	}

	if r.devReloadDir == "" {
		r.mu.Lock()
		r.cache[cacheKey] = tmpl
		r.mu.Unlock()
	}
	return tmpl, nil
}

func (r *Renderer) collectFiles(fsys fs.FS, layout, target string) ([]string, error) {
	var files []string
	seen := make(map[string]struct{})
	add := func(p string) {
		if p == "" {
			return
		}
		if _, ok := seen[p]; ok {
			return
		}
		seen[p] = struct{}{}
		files = append(files, p)
	}

	if layout != "" {
		add(layout)
	}
	for _, glob := range r.partialGlobs {
		matches, err := fs.Glob(fsys, glob)
		if err != nil {
			return nil, fmt.Errorf("htmx: invalid partial glob %q: %w", glob, err)
		}
		slices.Sort(matches)
		for _, m := range matches {
			add(m)
		}
	}
	add(target)
	return files, nil
}

func cleanTemplatePath(p string) (string, error) {
	trimmed := strings.TrimSpace(p)
	if trimmed == "" {
		return "", errors.New("htmx: template path must not be empty")
	}
	cleaned := path.Clean(strings.TrimPrefix(trimmed, "/"))
	if cleaned == "." || cleaned == ".." || strings.HasPrefix(cleaned, "../") || strings.Contains(cleaned, "\\") {
		return "", fmt.Errorf("htmx: invalid template path %q", p)
	}
	return cleaned, nil
}

// DefaultFuncs returns the standard safe template.FuncMap registered on every Renderer.
func DefaultFuncs() template.FuncMap {
	return template.FuncMap{
		// csrfField outputs a properly HTML-escaped hidden _csrf input element.
		"csrfField": func(token string) template.HTML {
			return template.HTML(`<input type="hidden" name="` + session.FormFieldCSRF + `" value="` + html.EscapeString(token) + `">`)
		},
		"hasError": func(fe FormErrors, field string) bool {
			return fe.HasField(field)
		},
		"fieldErrors": func(fe FormErrors, field string) []string {
			return fe.Field(field)
		},
		"firstError": func(fe FormErrors, field string) string {
			return fe.First(field)
		},
		"formatTime": func(t time.Time, layout string) string {
			if t.IsZero() {
				return ""
			}
			if layout == "" {
				layout = "Jan 2, 2006 3:04 PM"
			}
			return t.Format(layout)
		},
		"dict": func(values ...any) (map[string]any, error) {
			if len(values)%2 != 0 {
				return nil, errors.New("dict requires an even number of key/value arguments")
			}
			m := make(map[string]any, len(values)/2)
			for i := 0; i < len(values); i += 2 {
				k, ok := values[i].(string)
				if !ok {
					return nil, fmt.Errorf("dict key at index %d must be a string", i)
				}
				m[k] = values[i+1]
			}
			return m, nil
		},
		"add": func(a, b int) int { return a + b },
		"sub": func(a, b int) int { return a - b },
	}
}
