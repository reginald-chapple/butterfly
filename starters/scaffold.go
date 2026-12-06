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

package starters

import (
	"bytes"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"text/template"

	"butterfly/starters/appgen"
)

const (
	// DefaultButterflyModule is the default Go module path imported by generated projects.
	DefaultButterflyModule = "butterfly"
	// DefaultGoVersion is the Go toolchain version emitted in generated go.mod files.
	DefaultGoVersion = "1.27.4"

	delimLeft  = "[["
	delimRight = "]]"
)

var (
	namePattern   = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9_-]{0,63}$`)
	modulePattern = regexp.MustCompile(`^[a-zA-Z0-9._-]+(/[a-zA-Z0-9._-]+)*$`)
)

// Options configures a `butterfly startproject` scaffold operation.
type Options struct {
	ProjectName      string
	ModulePath       string
	Starter          string
	Template         string
	OutputDir        string
	ButterflyModule  string
	ButterflyReplace string
	GoVersion        string
	Force            bool
}

// Result summarizes the files created by Scaffold or ScaffoldApp.
type Result struct {
	OutputDir string
	Files     []string
}

type projectTemplateData struct {
	ProjectName      string
	Title            string
	ModulePath       string
	Starter          string
	Template         string
	ButterflyModule  string
	ButterflyReplace string
	GoVersion        string
}

// AppOptions configures a `butterfly startapp` scaffold operation.
type AppOptions struct {
	AppName         string
	OutputDir       string
	ImportPath      string
	Template        string
	ButterflyModule string
	Force           bool
}

type appTemplateData struct {
	AppName         string
	PackageName     string
	Title           string
	TablePrefix     string
	ImportPath      string
	Template        string
	ButterflyModule string
}

// Scaffold generates a standalone Butterfly Go project from an embedded starter.
func Scaffold(opts Options) (*Result, error) {
	projectName := strings.TrimSpace(opts.ProjectName)
	if !namePattern.MatchString(projectName) {
		return nil, fmt.Errorf("%w: %q (must start with a letter and contain only letters, digits, '-' or '_')", ErrInvalidName, opts.ProjectName)
	}

	starterName := strings.TrimSpace(opts.Starter)
	if starterName == "" {
		starterName = "minimal"
	}
	st, err := Get(starterName)
	if err != nil {
		return nil, err
	}

	tmplFlavor := strings.ToLower(strings.TrimSpace(opts.Template))
	if tmplFlavor == "" {
		tmplFlavor = TemplateHTMX
	}
	if !st.SupportsTemplate(tmplFlavor) {
		return nil, fmt.Errorf("%w: starter %q does not support template %q (supported: %s)",
			ErrUnsupportedFlavor, st.Name, tmplFlavor, strings.Join(st.Templates, ", "))
	}

	modulePath := strings.TrimSpace(opts.ModulePath)
	if modulePath == "" {
		modulePath = strings.ToLower(projectName)
	}
	if !isValidModulePath(modulePath) {
		return nil, fmt.Errorf("%w: %q", ErrInvalidModulePath, modulePath)
	}

	outDir := strings.TrimSpace(opts.OutputDir)
	if outDir == "" {
		outDir = projectName
	}
	absOutDir, err := filepath.Abs(outDir)
	if err != nil {
		return nil, fmt.Errorf("resolving output directory: %w", err)
	}
	if err := ensureOutputDir(absOutDir, opts.Force); err != nil {
		return nil, err
	}

	bfMod := strings.TrimSpace(opts.ButterflyModule)
	if bfMod == "" {
		bfMod = DefaultButterflyModule
	}
	goVer := strings.TrimSpace(opts.GoVersion)
	if goVer == "" {
		goVer = DefaultGoVersion
	}

	data := projectTemplateData{
		ProjectName:      projectName,
		Title:            humanTitle(projectName),
		ModulePath:       modulePath,
		Starter:          st.Name,
		Template:         tmplFlavor,
		ButterflyModule:  bfMod,
		ButterflyReplace: strings.TrimSpace(opts.ButterflyReplace),
		GoVersion:        goVer,
	}

	var written []string
	for _, layer := range []string{"common", tmplFlavor} {
		sub, err := fs.Sub(st.FS, layer)
		if err != nil {
			return nil, fmt.Errorf("loading starter layer %q: %w", layer, err)
		}
		files, err := renderTree(sub, absOutDir, data)
		if err != nil {
			return nil, err
		}
		written = append(written, files...)
	}

	slices.Sort(written)
	return &Result{
		OutputDir: absOutDir,
		Files:     written,
	}, nil
}

// ScaffoldApp generates a pluggable Butterfly app.App package inside an existing project.
func ScaffoldApp(opts AppOptions) (*Result, error) {
	appName := strings.ToLower(strings.TrimSpace(opts.AppName))
	if !namePattern.MatchString(appName) {
		return nil, fmt.Errorf("%w: %q (must start with a letter and contain only letters, digits, '-' or '_')", ErrInvalidName, opts.AppName)
	}

	tmplFlavor := strings.ToLower(strings.TrimSpace(opts.Template))
	if tmplFlavor == "" {
		tmplFlavor = TemplateHTMX
	}
	if tmplFlavor != TemplateHTMX && tmplFlavor != TemplateHeadless {
		return nil, fmt.Errorf("%w: %q (supported: htmx, headless)", ErrUnsupportedFlavor, tmplFlavor)
	}

	pkgName := sanitizeGoIdentifier(appName)
	outDir := strings.TrimSpace(opts.OutputDir)
	if outDir == "" {
		outDir = filepath.Join("internal", pkgName)
	}
	absOutDir, err := filepath.Abs(outDir)
	if err != nil {
		return nil, fmt.Errorf("resolving output directory: %w", err)
	}
	if err := ensureOutputDir(absOutDir, opts.Force); err != nil {
		return nil, err
	}

	bfMod := strings.TrimSpace(opts.ButterflyModule)
	if bfMod == "" {
		bfMod = DefaultButterflyModule
	}
	importPath := strings.TrimSpace(opts.ImportPath)
	if importPath == "" {
		importPath = inferImportPath(absOutDir, pkgName)
	}

	data := appTemplateData{
		AppName:         appName,
		PackageName:     pkgName,
		Title:           humanTitle(appName),
		TablePrefix:     strings.ReplaceAll(appName, "-", "_"),
		ImportPath:      importPath,
		Template:        tmplFlavor,
		ButterflyModule: bfMod,
	}

	var written []string
	for _, layer := range []string{"common", tmplFlavor} {
		sub, err := fs.Sub(appgen.FS, layer)
		if err != nil {
			return nil, fmt.Errorf("loading appgen layer %q: %w", layer, err)
		}
		files, err := renderTree(sub, absOutDir, data)
		if err != nil {
			return nil, err
		}
		written = append(written, files...)
	}

	slices.Sort(written)
	return &Result{
		OutputDir: absOutDir,
		Files:     written,
	}, nil
}

func renderTree(srcFS fs.FS, absOutDir string, data any) ([]string, error) {
	var written []string
	err := fs.WalkDir(srcFS, ".", func(rel string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if rel == "." || d.IsDir() {
			return nil
		}

		raw, err := fs.ReadFile(srcFS, rel)
		if err != nil {
			return fmt.Errorf("reading template %q: %w", rel, err)
		}

		targetRel := mapTemplatePath(rel)
		targetPath, err := safeJoin(absOutDir, targetRel)
		if err != nil {
			return err
		}

		var content []byte
		if strings.HasSuffix(rel, ".tmpl") {
			tmpl, err := template.New(rel).Delims(delimLeft, delimRight).Option("missingkey=error").Parse(string(raw))
			if err != nil {
				return fmt.Errorf("parsing scaffold template %q: %w", rel, err)
			}
			var buf bytes.Buffer
			if err := tmpl.Execute(&buf, data); err != nil {
				return fmt.Errorf("rendering scaffold template %q: %w", rel, err)
			}
			content = buf.Bytes()
		} else {
			content = raw
		}

		if err := os.MkdirAll(filepath.Dir(targetPath), 0o755); err != nil {
			return fmt.Errorf("creating directory for %q: %w", targetRel, err)
		}
		if err := os.WriteFile(targetPath, content, 0o600); err != nil {
			return fmt.Errorf("writing %q: %w", targetRel, err)
		}
		written = append(written, targetRel)
		return nil
	})
	return written, err
}

func mapTemplatePath(rel string) string {
	cleaned := strings.TrimSuffix(rel, ".tmpl")
	dir, base := path.Split(cleaned)
	if base == "dotgitignore" {
		base = ".gitignore"
	} else if base == "dotdockerignore" {
		base = ".dockerignore"
	}
	return path.Join(dir, base)
}

func safeJoin(baseDir, rel string) (string, error) {
	cleanRel := filepath.Clean(filepath.FromSlash(rel))
	if filepath.IsAbs(cleanRel) || cleanRel == ".." || strings.HasPrefix(cleanRel, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("%w: %q", ErrPathTraversal, rel)
	}
	full := filepath.Join(baseDir, cleanRel)
	relCheck, err := filepath.Rel(baseDir, full)
	if err != nil || relCheck == ".." || strings.HasPrefix(relCheck, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("%w: %q", ErrPathTraversal, rel)
	}
	return full, nil
}

func ensureOutputDir(absOutDir string, force bool) error {
	info, err := os.Stat(absOutDir)
	if err != nil {
		if os.IsNotExist(err) {
			return os.MkdirAll(absOutDir, 0o755)
		}
		return fmt.Errorf("inspecting output directory: %w", err)
	}
	if !info.IsDir() {
		return fmt.Errorf("%w: %q exists and is not a directory", ErrDirNotEmpty, absOutDir)
	}
	if force {
		return nil
	}
	entries, err := os.ReadDir(absOutDir)
	if err != nil {
		return fmt.Errorf("reading output directory: %w", err)
	}
	if len(entries) > 0 {
		return fmt.Errorf("%w: %q (pass --force to overwrite)", ErrDirNotEmpty, absOutDir)
	}
	return nil
}

func isValidModulePath(mod string) bool {
	if !modulePattern.MatchString(mod) {
		return false
	}
	if strings.Contains(mod, "..") {
		return false
	}
	return true
}

func sanitizeGoIdentifier(name string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(name) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
		}
	}
	if b.Len() == 0 {
		return "app"
	}
	return b.String()
}

func humanTitle(slug string) string {
	parts := strings.FieldsFunc(slug, func(r rune) bool {
		return r == '-' || r == '_' || r == ' '
	})
	for i, p := range parts {
		if len(p) > 0 {
			parts[i] = strings.ToUpper(p[:1]) + strings.ToLower(p[1:])
		}
	}
	if len(parts) == 0 {
		return slug
	}
	return strings.Join(parts, " ")
}

// inferImportPath walks up from absOutDir looking for a go.mod file so
// generated app tests import the new package cleanly.
func inferImportPath(absOutDir, fallbackPkg string) string {
	cur := absOutDir
	for {
		goModPath := filepath.Join(cur, "go.mod")
		if raw, err := os.ReadFile(goModPath); err == nil {
			for line := range strings.SplitSeq(string(raw), "\n") {
				trimmed := strings.TrimSpace(line)
				if strings.HasPrefix(trimmed, "module ") {
					mod := strings.TrimSpace(strings.TrimPrefix(trimmed, "module "))
					rel, relErr := filepath.Rel(cur, absOutDir)
					if relErr == nil && rel != "." && !strings.HasPrefix(rel, "..") {
						return path.Join(mod, filepath.ToSlash(rel))
					}
					return mod
				}
			}
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			break
		}
		cur = parent
	}
	return fallbackPkg
}
