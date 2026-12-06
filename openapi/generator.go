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

package openapi

import (
	"encoding/json"
	"net/http"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"butterfly/api"
)

// Config controls OpenAPI 3.1 document generation and serving.
type Config struct {
	Title           string
	Version         string
	Description     string
	Servers         []Server
	SpecPath        string
	SecuritySchemes map[string]*SecurityScheme
}

// DefaultConfig returns sensible OpenAPI metadata defaults.
func DefaultConfig() Config {
	return Config{
		Title:    "Butterfly API",
		Version:  "0.1.0",
		SpecPath: "/openapi.json",
	}
}

// Generate reflects registered api.RouteMeta entries into an OpenAPI 3.1.0 Document.
func Generate(routes []api.RouteMeta, cfg Config) *Document {
	if cfg.Title == "" {
		cfg.Title = DefaultConfig().Title
	}
	if cfg.Version == "" {
		cfg.Version = DefaultConfig().Version
	}

	g := &generator{
		schemas:   make(map[string]*Schema),
		typeNames: make(map[reflect.Type]string),
		usedNames: make(map[string]reflect.Type),
	}

	// Always include RFC 9457 Problem schema for typed error client generation.
	problemRef := g.schemaForType(reflect.TypeFor[api.Problem]())

	doc := &Document{
		OpenAPI: SpecVersion,
		Info: Info{
			Title:       cfg.Title,
			Version:     cfg.Version,
			Description: cfg.Description,
		},
		Servers: slices.Clone(cfg.Servers),
		Paths:   make(map[string]map[string]*Operation),
		Components: &Components{
			Schemas:         g.schemas,
			SecuritySchemes: cloneSecuritySchemes(cfg.SecuritySchemes),
		},
	}

	for _, rt := range routes {
		// Skip routes explicitly excluded from OpenAPI (e.g. HTML/HTMX/static) and the spec route itself.
		if rt.ExcludeOpenAPI {
			continue
		}
		if cfg.SpecPath != "" && rt.Pattern == cfg.SpecPath {
			continue
		}

		method := strings.ToLower(strings.TrimSpace(rt.Method))
		if method == "" {
			continue
		}

		oaPath := normalizeOpenAPIPath(rt.Pattern)
		if doc.Paths[oaPath] == nil {
			doc.Paths[oaPath] = make(map[string]*Operation)
		}

		op := &Operation{
			OperationID: operationID(rt, method, oaPath),
			Summary:     rt.Summary,
			Description: rt.Description,
			Tags:        slices.Clone(rt.Tags),
			Deprecated:  rt.Deprecated,
			Responses:   make(map[string]*Response),
		}

		if rt.RequestType != nil && rt.RequestType != reflect.TypeFor[api.Empty]() {
			params, bodySchema := g.inspectRequest(rt.Method, rt.RequestType)
			op.Parameters = params
			if bodySchema != nil {
				op.RequestBody = &RequestBody{
					Required: true,
					Content: map[string]MediaType{
						"application/json": {Schema: bodySchema},
					},
				}
			}
		}
		op.Parameters = ensurePathParameters(oaPath, op.Parameters)

		status := rt.StatusCode
		if status == 0 {
			status = http.StatusOK
		}
		statusKey := strconv.Itoa(status)
		respDesc := http.StatusText(status)
		if respDesc == "" {
			respDesc = "Success"
		}

		successResp := &Response{Description: respDesc}
		if status != http.StatusNoContent && rt.ResponseType != nil && rt.ResponseType != reflect.TypeFor[api.Empty]() {
			successResp.Content = map[string]MediaType{
				"application/json": {Schema: g.schemaForType(rt.ResponseType)},
			}
		}
		op.Responses[statusKey] = successResp

		op.Responses["default"] = &Response{
			Description: "RFC 9457 Problem Details error response",
			Content: map[string]MediaType{
				"application/problem+json": {Schema: problemRef},
			},
		}

		doc.Paths[oaPath][method] = op
	}

	return doc
}

// MarshalJSONIndent serializes doc as formatted OpenAPI 3.1 JSON.
func MarshalJSONIndent(doc *Document) ([]byte, error) {
	return json.MarshalIndent(doc, "", "  ")
}

type generator struct {
	schemas   map[string]*Schema
	typeNames map[reflect.Type]string
	usedNames map[string]reflect.Type
}

func (g *generator) inspectRequest(method string, t reflect.Type) ([]Parameter, *Schema) {
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	if t.Kind() != reflect.Struct {
		return nil, nil
	}

	var params []Parameter
	jsonProps := make(map[string]*Schema)
	var jsonRequired []string

	g.collectRequestFields(t, &params, jsonProps, &jsonRequired)

	var bodySchema *Schema
	if len(jsonProps) > 0 && methodHasBody(method) {
		if t.Name() != "" && len(params) == 0 {
			// Pure JSON named struct -> reference reusable component schema.
			bodySchema = g.schemaForType(t)
		} else {
			name := g.registerBodySchema(t, jsonProps, jsonRequired)
			if name != "" {
				bodySchema = &Schema{Ref: "#/components/schemas/" + name}
			} else {
				bodySchema = &Schema{
					Type:                 "object",
					Properties:           jsonProps,
					Required:             jsonRequired,
					AdditionalProperties: false,
				}
			}
		}
	}

	return params, bodySchema
}

func (g *generator) registerBodySchema(t reflect.Type, props map[string]*Schema, required []string) string {
	if t.Name() == "" {
		return ""
	}
	name := schemaNameForType(t) + "Body"
	if existing, exists := g.usedNames[name]; exists && existing != t {
		name = sanitizeSchemaName(t.PkgPath()) + "_" + name
	}
	g.usedNames[name] = t
	g.schemas[name] = &Schema{
		Type:                 "object",
		Properties:           props,
		Required:             required,
		AdditionalProperties: false,
	}
	return name
}

func (g *generator) collectRequestFields(t reflect.Type, params *[]Parameter, jsonProps map[string]*Schema, jsonRequired *[]string) {
	for i := range t.NumField() {
		sf := t.Field(i)
		if !sf.IsExported() {
			continue
		}
		if sf.Anonymous && sf.Type.Kind() == reflect.Struct {
			g.collectRequestFields(sf.Type, params, jsonProps, jsonRequired)
			continue
		}

		validateTag := sf.Tag.Get("validate")
		isReq := hasRequiredRule(validateTag)

		if pathKey := sf.Tag.Get("path"); pathKey != "" {
			s := g.schemaForField(sf)
			*params = append(*params, Parameter{
				Name:     pathKey,
				In:       "path",
				Required: true,
				Schema:   s,
			})
			continue
		}

		if queryKey := sf.Tag.Get("query"); queryKey != "" {
			s := g.schemaForField(sf)
			*params = append(*params, Parameter{
				Name:     queryKey,
				In:       "query",
				Required: isReq,
				Schema:   s,
			})
			continue
		}

		if headerKey := sf.Tag.Get("header"); headerKey != "" {
			s := g.schemaForField(sf)
			*params = append(*params, Parameter{
				Name:     headerKey,
				In:       "header",
				Required: isReq,
				Schema:   s,
			})
			continue
		}

		if rawJSON := sf.Tag.Get("json"); rawJSON != "" && rawJSON != "-" {
			name, _, _ := strings.Cut(rawJSON, ",")
			if name == "" {
				name = sf.Name
			}
			jsonProps[name] = g.schemaForField(sf)
			if isReq {
				*jsonRequired = append(*jsonRequired, name)
			}
		}
	}
}

func (g *generator) schemaForField(sf reflect.StructField) *Schema {
	s := g.schemaForType(sf.Type)
	if s.Ref == "" {
		applyValidateConstraints(s, sf.Type, sf.Tag.Get("validate"))
	}
	return s
}

func (g *generator) schemaForType(t reflect.Type) *Schema {
	nullable := false
	for t.Kind() == reflect.Pointer {
		nullable = true
		t = t.Elem()
	}

	if t == reflect.TypeFor[time.Time]() {
		return withNullable(&Schema{Type: "string", Format: "date-time"}, nullable)
	}
	if t == reflect.TypeFor[json.RawMessage]() {
		return withNullable(&Schema{Type: "object", AdditionalProperties: true}, nullable)
	}

	switch t.Kind() {
	case reflect.String:
		return withNullable(&Schema{Type: "string"}, nullable)
	case reflect.Bool:
		return withNullable(&Schema{Type: "boolean"}, nullable)
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32:
		return withNullable(&Schema{Type: "integer", Format: "int32"}, nullable)
	case reflect.Int64, reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		return withNullable(&Schema{Type: "integer", Format: "int64"}, nullable)
	case reflect.Float32:
		return withNullable(&Schema{Type: "number", Format: "float"}, nullable)
	case reflect.Float64:
		return withNullable(&Schema{Type: "number", Format: "double"}, nullable)
	case reflect.Slice, reflect.Array:
		if t.Elem().Kind() == reflect.Uint8 {
			return withNullable(&Schema{Type: "string", Format: "byte"}, nullable)
		}
		return withNullable(&Schema{
			Type:  "array",
			Items: g.schemaForType(t.Elem()),
		}, nullable)
	case reflect.Map:
		return withNullable(&Schema{
			Type:                 "object",
			AdditionalProperties: g.schemaForType(t.Elem()),
		}, nullable)
	case reflect.Struct:
		return g.schemaForStruct(t)
	default:
		return &Schema{}
	}
}

func (g *generator) schemaForStruct(t reflect.Type) *Schema {
	if t.Name() != "" {
		if existingName, ok := g.typeNames[t]; ok {
			return &Schema{Ref: "#/components/schemas/" + existingName}
		}

		name := schemaNameForType(t)
		if other, conflict := g.usedNames[name]; conflict && other != t {
			name = sanitizeSchemaName(t.PkgPath()) + "_" + name
		}
		g.typeNames[t] = name
		g.usedNames[name] = t

		// Insert placeholder first to break recursive struct cycles safely.
		placeholder := &Schema{Type: "object", Properties: make(map[string]*Schema)}
		g.schemas[name] = placeholder
		g.populateStructSchema(t, placeholder)
		return &Schema{Ref: "#/components/schemas/" + name}
	}

	inline := &Schema{Type: "object", Properties: make(map[string]*Schema)}
	g.populateStructSchema(t, inline)
	return inline
}

func (g *generator) populateStructSchema(t reflect.Type, dst *Schema) {
	for i := range t.NumField() {
		sf := t.Field(i)
		if !sf.IsExported() {
			continue
		}
		if sf.Anonymous && sf.Type.Kind() == reflect.Struct {
			g.populateStructSchema(sf.Type, dst)
			continue
		}

		rawJSON := sf.Tag.Get("json")
		if rawJSON == "-" {
			continue
		}
		// Skip non-body parameter fields when reflecting pure JSON schemas.
		if rawJSON == "" && (sf.Tag.Get("path") != "" || sf.Tag.Get("query") != "" || sf.Tag.Get("header") != "") {
			continue
		}

		name, opts, _ := strings.Cut(rawJSON, ",")
		if name == "" {
			name = sf.Name
		}

		dst.Properties[name] = g.schemaForField(sf)

		omitEmpty := strings.Contains(opts, "omitempty") || strings.Contains(opts, "omitzero")
		isPtr := sf.Type.Kind() == reflect.Pointer
		if hasRequiredRule(sf.Tag.Get("validate")) || (!omitEmpty && !isPtr && sf.Tag.Get("validate") == "") {
			dst.Required = append(dst.Required, name)
		}
	}
}

func withNullable(s *Schema, nullable bool) *Schema {
	if !nullable || s.Type == nil {
		return s
	}
	if typeStr, ok := s.Type.(string); ok {
		s.Type = []string{typeStr, "null"}
	}
	return s
}

func hasRequiredRule(tag string) bool {
	for part := range strings.SplitSeq(tag, ",") {
		if strings.TrimSpace(part) == "required" {
			return true
		}
	}
	return false
}

func applyValidateConstraints(s *Schema, t reflect.Type, tag string) {
	if tag == "" {
		return
	}
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}

	for rawRule := range strings.SplitSeq(tag, ",") {
		rule := strings.TrimSpace(rawRule)
		key, arg, _ := strings.Cut(rule, "=")
		switch key {
		case "email":
			s.Format = "email"
		case "oneof":
			fields := strings.Fields(arg)
			if len(fields) > 0 {
				enum := make([]any, len(fields))
				for i, f := range fields {
					enum[i] = f
				}
				s.Enum = enum
			}
		case "min":
			switch t.Kind() {
			case reflect.String:
				if n, err := strconv.Atoi(arg); err == nil {
					s.MinLength = &n
				}
			case reflect.Slice, reflect.Array:
				if n, err := strconv.Atoi(arg); err == nil {
					s.MinItems = &n
				}
			default:
				if n, err := strconv.ParseFloat(arg, 64); err == nil {
					s.Minimum = &n
				}
			}
		case "max":
			switch t.Kind() {
			case reflect.String:
				if n, err := strconv.Atoi(arg); err == nil {
					s.MaxLength = &n
				}
			case reflect.Slice, reflect.Array:
				if n, err := strconv.Atoi(arg); err == nil {
					s.MaxItems = &n
				}
			default:
				if n, err := strconv.ParseFloat(arg, 64); err == nil {
					s.Maximum = &n
				}
			}
		}
	}
}

func methodHasBody(method string) bool {
	switch strings.ToUpper(method) {
	case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
		return true
	default:
		return false
	}
}

var wildcardSuffixRe = regexp.MustCompile(`\{([a-zA-Z0-9_]+)\.\.\.\}`)
var pathParamNameRe = regexp.MustCompile(`\{([a-zA-Z0-9_]+)\}`)

func normalizeOpenAPIPath(pattern string) string {
	return wildcardSuffixRe.ReplaceAllString(pattern, `{$1}`)
}

func ensurePathParameters(oaPath string, existing []Parameter) []Parameter {
	matches := pathParamNameRe.FindAllStringSubmatch(oaPath, -1)
	if len(matches) == 0 {
		return existing
	}
	declared := make(map[string]struct{}, len(existing))
	for _, p := range existing {
		if p.In == "path" {
			declared[p.Name] = struct{}{}
		}
	}
	for _, m := range matches {
		name := m[1]
		if _, ok := declared[name]; ok {
			continue
		}
		declared[name] = struct{}{}
		existing = append(existing, Parameter{
			Name:     name,
			In:       "path",
			Required: true,
			Schema:   &Schema{Type: "string"},
		})
	}
	return existing
}

func cloneSecuritySchemes(in map[string]*SecurityScheme) map[string]*SecurityScheme {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string]*SecurityScheme, len(in))
	for k, v := range in {
		if v == nil {
			continue
		}
		cp := *v
		out[k] = &cp
	}
	return out
}

var nonIdentRe = regexp.MustCompile(`[^a-zA-Z0-9_]+`)

func operationID(rt api.RouteMeta, method, oaPath string) string {
	if rt.Name != "" {
		return rt.Name
	}
	cleaned := strings.Trim(nonIdentRe.ReplaceAllString(oaPath, "_"), "_")
	if cleaned == "" {
		cleaned = "root"
	}
	return method + "_" + cleaned
}

func schemaNameForType(t reflect.Type) string {
	raw := t.Name()
	base, rest, hasGeneric := strings.Cut(raw, "[")
	if !hasGeneric {
		return raw
	}
	rest = strings.TrimSuffix(rest, "]")
	var args []string
	for part := range strings.SplitSeq(rest, ",") {
		part = strings.TrimSpace(part)
		if idx := strings.LastIndexAny(part, "./"); idx >= 0 {
			part = part[idx+1:]
		}
		if cleaned := strings.Trim(nonIdentRe.ReplaceAllString(part, "_"), "_"); cleaned != "" {
			args = append(args, cleaned)
		}
	}
	if len(args) == 0 {
		return strings.Trim(nonIdentRe.ReplaceAllString(base, "_"), "_")
	}
	return base + "_" + strings.Join(args, "_")
}

func sanitizeSchemaName(pkg string) string {
	parts := strings.Split(pkg, "/")
	if len(parts) == 0 {
		return "pkg"
	}
	return nonIdentRe.ReplaceAllString(parts[len(parts)-1], "_")
}
