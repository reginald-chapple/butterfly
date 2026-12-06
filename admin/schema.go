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

package admin

import (
	"encoding/json"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Schema represents a JSON Schema 2020-12 object emitted by /admin/meta so
// Angular and Flutter admin UIs can render tables, forms, and validation rules
// without hardcoding resource fields.
type Schema struct {
	Type                 any                `json:"type,omitempty"`
	Format               string             `json:"format,omitempty"`
	Title                string             `json:"title,omitempty"`
	Description          string             `json:"description,omitempty"`
	Properties           map[string]*Schema `json:"properties,omitempty"`
	Required             []string           `json:"required,omitempty"`
	Items                *Schema            `json:"items,omitempty"`
	AdditionalProperties any                `json:"additionalProperties,omitempty"`
	Enum                 []any              `json:"enum,omitempty"`
	MinLength            *int               `json:"minLength,omitempty"`
	MaxLength            *int               `json:"maxLength,omitempty"`
	MinItems             *int               `json:"minItems,omitempty"`
	MaxItems             *int               `json:"maxItems,omitempty"`
	Minimum              *float64           `json:"minimum,omitempty"`
	Maximum              *float64           `json:"maximum,omitempty"`
	ReadOnly             bool               `json:"readOnly,omitempty"`
	Widget               string             `json:"x-widget,omitempty"`
}

// SchemaOptions customizes JSON Schema reflection for admin models and DTOs.
type SchemaOptions struct {
	ReadOnlyFields         []string
	HiddenFields           []string
	DisallowAdditional     bool
	MarkAllNonOmitRequired bool
}

// GenerateSchema reflects a Go struct type t into a JSON Schema 2020-12 object.
func GenerateSchema(t reflect.Type, opts SchemaOptions) *Schema {
	if t == nil {
		return nil
	}
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	g := &schemaGenerator{
		readOnly: make(map[string]struct{}, len(opts.ReadOnlyFields)),
		hidden:   make(map[string]struct{}, len(opts.HiddenFields)),
		opts:     opts,
		visiting: make(map[reflect.Type]int),
	}
	for _, f := range opts.ReadOnlyFields {
		if trimmed := strings.TrimSpace(f); trimmed != "" {
			g.readOnly[trimmed] = struct{}{}
		}
	}
	for _, f := range opts.HiddenFields {
		if trimmed := strings.TrimSpace(f); trimmed != "" {
			g.hidden[trimmed] = struct{}{}
		}
	}
	return g.buildRoot(t)
}

type schemaGenerator struct {
	readOnly map[string]struct{}
	hidden   map[string]struct{}
	opts     SchemaOptions
	visiting map[reflect.Type]int
}

func (g *schemaGenerator) buildRoot(t reflect.Type) *Schema {
	if t.Kind() != reflect.Struct {
		return g.schemaForType(t)
	}
	s := &Schema{
		Type:       "object",
		Properties: make(map[string]*Schema),
	}
	if t.Name() != "" {
		s.Title = t.Name()
	}
	if g.opts.DisallowAdditional {
		s.AdditionalProperties = false
	}
	g.visiting[t]++
	g.populateStruct(t, s, true)
	g.visiting[t]--
	slices.Sort(s.Required)
	return s
}

func (g *schemaGenerator) populateStruct(t reflect.Type, dst *Schema, isRoot bool) {
	for i := range t.NumField() {
		sf := t.Field(i)
		if !sf.IsExported() {
			continue
		}
		if sf.Anonymous && sf.Type.Kind() == reflect.Struct {
			g.populateStruct(sf.Type, dst, isRoot)
			continue
		}

		rawJSON := sf.Tag.Get("json")
		if rawJSON == "-" {
			continue
		}
		if rawJSON == "" && (sf.Tag.Get("path") != "" || sf.Tag.Get("query") != "" || sf.Tag.Get("header") != "") {
			continue
		}

		name, jsonOpts, _ := strings.Cut(rawJSON, ",")
		if name == "" {
			name = sf.Name
		}

		adminMeta := parseAdminTag(sf.Tag.Get("admin"))
		if adminMeta.hidden {
			continue
		}
		if isRoot {
			if _, hidden := g.hidden[name]; hidden {
				continue
			}
		}

		prop := g.schemaForField(sf, adminMeta)
		if isRoot {
			if _, ro := g.readOnly[name]; ro {
				prop.ReadOnly = true
			}
		}
		dst.Properties[name] = prop

		omitEmpty := strings.Contains(jsonOpts, "omitempty") || strings.Contains(jsonOpts, "omitzero")
		isPtr := sf.Type.Kind() == reflect.Pointer
		validateTag := sf.Tag.Get("validate")
		if hasRequiredTag(validateTag) || (g.opts.MarkAllNonOmitRequired && !omitEmpty && !isPtr && validateTag == "") {
			dst.Required = append(dst.Required, name)
		}
	}
}

func (g *schemaGenerator) schemaForField(sf reflect.StructField, meta adminFieldTag) *Schema {
	s := g.schemaForType(sf.Type)
	applyValidationTag(s, sf.Type, sf.Tag.Get("validate"))
	if meta.label != "" {
		s.Title = meta.label
	}
	if meta.description != "" {
		s.Description = meta.description
	}
	if meta.widget != "" {
		s.Widget = meta.widget
	}
	if meta.readOnly {
		s.ReadOnly = true
	}
	return s
}

func (g *schemaGenerator) schemaForType(t reflect.Type) *Schema {
	nullable := false
	for t.Kind() == reflect.Pointer {
		nullable = true
		t = t.Elem()
	}

	if t == reflect.TypeFor[time.Time]() {
		return applyNullable(&Schema{Type: "string", Format: "date-time"}, nullable)
	}
	if t == reflect.TypeFor[json.RawMessage]() {
		return applyNullable(&Schema{Type: "object", AdditionalProperties: true}, nullable)
	}

	switch t.Kind() {
	case reflect.String:
		return applyNullable(&Schema{Type: "string"}, nullable)
	case reflect.Bool:
		return applyNullable(&Schema{Type: "boolean"}, nullable)
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32:
		return applyNullable(&Schema{Type: "integer", Format: "int32"}, nullable)
	case reflect.Int64, reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		return applyNullable(&Schema{Type: "integer", Format: "int64"}, nullable)
	case reflect.Float32:
		return applyNullable(&Schema{Type: "number", Format: "float"}, nullable)
	case reflect.Float64:
		return applyNullable(&Schema{Type: "number", Format: "double"}, nullable)
	case reflect.Slice, reflect.Array:
		if t.Elem().Kind() == reflect.Uint8 {
			return applyNullable(&Schema{Type: "string", Format: "byte"}, nullable)
		}
		return applyNullable(&Schema{
			Type:  "array",
			Items: g.schemaForType(t.Elem()),
		}, nullable)
	case reflect.Map:
		return applyNullable(&Schema{
			Type:                 "object",
			AdditionalProperties: g.schemaForType(t.Elem()),
		}, nullable)
	case reflect.Struct:
		if g.visiting[t] > 0 {
			return applyNullable(&Schema{Type: "object"}, nullable)
		}
		g.visiting[t]++
		nested := &Schema{
			Type:       "object",
			Properties: make(map[string]*Schema),
		}
		g.populateStruct(t, nested, false)
		g.visiting[t]--
		slices.Sort(nested.Required)
		return applyNullable(nested, nullable)
	default:
		return &Schema{}
	}
}

type adminFieldTag struct {
	label       string
	description string
	widget      string
	readOnly    bool
	hidden      bool
}

func parseAdminTag(tag string) adminFieldTag {
	var out adminFieldTag
	if strings.TrimSpace(tag) == "" {
		return out
	}
	for raw := range strings.SplitSeq(tag, ",") {
		part := strings.TrimSpace(raw)
		if part == "" {
			continue
		}
		key, val, hasVal := strings.Cut(part, "=")
		key = strings.ToLower(strings.TrimSpace(key))
		val = strings.TrimSpace(val)
		switch key {
		case "readonly":
			out.readOnly = true
		case "hidden", "-":
			out.hidden = true
		case "label":
			if hasVal {
				out.label = val
			}
		case "description", "desc":
			if hasVal {
				out.description = val
			}
		case "widget":
			if hasVal {
				out.widget = val
			}
		}
	}
	return out
}

func applyNullable(s *Schema, nullable bool) *Schema {
	if !nullable || s.Type == nil {
		return s
	}
	if typeStr, ok := s.Type.(string); ok {
		s.Type = []string{typeStr, "null"}
	}
	return s
}

func hasRequiredTag(tag string) bool {
	for part := range strings.SplitSeq(tag, ",") {
		if strings.TrimSpace(part) == "required" {
			return true
		}
	}
	return false
}

func applyValidationTag(s *Schema, t reflect.Type, tag string) {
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
