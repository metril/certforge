package deploy

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"regexp"
	"strings"
)

// The REST target's template language: {{username}}, {{secret}},
// {{var.NAME}} (a value a prior step extracted) and
// {{cert.name|fingerprint|notAfter|fullchain|chain|leaf|key}}.

var (
	tmplRe    = regexp.MustCompile(`\{\{\s*([A-Za-z0-9_.]+)\s*\}\}`)
	tmplVarRe = regexp.MustCompile(`^var\.[A-Za-z_][A-Za-z0-9_]*$`)
)

var tmplCertFields = map[string]bool{
	"cert.name": true, "cert.fingerprint": true, "cert.notAfter": true,
	"cert.fullchain": true, "cert.chain": true, "cert.leaf": true, "cert.key": true,
}

// tmplEnc selects how a substituted value is encoded for its destination.
type tmplEnc int

const (
	encRaw    tmplEnc = iota // verbatim (raw bodies, multipart part values)
	encURL                   // url.QueryEscape (form bodies, query values)
	encPath                  // url.PathEscape (path segments)
	encHeader                // verbatim, but CR and LF are rejected
)

// tmplRefs returns the variable names s references, rejecting any name that
// is not a known variable form.
func tmplRefs(s string) ([]string, error) {
	var out []string
	for _, m := range tmplRe.FindAllStringSubmatch(s, -1) {
		n := m[1]
		if n != "username" && n != "secret" && !tmplVarRe.MatchString(n) && !tmplCertFields[n] {
			return nil, fmt.Errorf("unknown variable %q", n)
		}
		out = append(out, n)
	}
	return out, nil
}

// tmplJSONRefs returns the variables referenced inside body's JSON string
// values; body must be valid JSON.
func tmplJSONRefs(body string) ([]string, error) {
	var out []string
	err := mapJSONStrings(body, func(s string) (string, error) {
		r, err := tmplRefs(s)
		out = append(out, r...)
		return s, err
	})
	return out, err
}

// tmplExpand substitutes s's variables from vals. A variable absent from vals
// is an error, and cert.key is refused unless allowKey. Errors name the
// variable, never a value.
func tmplExpand(s string, vals map[string]string, enc tmplEnc, allowKey bool) (string, error) {
	var firstErr error
	out := tmplRe.ReplaceAllStringFunc(s, func(m string) string {
		if firstErr != nil {
			return ""
		}
		n := tmplRe.FindStringSubmatch(m)[1]
		if n == "cert.key" && !allowKey {
			firstErr = errors.New("{{cert.key}} is not allowed here")
			return ""
		}
		v, ok := vals[n]
		if !ok {
			firstErr = fmt.Errorf("variable %q has no value", n)
			return ""
		}
		switch enc {
		case encURL:
			return url.QueryEscape(v)
		case encPath:
			return url.PathEscape(v)
		case encHeader:
			if strings.ContainsAny(v, "\r\n") {
				firstErr = fmt.Errorf("variable %q contains a line break and cannot be used in a header", n)
				return ""
			}
		}
		return v
	})
	if firstErr != nil {
		return "", firstErr
	}
	return out, nil
}

// tmplExpandJSON substitutes inside body's JSON string values only (so the
// result is always valid JSON, whatever the variable holds).
func tmplExpandJSON(body string, vals map[string]string, allowKey bool) (string, error) {
	var res string
	err := mapJSONStrings(body, func(s string) (string, error) {
		return tmplExpand(s, vals, encRaw, allowKey)
	}, &res)
	if err != nil {
		return "", err
	}
	return res, nil
}

// mapJSONStrings walks body's parsed tree, replacing every string value (not
// object keys) with f's result. The optional out receives the re-encoded
// document.
func mapJSONStrings(body string, f func(string) (string, error), out ...*string) error {
	dec := json.NewDecoder(strings.NewReader(body))
	dec.UseNumber()
	var doc any
	if err := dec.Decode(&doc); err != nil {
		return fmt.Errorf("invalid JSON: %w", err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("invalid JSON: trailing data")
	}
	var walk func(v any) (any, error)
	walk = func(v any) (any, error) {
		switch x := v.(type) {
		case string:
			return f(x)
		case []any:
			for i := range x {
				r, err := walk(x[i])
				if err != nil {
					return nil, err
				}
				x[i] = r
			}
		case map[string]any:
			for k := range x {
				r, err := walk(x[k])
				if err != nil {
					return nil, err
				}
				x[k] = r
			}
		}
		return v, nil
	}
	doc, err := walk(doc)
	if err != nil {
		return err
	}
	if len(out) > 0 {
		var buf bytes.Buffer
		enc := json.NewEncoder(&buf)
		enc.SetEscapeHTML(false)
		if err := enc.Encode(doc); err != nil {
			return err
		}
		*out[0] = strings.TrimRight(buf.String(), "\n")
	}
	return nil
}
