package deploy

import (
	"bytes"
	"context"
	"crypto/sha1" //nolint:gosec // device fingerprints are SHA-1 on some APIs; compared, never trusted for security
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/cookiejar"
	"net/textproto"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/metril/certforge/internal/delivery"
	"github.com/metril/certforge/internal/notify/httpx"
	"github.com/metril/certforge/internal/render"
	"github.com/metril/certforge/internal/targets"
)

// TypeREST is the generic REST API deploy target type: a server-run target
// that drives any HTTP API through an ordered list of steps.
const TypeREST = "rest"

const (
	restMaxSteps    = 10
	restMaxBody     = 1 << 20
	restErrCap      = 200
	restPollTries   = 5
	restPollDefault = 3 * time.Second
)

var (
	restVarNameRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
	restHdrNameRe = regexp.MustCompile("^[!#$%&'*+.^_`|~0-9A-Za-z-]+$")
	restPartRe    = regexp.MustCompile(`^[A-Za-z0-9_.\[\]-]{1,100}$`)
)

var restForbiddenHeaders = map[string]bool{"Host": true, "Content-Length": true, "Transfer-Encoding": true, "Cookie": true}

// RESTStatus is an inclusive HTTP status range.
type RESTStatus struct {
	Min int `json:"min"`
	Max int `json:"max"`
}

// RESTExtract names where a step pulls a value from its response.
type RESTExtract struct {
	From string `json:"from"`
	Path string `json:"path"`
}

// RESTPart is one multipart form part.
type RESTPart struct {
	Name        string `json:"name"`
	Value       string `json:"value"`
	Filename    string `json:"filename,omitempty"`
	ContentType string `json:"contentType,omitempty"`
}

// RESTStep is one request in a REST target's flow.
type RESTStep struct {
	Name               string                 `json:"name"`
	Role               string                 `json:"role"`
	Method             string                 `json:"method"`
	Path               string                 `json:"path"`
	Query              map[string]string      `json:"query,omitempty"`
	Headers            map[string]string      `json:"headers,omitempty"`
	BodyType           string                 `json:"bodyType,omitempty"`
	Body               string                 `json:"body,omitempty"`
	Form               map[string]string      `json:"form,omitempty"`
	Parts              []RESTPart             `json:"parts,omitempty"`
	ExpectedStatus     *RESTStatus            `json:"expectedStatus,omitempty"`
	SuccessPointer     string                 `json:"successPointer,omitempty"`
	Extract            map[string]RESTExtract `json:"extract,omitempty"`
	CertificatePointer string                 `json:"certificatePointer,omitempty"`
	FingerprintPointer string                 `json:"fingerprintPointer,omitempty"`
}

// RESTConfig is a REST target's config; Secret is the secret.
type RESTConfig struct {
	URL            string            `json:"url"`
	Username       string            `json:"username,omitempty"`
	Secret         string            `json:"secret,omitempty"`
	Headers        map[string]string `json:"headers,omitempty"`
	Steps          []RESTStep        `json:"steps"`
	CAPEM          string            `json:"caPem,omitempty"`
	TimeoutSeconds int               `json:"timeoutSeconds,omitempty"`
}

const restSchema = `{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "title": "REST API",
  "description": "Drives any HTTP API through an ordered list of steps (log in, upload the certificate, verify). Runs on the server.",
  "credentialKinds": ["token", "password"],
  "credentialFields": {"token": "secret", "password": "secret"},
  "type": "object",
  "additionalProperties": false,
  "required": ["url", "steps"],
  "x-order": ["url", "username", "secret", "headers", "steps", "caPem", "timeoutSeconds"],
  "properties": {
    "url": {"type": "string", "format": "uri", "title": "URL", "description": "https base URL of the API. Step paths are joined to it."},
    "username": {"type": "string", "title": "Username", "description": "Available to steps as {{username}}."},
    "secret": {"type": "string", "secret": true, "title": "Secret", "description": "Token or password, available to steps as {{secret}}."},
    "headers": {"type": "object", "title": "Headers", "description": "Sent on every step. Values may use {{username}}, {{secret}} and {{cert.*}}.", "additionalProperties": {"type": "string"}},
    "steps": {
      "type": "array", "title": "Steps", "minItems": 1, "maxItems": 10,
      "description": "Run in order. A check step before the first deploy step skips the deploy when the certificate is already installed; a check step after it must pass.",
      "items": {
        "type": "object",
        "additionalProperties": false,
        "required": ["name", "role", "method", "path"],
        "x-order": ["name", "role", "method", "path", "query", "headers", "bodyType", "body", "form", "parts", "expectedStatus", "successPointer", "extract", "certificatePointer", "fingerprintPointer"],
        "properties": {
          "name": {"type": "string", "title": "Name", "maxLength": 80},
          "role": {"type": "string", "enum": ["call", "deploy", "check"], "default": "call", "title": "Role"},
          "method": {"type": "string", "enum": ["GET", "POST", "PUT", "PATCH", "DELETE"], "default": "GET", "title": "Method"},
          "path": {"type": "string", "title": "Path", "description": "Starts with /. May use variables."},
          "query": {"type": "object", "title": "Query", "additionalProperties": {"type": "string"}},
          "headers": {"type": "object", "title": "Headers", "additionalProperties": {"type": "string"}},
          "bodyType": {"type": "string", "enum": ["none", "json", "form", "multipart", "raw"], "default": "none", "title": "Body type"},
          "body": {"type": "string", "format": "textarea", "title": "Body", "description": "For json and raw bodies."},
          "form": {"type": "object", "title": "Form fields", "additionalProperties": {"type": "string"}},
          "parts": {"type": "array", "title": "Multipart parts", "items": {
            "type": "object", "additionalProperties": false, "required": ["name", "value"],
            "properties": {
              "name": {"type": "string", "title": "Name"},
              "value": {"type": "string", "format": "textarea", "title": "Value"},
              "filename": {"type": "string", "title": "Filename"},
              "contentType": {"type": "string", "title": "Content type"}
            }
          }},
          "expectedStatus": {"type": "object", "title": "Expected status", "additionalProperties": false, "properties": {
            "min": {"type": "integer", "minimum": 100, "maximum": 599},
            "max": {"type": "integer", "minimum": 100, "maximum": 599}
          }},
          "successPointer": {"type": "string", "title": "Success pointer", "description": "JSON pointer to a boolean that must be true."},
          "extract": {"type": "object", "title": "Extract", "description": "Values to read from the response, used later as {{var.NAME}}.", "additionalProperties": {
            "type": "object", "additionalProperties": false, "required": ["from", "path"],
            "properties": {
              "from": {"type": "string", "enum": ["json", "header", "cookie"]},
              "path": {"type": "string"}
            }
          }},
          "certificatePointer": {"type": "string", "title": "Certificate pointer", "description": "Check steps: JSON pointer to the installed certificate PEM."},
          "fingerprintPointer": {"type": "string", "title": "Fingerprint pointer", "description": "Check steps: JSON pointer to the installed certificate's SHA-256 or SHA-1 fingerprint."}
        }
      }
    },
    "caPem": {"type": "string", "format": "pem-bundle", "title": "CA certificate", "description": "PEM certificate(s) to trust for the API's TLS certificate, in addition to the system roots."},
    "timeoutSeconds": {"type": "integer", "minimum": 5, "maximum": 120, "default": 30, "title": "Timeout (seconds)"}
  }
}`

// REST is the "rest" server-run deploy target. Implements targets.Target.
// PollInterval is the wait before each post-deploy check attempt (zero: 3 s).
type REST struct {
	PollInterval time.Duration
}

// Type implements targets.Target.
func (REST) Type() string { return TypeREST }

// Name implements targets.Target.
func (REST) Name() string { return "REST API" }

// Schema implements targets.Target.
func (REST) Schema() json.RawMessage { return json.RawMessage(restSchema) }

// RunsOn implements targets.Target: always Server.
func (REST) RunsOn() targets.Mode { return targets.Server }

// KeyPolicy implements targets.Target: always needs the key.
func (REST) KeyPolicy() targets.KeyPolicy { return targets.Always }

func restErr(field, msg string) error {
	return &delivery.FieldError{Field: "config." + field, Msg: msg}
}

// validPointer reports whether p is empty or a JSON pointer.
func validPointer(p string) bool { return p == "" || strings.HasPrefix(p, "/") }

// Parse implements targets.Target. Fields irrelevant to a step's role or
// body type are ignored, not rejected.
func (t REST) Parse(raw json.RawMessage) (targets.Config, error) {
	var c RESTConfig
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return targets.Config{}, restErr("", err.Error())
	}
	u, err := url.Parse(c.URL)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return targets.Config{}, restErr("url", "must be an https URL without credentials, query or fragment")
	}
	c.URL = strings.TrimRight(c.URL, "/")
	if c.TimeoutSeconds == 0 {
		c.TimeoutSeconds = 30
	}
	if c.TimeoutSeconds < 5 || c.TimeoutSeconds > 120 {
		return targets.Config{}, restErr("timeoutSeconds", "must be between 5 and 120")
	}
	ca, err := httpx.NormalizeCABundle(c.CAPEM)
	if err != nil {
		return targets.Config{}, restErr("caPem", err.Error())
	}
	c.CAPEM = ca
	// Global headers apply to step 0 onward, so they may not use extracted
	// variables or the key.
	if err := restCheckHeaders("headers", c.Headers, nil, false); err != nil {
		return targets.Config{}, err
	}
	if err := restCheckSteps(c.Steps); err != nil {
		return targets.Config{}, err
	}
	canon, err := json.Marshal(c)
	if err != nil {
		return targets.Config{}, err
	}
	pub, secrets, err := targets.Split(t.Schema(), canon)
	if err != nil {
		return targets.Config{}, err
	}
	return targets.Config{Public: pub, Secrets: secrets, NeedsKey: true, URLs: []string{c.URL}}, nil
}

// restRefs checks every reference in refs against defined variables.
func restRefs(field string, refs []string, defined map[string]bool, allowKey bool) error {
	for _, r := range refs {
		switch {
		case r == "cert.key" && !allowKey:
			return restErr(field, "{{cert.key}} is only allowed in a deploy step's body or parts")
		case strings.HasPrefix(r, "var.") && !defined[r]:
			return restErr(field, fmt.Sprintf("{{%s}} is used before a step extracts it", r))
		}
	}
	return nil
}

// restSingleLine rejects references to multi-line values (PEM) in fields that
// cannot carry them.
func restSingleLine(field, s string) error {
	refs, _ := tmplRefs(s)
	for _, r := range refs {
		switch r {
		case "cert.fullchain", "cert.chain", "cert.leaf", "cert.key":
			return restErr(field, fmt.Sprintf("{{%s}} is multi-line and cannot be used here", r))
		}
	}
	return nil
}

func restCheckStr(field, s string, defined map[string]bool, allowKey bool) error {
	refs, err := tmplRefs(s)
	if err != nil {
		return restErr(field, err.Error())
	}
	return restRefs(field, refs, defined, allowKey)
}

func restCheckHeaders(field string, h map[string]string, defined map[string]bool, allowKey bool) error {
	for k, v := range h {
		if !restHdrNameRe.MatchString(k) || restForbiddenHeaders[textproto.CanonicalMIMEHeaderKey(k)] {
			return restErr(field, fmt.Sprintf("header name %q is not allowed", k))
		}
		if strings.ContainsAny(v, "\r\n") {
			return restErr(field, "header values cannot contain line breaks")
		}
		if err := restSingleLine(field, v); err != nil {
			return err
		}
		if err := restCheckStr(field, v, defined, allowKey); err != nil {
			return err
		}
	}
	return nil
}

func restCheckSteps(steps []RESTStep) error {
	if len(steps) == 0 || len(steps) > restMaxSteps {
		return restErr("steps", fmt.Sprintf("must have 1 to %d steps", restMaxSteps))
	}
	defined := map[string]bool{}
	lastDeploy, lastCheck := -1, -1
	for i := range steps {
		s := &steps[i]
		f := fmt.Sprintf("steps[%d]", i)
		switch s.Role {
		case "call":
		case "deploy":
			lastDeploy = i
		case "check":
			lastCheck = i
		default:
			return restErr(f+".role", "must be call, deploy or check")
		}
		switch s.Method {
		case "GET", "POST", "PUT", "PATCH", "DELETE":
		default:
			return restErr(f+".method", "must be GET, POST, PUT, PATCH or DELETE")
		}
		if s.Name == "" || len(s.Name) > 80 {
			return restErr(f+".name", "required, at most 80 characters")
		}
		if err := restCheckPath(f+".path", s.Path, defined); err != nil {
			return err
		}
		for k, v := range s.Query {
			if k == "" {
				return restErr(f+".query", "empty query name")
			}
			if err := restSingleLine(f+".query", v); err != nil {
				return err
			}
			if err := restCheckStr(f+".query", v, defined, false); err != nil {
				return err
			}
		}
		if err := restCheckHeaders(f+".headers", s.Headers, defined, false); err != nil {
			return err
		}
		allowKey := s.Role == "deploy"
		switch s.BodyType {
		case "", "none":
		case "json":
			if !json.Valid([]byte(s.Body)) {
				return restErr(f+".body", "must be valid JSON")
			}
			refs, err := tmplJSONRefs(s.Body)
			if err != nil {
				return restErr(f+".body", err.Error())
			}
			if err := restRefs(f+".body", refs, defined, allowKey); err != nil {
				return err
			}
		case "raw":
			if err := restCheckStr(f+".body", s.Body, defined, allowKey); err != nil {
				return err
			}
		case "form":
			for k, v := range s.Form {
				if k == "" {
					return restErr(f+".form", "empty field name")
				}
				if err := restCheckStr(f+".form", v, defined, allowKey); err != nil {
					return err
				}
			}
		case "multipart":
			if len(s.Parts) == 0 {
				return restErr(f+".parts", "at least one part required")
			}
			for _, p := range s.Parts {
				if !restPartRe.MatchString(p.Name) {
					return restErr(f+".parts", fmt.Sprintf("part name %q is not allowed", p.Name))
				}
				if err := restCheckStr(f+".parts", p.Value, defined, allowKey); err != nil {
					return err
				}
				if err := restSingleLine(f+".parts", p.Filename); err != nil {
					return err
				}
				if err := restCheckStr(f+".parts", p.Filename, defined, false); err != nil {
					return err
				}
				if strings.ContainsAny(p.ContentType, "\r\n") {
					return restErr(f+".parts", "content type cannot contain line breaks")
				}
			}
		default:
			return restErr(f+".bodyType", "must be none, json, form, multipart or raw")
		}
		if es := s.ExpectedStatus; es != nil && (es.Min != 0 || es.Max != 0) {
			if es.Min < 100 || es.Max > 599 || es.Min > es.Max {
				return restErr(f+".expectedStatus", "must satisfy 100 <= min <= max <= 599")
			}
		}
		if !validPointer(s.SuccessPointer) {
			return restErr(f+".successPointer", "must be a JSON pointer starting with /")
		}
		if s.Role == "check" {
			if s.CertificatePointer == "" && s.FingerprintPointer == "" {
				return restErr(f, "a check step needs certificatePointer or fingerprintPointer")
			}
			if !validPointer(s.CertificatePointer) || !validPointer(s.FingerprintPointer) {
				return restErr(f, "pointers must start with /")
			}
		}
		for name, ex := range s.Extract {
			if !restVarNameRe.MatchString(name) {
				return restErr(f+".extract", fmt.Sprintf("name %q is not allowed", name))
			}
			switch ex.From {
			case "json":
				if ex.Path == "" || !validPointer(ex.Path) {
					return restErr(f+".extract", "json path must be a JSON pointer starting with /")
				}
			case "header", "cookie":
				if ex.Path == "" {
					return restErr(f+".extract", "path required")
				}
			default:
				return restErr(f+".extract", "from must be json, header or cookie")
			}
		}
		// A step's own extractions are visible only to later steps.
		for name := range s.Extract {
			defined["var."+name] = true
		}
	}
	if lastDeploy < 0 {
		return restErr("steps", "at least one deploy step is required")
	}
	if lastCheck < lastDeploy {
		return restErr("steps", "a check step must follow the last deploy step")
	}
	return nil
}

func restCheckPath(field, p string, defined map[string]bool) error {
	if !strings.HasPrefix(p, "/") || strings.HasPrefix(p, "//") || strings.ContainsAny(p, "?#\\\r\n ") {
		return restErr(field, "must start with a single / and contain no query, fragment, backslash or space (use the query map)")
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == ".." || seg == "." {
			return restErr(field, "must not contain . or .. segments")
		}
	}
	return restCheckStr(field, p, defined, false)
}

// restResp is one step's response.
type restResp struct {
	status  int
	header  http.Header
	cookies []*http.Cookie
	body    []byte
}

// jsonPointer resolves RFC 6901 pointer p in doc.
func jsonPointer(doc any, p string) (any, bool) {
	if p == "" {
		return doc, true
	}
	cur := doc
	for _, tok := range strings.Split(p[1:], "/") {
		tok = strings.ReplaceAll(strings.ReplaceAll(tok, "~1", "/"), "~0", "~")
		switch x := cur.(type) {
		case map[string]any:
			v, ok := x[tok]
			if !ok {
				return nil, false
			}
			cur = v
		case []any:
			i, err := strconv.Atoi(tok)
			if err != nil || i < 0 || i >= len(x) {
				return nil, false
			}
			cur = x[i]
		default:
			return nil, false
		}
	}
	return cur, true
}

func decodeJSONBody(b []byte) (any, error) {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	var doc any
	if err := dec.Decode(&doc); err != nil {
		return nil, errors.New("response is not JSON")
	}
	return doc, nil
}

func scalarString(v any) (string, bool) {
	switch x := v.(type) {
	case string:
		return x, true
	case json.Number:
		return x.String(), true
	case bool:
		return strconv.FormatBool(x), true
	}
	return "", false
}

// normalizeFingerprint strips non-hex characters (after any "sha256:" style
// prefix) and lowercases.
func normalizeFingerprint(s string) string {
	if i := strings.Index(s, ":"); i > 0 && strings.HasPrefix(strings.ToLower(s), "sha") {
		s = s[i+1:]
	}
	var b strings.Builder
	for _, r := range strings.ToLower(s) {
		if (r >= '0' && r <= '9') || (r >= 'a' && r <= 'f') {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func isResetErr(err error) bool {
	if errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.EPIPE) || errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return true
	}
	return strings.Contains(err.Error(), "connection reset")
}

// restRun is the state of one Deploy call.
type restRun struct {
	cfg     RESTConfig
	req     targets.Request
	hc      *http.Client
	vals    map[string]string
	redact  map[string]string
	leafDER []byte
}

func (r *restRun) fail(err error) (targets.Result, error) {
	return targets.Result{}, errors.New("deploy: rest: " + targets.Redact(err, r.redact, 500))
}

// Deploy implements targets.Target.
func (t REST) Deploy(ctx context.Context, req targets.Request) (targets.Result, error) {
	var cfg RESTConfig
	if err := json.Unmarshal(req.Config, &cfg); err != nil {
		return targets.Result{}, err
	}
	if req.Material == nil {
		return targets.Result{}, errors.New("deploy: rest: no certificate material")
	}
	mat, err := delivery.TargetMaterial(*req.Material)
	if err != nil {
		return targets.Result{}, err
	}
	parts, err := render.Render(*req.Material, []string{"cert", "chain"})
	if err != nil {
		return targets.Result{}, err
	}
	leaf, err := x509.ParseCertificate(req.Material.LeafDER)
	if err != nil {
		return targets.Result{}, errors.New("deploy: rest: invalid leaf certificate")
	}
	sum := sha256.Sum256(req.Material.LeafDER)
	r := &restRun{cfg: cfg, req: req, leafDER: req.Material.LeafDER,
		vals: map[string]string{
			"username": cfg.Username, "secret": cfg.Secret,
			"cert.name": req.CertName, "cert.fingerprint": hex.EncodeToString(sum[:]),
			"cert.notAfter":  leaf.NotAfter.UTC().Format(time.RFC3339),
			"cert.fullchain": string(mat.Fullchain), "cert.leaf": string(parts[0].Data),
			"cert.chain": string(parts[1].Data), "cert.key": string(mat.Key),
		},
		redact: map[string]string{"secret": cfg.Secret, "key": string(mat.Key)},
	}
	if k, err := json.Marshal(string(mat.Key)); err == nil && len(k) > 2 {
		r.redact["keyJSON"] = string(k[1 : len(k)-1])
	}
	timeout := time.Duration(cfg.TimeoutSeconds) * time.Second
	if cfg.TimeoutSeconds == 0 {
		timeout = 30 * time.Second
	}
	client, err := req.HTTP.New(httpx.Options{CAPEM: cfg.CAPEM, Timeout: timeout, MaxBody: restMaxBody})
	if err != nil {
		return r.fail(err)
	}
	jar, err := cookiejar.New(nil)
	if err != nil {
		return r.fail(err)
	}
	hc := *client.HTTPClient()
	hc.Jar = jar
	r.hc = &hc

	interval := t.PollInterval
	if interval == 0 {
		interval = restPollDefault
	}
	deployed := false
	pre, preMatched := 0, 0
	var resetErr error
	for _, s := range cfg.Steps {
		if resetErr != nil && s.Role != "check" {
			continue // the service restarted; wait for the next check
		}
		switch s.Role {
		case "deploy":
			if !deployed {
				deployed = true
				if pre > 0 && preMatched == pre {
					return targets.Result{Detail: "unchanged"}, nil
				}
			}
			_, transport, err := r.do(ctx, s)
			if err != nil {
				if transport && isResetErr(err) {
					resetErr = fmt.Errorf("step %q: connection reset", s.Name)
					continue
				}
				return r.fail(fmt.Errorf("step %q: %w", s.Name, err))
			}
		case "check":
			if !deployed {
				pre++
				resp, _, err := r.do(ctx, s)
				if err != nil {
					if ctx.Err() != nil {
						return r.fail(ctx.Err())
					}
					continue // no usable answer: the deploy must run
				}
				// An unusable response (no certificate yet, odd format) just
				// means the deploy must run; the post-deploy check decides.
				if m, err := r.matches(s, resp); err == nil && m {
					preMatched++
				}
				continue
			}
			last := errors.New("installed certificate does not match")
			ok := false
			for a := 0; a < restPollTries && !ok; a++ {
				select {
				case <-ctx.Done():
					return r.fail(ctx.Err())
				case <-time.After(interval):
				}
				resp, _, err := r.do(ctx, s)
				if err != nil {
					last = err
					continue
				}
				m, err := r.matches(s, resp)
				if err != nil {
					last = err
					continue
				}
				if m {
					ok = true
				} else {
					last = errors.New("installed certificate does not match")
				}
			}
			if !ok {
				if resetErr != nil {
					return r.fail(fmt.Errorf("%w, and verify step %q failed: %w", resetErr, s.Name, last))
				}
				return r.fail(fmt.Errorf("verify step %q timed out: %w", s.Name, last))
			}
			resetErr = nil
		default:
			if _, _, err := r.do(ctx, s); err != nil {
				return r.fail(fmt.Errorf("step %q: %w", s.Name, err))
			}
		}
	}
	return targets.Result{Detail: "deployed"}, nil
}

// matches reports whether a check step's response shows the leaf installed.
// An error means the response was unusable, a false result a different cert.
func (r *restRun) matches(s RESTStep, resp *restResp) (bool, error) {
	doc, err := decodeJSONBody(resp.body)
	if err != nil {
		return false, err
	}
	if s.CertificatePointer != "" {
		v, ok := jsonPointer(doc, s.CertificatePointer)
		str, isStr := v.(string)
		if !ok || !isStr {
			return false, errors.New("certificate pointer not found in response")
		}
		blk, _ := pem.Decode([]byte(str))
		if blk == nil || blk.Type != "CERTIFICATE" {
			return false, errors.New("no certificate PEM at certificate pointer")
		}
		return bytes.Equal(blk.Bytes, r.leafDER), nil
	}
	v, ok := jsonPointer(doc, s.FingerprintPointer)
	str, isStr := scalarString(v)
	if !ok || !isStr {
		return false, errors.New("fingerprint pointer not found in response")
	}
	fp := normalizeFingerprint(str)
	switch len(fp) {
	case 64:
		sum := sha256.Sum256(r.leafDER)
		return fp == hex.EncodeToString(sum[:]), nil
	case 40:
		sum := sha1.Sum(r.leafDER) //nolint:gosec // comparison only
		return fp == hex.EncodeToString(sum[:]), nil
	}
	return false, errors.New("unrecognized fingerprint length")
}

func (r *restRun) expand(s string, enc tmplEnc, allowKey bool) (string, error) {
	return tmplExpand(s, r.vals, enc, allowKey)
}

func sortedKeys(m map[string]string) []string {
	ks := make([]string, 0, len(m))
	for k := range m {
		ks = append(ks, k)
	}
	sort.Strings(ks)
	return ks
}

// build assembles the step's request.
func (r *restRun) build(ctx context.Context, s RESTStep) (*http.Request, error) {
	allowKey := s.Role == "deploy"
	p, err := r.expand(s.Path, encPath, false)
	if err != nil {
		return nil, err
	}
	u := strings.TrimRight(r.cfg.URL, "/") + p
	if len(s.Query) > 0 {
		var q []string
		for _, k := range sortedKeys(s.Query) {
			v, err := r.expand(s.Query[k], encRaw, false)
			if err != nil {
				return nil, err
			}
			q = append(q, url.QueryEscape(k)+"="+url.QueryEscape(v))
		}
		u += "?" + strings.Join(q, "&")
	}
	var body []byte
	ctype := ""
	switch s.BodyType {
	case "json":
		out, err := tmplExpandJSON(s.Body, r.vals, allowKey)
		if err != nil {
			return nil, err
		}
		body, ctype = []byte(out), "application/json"
	case "raw":
		out, err := r.expand(s.Body, encRaw, allowKey)
		if err != nil {
			return nil, err
		}
		body = []byte(out)
	case "form":
		var f []string
		for _, k := range sortedKeys(s.Form) {
			v, err := r.expand(s.Form[k], encRaw, allowKey)
			if err != nil {
				return nil, err
			}
			f = append(f, url.QueryEscape(k)+"="+url.QueryEscape(v))
		}
		body, ctype = []byte(strings.Join(f, "&")), "application/x-www-form-urlencoded"
	case "multipart":
		var buf bytes.Buffer
		mw := multipart.NewWriter(&buf)
		esc := strings.NewReplacer(`\`, `\\`, `"`, `\"`)
		for _, p := range s.Parts {
			val, err := r.expand(p.Value, encRaw, allowKey)
			if err != nil {
				return nil, err
			}
			fn, err := r.expand(p.Filename, encHeader, false)
			if err != nil {
				return nil, err
			}
			h := textproto.MIMEHeader{}
			cd := `form-data; name="` + p.Name + `"`
			ct := p.ContentType
			if fn != "" {
				cd += `; filename="` + esc.Replace(fn) + `"`
				if ct == "" {
					ct = "application/octet-stream"
				}
			}
			h.Set("Content-Disposition", cd)
			if ct != "" {
				h.Set("Content-Type", ct)
			}
			w, err := mw.CreatePart(h)
			if err != nil {
				return nil, err
			}
			_, _ = io.WriteString(w, val)
		}
		if err := mw.Close(); err != nil {
			return nil, err
		}
		body, ctype = buf.Bytes(), mw.FormDataContentType()
	}
	if err := httpx.CheckURL(u, r.req.HTTP.AllowLoopback); err != nil {
		return nil, err
	}
	var rd io.Reader
	if s.BodyType != "" && s.BodyType != "none" {
		rd = bytes.NewReader(body)
	}
	hr, err := http.NewRequestWithContext(ctx, s.Method, u, rd)
	if err != nil {
		return nil, err
	}
	hr.Header.Set("Accept", "application/json")
	if ctype != "" {
		hr.Header.Set("Content-Type", ctype)
	}
	for _, h := range []map[string]string{r.cfg.Headers, s.Headers} {
		for _, k := range sortedKeys(h) {
			v, err := r.expand(h[k], encHeader, false)
			if err != nil {
				return nil, err
			}
			hr.Header.Set(k, v)
		}
	}
	return hr, nil
}

// do runs one step: request, status and success checks, extraction. The
// transport result reports a failure to get any response.
func (r *restRun) do(ctx context.Context, s RESTStep) (*restResp, bool, error) {
	hr, err := r.build(ctx, s)
	if err != nil {
		return nil, false, err
	}
	resp, err := r.hc.Do(hr)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return nil, true, fmt.Errorf("%s %s: %w", s.Method, s.Path, err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, restMaxBody))
	if err != nil {
		return nil, true, fmt.Errorf("%s %s: reading response: %w", s.Method, s.Path, err)
	}
	out := &restResp{status: resp.StatusCode, header: resp.Header, cookies: resp.Cookies(), body: b}
	lo, hi := 200, 299
	if es := s.ExpectedStatus; es != nil && (es.Min != 0 || es.Max != 0) {
		lo, hi = es.Min, es.Max
	}
	snippet := func() string {
		if s.Role == "deploy" {
			return "" // a deploy response never enters an error
		}
		// Redact before truncating so a secret straddling the cut cannot leak.
		sn := targets.Redact(errors.New(string(b)), r.redact, restErrCap)
		return ": " + strings.Map(func(c rune) rune {
			if c < 0x20 || c == 0x7f {
				return ' '
			}
			return c
		}, sn)
	}
	if resp.StatusCode < lo || resp.StatusCode > hi {
		return nil, false, fmt.Errorf("%s %s: status %d%s", s.Method, s.Path, resp.StatusCode, snippet())
	}
	var doc any
	if s.SuccessPointer != "" || hasJSONExtract(s) {
		if d, err := decodeJSONBody(b); err == nil {
			doc = d
		} else if s.SuccessPointer != "" {
			return nil, false, fmt.Errorf("%s %s: success pointer: %w", s.Method, s.Path, err)
		}
	}
	if s.SuccessPointer != "" {
		v, _ := jsonPointer(doc, s.SuccessPointer)
		if ok, _ := v.(bool); !ok {
			return nil, false, fmt.Errorf("%s %s: success pointer did not report true%s", s.Method, s.Path, snippet())
		}
	}
	for _, name := range sortedExtractKeys(s.Extract) {
		ex := s.Extract[name]
		var val string
		var found bool
		switch ex.From {
		case "json":
			if v, ok := jsonPointer(doc, ex.Path); ok {
				val, found = scalarString(v)
			}
		case "header":
			val = resp.Header.Get(ex.Path)
			found = val != ""
		case "cookie":
			for _, c := range out.cookies {
				if c.Name == ex.Path {
					val, found = c.Value, c.Value != ""
				}
			}
		}
		if !found {
			return nil, false, fmt.Errorf("%s %s: extract %q: value not found in response", s.Method, s.Path, name)
		}
		r.vals["var."+name] = val
		r.redact["var."+name] = val
	}
	return out, false, nil
}

func hasJSONExtract(s RESTStep) bool {
	for _, e := range s.Extract {
		if e.From == "json" {
			return true
		}
	}
	return false
}

func sortedExtractKeys(m map[string]RESTExtract) []string {
	ks := make([]string, 0, len(m))
	for k := range m {
		ks = append(ks, k)
	}
	sort.Strings(ks)
	return ks
}
