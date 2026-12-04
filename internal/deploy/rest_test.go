package deploy

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/metril/certforge/internal/render"
	"github.com/metril/certforge/internal/targets"
)

const restSecret = "rest-secret-value-9"

type restCall struct {
	Method, Path, RawQuery string
	Header                 http.Header
	Body                   string
}

// restFake records calls and delegates to h.
type restFake struct {
	mu    sync.Mutex
	calls []restCall
	h     func(w http.ResponseWriter, r *http.Request, body string)
}

func (f *restFake) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	b, _ := io.ReadAll(r.Body)
	f.mu.Lock()
	f.calls = append(f.calls, restCall{r.Method, r.URL.Path, r.URL.RawQuery, r.Header.Clone(), string(b)})
	f.mu.Unlock()
	f.h(w, r, string(b))
}

func restFP(t *testing.T, certPEM string) string {
	t.Helper()
	blk, _ := pem.Decode([]byte(certPEM))
	if blk == nil {
		t.Fatalf("no PEM in %q", certPEM)
	}
	s := sha256.Sum256(blk.Bytes)
	return strings.ToUpper(hex.EncodeToString(s[:]))
}

func restReq(t *testing.T, base string, cfg map[string]any, m *render.Material) targets.Request {
	t.Helper()
	cfg["url"] = base
	cfg["timeoutSeconds"] = 5
	if _, ok := cfg["secret"]; !ok {
		cfg["secret"] = restSecret
	}
	raw, _ := json.Marshal(cfg)
	return targets.Request{CertName: "web", Material: m, Config: raw, HTTP: targets.HTTPFactory{AllowLoopback: true}}
}

func restTarget() REST { return REST{PollInterval: time.Millisecond} }

func jsonOut(w http.ResponseWriter, s string) {
	w.Header().Set("Content-Type", "application/json")
	_, _ = io.WriteString(w, s)
}

// kioskCfg: bearer auth, check / deploy (json) / check.
func kioskCfg() map[string]any {
	chk := func(n string) map[string]any {
		return map[string]any{"name": n, "role": "check", "method": "GET", "path": "/api/tlsCertificate", "fingerprintPointer": "/data/fingerprint"}
	}
	return map[string]any{
		"headers": map[string]any{"Authorization": "Bearer {{secret}}"},
		"steps": []any{
			chk("current"),
			map[string]any{"name": "upload", "role": "deploy", "method": "POST", "path": "/api/tlsCertificate", "bodyType": "json",
				"body": `{"certificate":"{{cert.fullchain}}","privateKey":"{{cert.key}}"}`, "successPointer": "/ok"},
			chk("verify"),
		},
	}
}

func kioskServer(t *testing.T, installed *string) *restFake {
	return &restFake{h: func(w http.ResponseWriter, r *http.Request, body string) {
		if r.Header.Get("Authorization") != "Bearer "+restSecret {
			w.WriteHeader(401)
			return
		}
		if r.Method == "POST" {
			var b map[string]string
			_ = json.Unmarshal([]byte(body), &b)
			*installed = restFP(t, b["certificate"])
			jsonOut(w, `{"ok":true}`)
			return
		}
		jsonOut(w, `{"data":{"fingerprint":"`+*installed+`"}}`)
	}}
}

func TestRESTKioskFlow(t *testing.T) {
	installed := "AA:BB"
	f := kioskServer(t, &installed)
	srv := httptest.NewServer(f)
	defer srv.Close()
	m, fp := akMaterial(t)
	res, err := restTarget().Deploy(context.Background(), restReq(t, srv.URL, kioskCfg(), m))
	if err != nil {
		t.Fatal(err)
	}
	if res.Detail != "deployed" || len(f.calls) != 3 || f.calls[1].Method != "POST" {
		t.Fatalf("res=%+v calls=%d", res, len(f.calls))
	}
	var b map[string]string
	_ = json.Unmarshal([]byte(f.calls[1].Body), &b)
	if !strings.Contains(b["privateKey"], "PRIVATE KEY") || !strings.EqualFold(restFP(t, b["certificate"]), fp) {
		t.Fatalf("body = %s", f.calls[1].Body)
	}
}

func TestRESTUnchanged(t *testing.T) {
	m, fp := akMaterial(t)
	installed := strings.ToUpper(fp)
	f := kioskServer(t, &installed)
	srv := httptest.NewServer(f)
	defer srv.Close()
	res, err := restTarget().Deploy(context.Background(), restReq(t, srv.URL, kioskCfg(), m))
	if err != nil || res.Detail != "unchanged" || len(f.calls) != 1 {
		t.Fatalf("res=%+v err=%v calls=%d", res, err, len(f.calls))
	}
}

func TestRESTProxmoxFlow(t *testing.T) {
	installed := ""
	f := &restFake{h: func(w http.ResponseWriter, r *http.Request, body string) {
		switch {
		case r.URL.Path == "/api2/json/access/ticket":
			vals, _ := url.ParseQuery(body)
			if vals.Get("username") != "root@pam" || vals.Get("password") != restSecret {
				w.WriteHeader(401)
				return
			}
			http.SetCookie(w, &http.Cookie{Name: "PVEAuthCookie", Value: "tkt", Path: "/"})
			jsonOut(w, `{"data":{"CSRFPreventionToken":"csrf-1","ticket":"tkt"}}`)
		case r.Method == "POST":
			ck, err := r.Cookie("PVEAuthCookie")
			if err != nil || ck.Value != "tkt" || r.Header.Get("CSRFPreventionToken") != "csrf-1" {
				w.WriteHeader(401)
				return
			}
			vals, _ := url.ParseQuery(body)
			installed = restFP(t, vals.Get("certificates"))
			if !strings.Contains(vals.Get("key"), "PRIVATE KEY") || vals.Get("force") != "1" {
				w.WriteHeader(400)
				return
			}
			jsonOut(w, `{"data":null}`)
		default:
			jsonOut(w, `{"data":[{"fingerprint":"`+installed+`"}]}`)
		}
	}}
	srv := httptest.NewServer(f)
	defer srv.Close()
	cfg := map[string]any{
		"username": "root@pam",
		"steps": []any{
			map[string]any{"name": "login", "method": "POST", "path": "/api2/json/access/ticket", "role": "call", "bodyType": "form",
				"form":    map[string]any{"username": "{{username}}", "password": "{{secret}}"},
				"extract": map[string]any{"csrf": map[string]any{"from": "json", "path": "/data/CSRFPreventionToken"}}},
			map[string]any{"name": "upload", "method": "POST", "path": "/api2/json/nodes/pve/certificates/custom", "role": "deploy", "bodyType": "form",
				"headers": map[string]any{"CSRFPreventionToken": "{{var.csrf}}"},
				"form":    map[string]any{"certificates": "{{cert.fullchain}}", "key": "{{cert.key}}", "force": "1"}},
			map[string]any{"name": "verify", "method": "GET", "path": "/api2/json/nodes/pve/certificates/info", "role": "check", "fingerprintPointer": "/data/0/fingerprint"},
		},
	}
	m, _ := akMaterial(t)
	res, err := restTarget().Deploy(context.Background(), restReq(t, srv.URL, cfg, m))
	if err != nil || res.Detail != "deployed" {
		t.Fatalf("res=%+v err=%v", res, err)
	}
}

func TestRESTSynologyFlow(t *testing.T) {
	installed := ""
	f := &restFake{h: func(w http.ResponseWriter, r *http.Request, body string) {
		q := r.URL.Query()
		if r.URL.Path == "/webapi/auth.cgi" {
			if q.Get("passwd") != restSecret || q.Get("account") != "admin" {
				jsonOut(w, `{"success":false}`)
				return
			}
			jsonOut(w, `{"success":true,"data":{"sid":"SID 1"}}`)
			return
		}
		if q.Get("_sid") != "SID 1" {
			jsonOut(w, `{"success":false}`)
			return
		}
		if r.Method == "POST" {
			mt, params, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
			if mt != "multipart/form-data" {
				w.WriteHeader(400)
				return
			}
			mr := multipart.NewReader(strings.NewReader(body), params["boundary"])
			got := map[string]string{}
			for {
				p, err := mr.NextPart()
				if err != nil {
					break
				}
				b, _ := io.ReadAll(p)
				got[p.FormName()] = string(b)
				if p.FormName() == "cert" && p.FileName() != "cert.pem" {
					w.WriteHeader(400)
					return
				}
			}
			installed = restFP(t, got["cert"])
			if !strings.Contains(got["key"], "PRIVATE KEY") {
				w.WriteHeader(400)
				return
			}
			jsonOut(w, `{"success":true}`)
			return
		}
		jsonOut(w, `{"success":true,"data":{"fp":"`+installed+`"}}`)
	}}
	srv := httptest.NewServer(f)
	defer srv.Close()
	cfg := map[string]any{
		"username": "admin",
		"steps": []any{
			map[string]any{"name": "login", "method": "GET", "path": "/webapi/auth.cgi", "role": "call", "successPointer": "/success",
				"query":   map[string]any{"account": "{{username}}", "passwd": "{{secret}}"},
				"extract": map[string]any{"sid": map[string]any{"from": "json", "path": "/data/sid"}}},
			map[string]any{"name": "upload", "method": "POST", "path": "/webapi/entry.cgi", "role": "deploy", "bodyType": "multipart", "successPointer": "/success",
				"query": map[string]any{"_sid": "{{var.sid}}"},
				"parts": []any{
					map[string]any{"name": "cert", "value": "{{cert.leaf}}", "filename": "cert.pem"},
					map[string]any{"name": "key", "value": "{{cert.key}}", "filename": "key.pem"}}},
			map[string]any{"name": "verify", "method": "GET", "path": "/webapi/entry.cgi", "role": "check", "fingerprintPointer": "/data/fp",
				"query": map[string]any{"_sid": "{{var.sid}}"}},
		},
	}
	m, _ := akMaterial(t)
	res, err := restTarget().Deploy(context.Background(), restReq(t, srv.URL, cfg, m))
	if err != nil || res.Detail != "deployed" {
		t.Fatalf("res=%+v err=%v", res, err)
	}
}

func TestRESTResetThenCheck(t *testing.T) {
	installed := "none"
	f := &restFake{h: func(w http.ResponseWriter, r *http.Request, body string) {
		if r.Method == "POST" {
			var b map[string]string
			_ = json.Unmarshal([]byte(body), &b)
			installed = restFP(t, b["certificate"])
			conn, _, _ := w.(http.Hijacker).Hijack()
			_ = conn.Close() // the listener restarts
			return
		}
		jsonOut(w, `{"data":{"fingerprint":"`+installed+`"}}`)
	}}
	srv := httptest.NewServer(f)
	defer srv.Close()
	cfg := kioskCfg()
	cfg["headers"] = map[string]any{}
	m, _ := akMaterial(t)
	res, err := restTarget().Deploy(context.Background(), restReq(t, srv.URL, cfg, m))
	if err != nil || res.Detail != "deployed" {
		t.Fatalf("res=%+v err=%v", res, err)
	}
}

func TestRESTVerifyTimeout(t *testing.T) {
	f := &restFake{h: func(w http.ResponseWriter, r *http.Request, body string) {
		jsonOut(w, `{"ok":true,"data":{"fingerprint":"AA:BB"}}`)
	}}
	srv := httptest.NewServer(f)
	defer srv.Close()
	cfg := kioskCfg()
	cfg["headers"] = map[string]any{}
	m, _ := akMaterial(t)
	_, err := restTarget().Deploy(context.Background(), restReq(t, srv.URL, cfg, m))
	if err == nil || !strings.Contains(err.Error(), "timed out") {
		t.Fatalf("err = %v", err)
	}
	if n := len(f.calls); n != 2+restPollTries {
		t.Fatalf("calls = %d", n)
	}
}

func TestRESTSuccessPointerFalse(t *testing.T) {
	f := &restFake{h: func(w http.ResponseWriter, r *http.Request, body string) {
		if r.Method == "POST" {
			jsonOut(w, `{"ok":false,"detail":"`+restSecret+`"}`)
			return
		}
		jsonOut(w, `{"data":{"fingerprint":"x"}}`)
	}}
	srv := httptest.NewServer(f)
	defer srv.Close()
	cfg := kioskCfg()
	cfg["headers"] = map[string]any{}
	m, _ := akMaterial(t)
	_, err := restTarget().Deploy(context.Background(), restReq(t, srv.URL, cfg, m))
	if err == nil || !strings.Contains(err.Error(), "success pointer") {
		t.Fatalf("err = %v", err)
	}
	if len(f.calls) != 2 {
		t.Fatalf("calls = %d", len(f.calls))
	}
}

// Nothing secret may surface in an error, whichever step fails and whatever
// the server echoes back.
func TestRESTErrorsNeverLeak(t *testing.T) {
	m, _ := akMaterial(t)
	keyPEM := ""
	if mat, err := restKeyPEM(m); err == nil {
		keyPEM = mat
	}
	for _, failRole := range []string{"call", "deploy", "check"} {
		f := &restFake{h: func(w http.ResponseWriter, r *http.Request, body string) {
			if r.URL.Path == "/login" {
				jsonOut(w, `{"token":"tok-extracted-77"}`)
				return
			}
			w.WriteHeader(500)
			// echo everything: body, auth header, extracted token
			_, _ = io.WriteString(w, body+r.Header.Get("Authorization")+r.URL.RawQuery)
		}}
		srv := httptest.NewServer(f)
		cfg := map[string]any{"steps": []any{
			map[string]any{"name": "login", "role": "call", "method": "POST", "path": "/login",
				"extract": map[string]any{"tok": map[string]any{"from": "json", "path": "/token"}}},
			map[string]any{"name": "s1", "role": failRole, "method": "POST", "path": "/x", "bodyType": "raw",
				"query":   map[string]any{"t": "{{var.tok}}"},
				"headers": map[string]any{"Authorization": "Bearer {{secret}} {{var.tok}}"},
				"body":    "{{secret}} {{var.tok}}" + keyIf(failRole == "deploy"), "fingerprintPointer": "/fp"},
			map[string]any{"name": "ok", "role": "deploy", "method": "GET", "path": "/ok"},
			map[string]any{"name": "v", "role": "check", "method": "GET", "path": "/v", "fingerprintPointer": "/fp"},
		}}
		if failRole == "deploy" {
			cfg["steps"].([]any)[1].(map[string]any)["body"] = "{{secret}} {{var.tok}} {{cert.key}}"
		}
		_, err := restTarget().Deploy(context.Background(), restReq(t, srv.URL, cfg, m))
		srv.Close()
		if err == nil {
			t.Fatalf("%s: no error", failRole)
		}
		for _, bad := range []string{restSecret, "tok-extracted-77", "PRIVATE KEY", strings.TrimSpace(keyPEM)} {
			if bad != "" && strings.Contains(err.Error(), bad) {
				t.Fatalf("%s: error leaks %q: %v", failRole, bad, err)
			}
		}
	}
}

func keyIf(b bool) string {
	if b {
		return " {{cert.key}}"
	}
	return ""
}

func restKeyPEM(m *render.Material) (string, error) {
	f, err := render.Render(*m, []string{"key"})
	if err != nil {
		return "", err
	}
	return string(f[0].Data), nil
}

func TestRESTHeaderLineBreakFromExtractedValue(t *testing.T) {
	f := &restFake{h: func(w http.ResponseWriter, r *http.Request, body string) {
		w.Header().Set("X-T", "ok")
		jsonOut(w, `{"t":"a\r\nX-Evil: 1"}`)
	}}
	srv := httptest.NewServer(f)
	defer srv.Close()
	cfg := map[string]any{"steps": []any{
		map[string]any{"name": "a", "role": "call", "method": "GET", "path": "/a", "extract": map[string]any{"t": map[string]any{"from": "json", "path": "/t"}}},
		map[string]any{"name": "d", "role": "deploy", "method": "GET", "path": "/d", "headers": map[string]any{"X-A": "{{var.t}}"}},
		map[string]any{"name": "v", "role": "check", "method": "GET", "path": "/v", "fingerprintPointer": "/fp"},
	}}
	m, _ := akMaterial(t)
	_, err := restTarget().Deploy(context.Background(), restReq(t, srv.URL, cfg, m))
	if err == nil || !strings.Contains(err.Error(), "line break") || len(f.calls) != 1 {
		t.Fatalf("err=%v calls=%d", err, len(f.calls))
	}
}

func TestRESTExtractHeaderAndCookie(t *testing.T) {
	f := &restFake{h: func(w http.ResponseWriter, r *http.Request, body string) {
		if r.URL.Path == "/a" {
			w.Header().Set("X-Token", "h-tok")
			http.SetCookie(w, &http.Cookie{Name: "sid", Value: "c-tok"})
			return
		}
		jsonOut(w, `{"fp":""}`)
	}}
	srv := httptest.NewServer(f)
	defer srv.Close()
	cfg := map[string]any{"steps": []any{
		map[string]any{"name": "a", "role": "call", "method": "GET", "path": "/a", "extract": map[string]any{
			"h": map[string]any{"from": "header", "path": "X-Token"}, "c": map[string]any{"from": "cookie", "path": "sid"}}},
		map[string]any{"name": "d", "role": "deploy", "method": "PUT", "path": "/d/{{var.h}}", "query": map[string]any{"c": "{{var.c}}"}},
		map[string]any{"name": "v", "role": "check", "method": "GET", "path": "/v", "fingerprintPointer": "/fp"},
	}}
	m, fp := akMaterial(t)
	f2 := f.h
	f.h = func(w http.ResponseWriter, r *http.Request, body string) {
		if r.URL.Path == "/v" {
			jsonOut(w, `{"fp":"sha256:`+fp+`"}`)
			return
		}
		f2(w, r, body)
	}
	if _, err := restTarget().Deploy(context.Background(), restReq(t, srv.URL, cfg, m)); err != nil {
		t.Fatal(err)
	}
	if c := f.calls[1]; c.Method != "PUT" || c.Path != "/d/h-tok" || c.RawQuery != "c=c-tok" {
		t.Fatalf("call = %+v", c)
	}
}

func TestRESTParse(t *testing.T) {
	good := func() map[string]any {
		c := kioskCfg()
		c["url"] = "https://dev.example.com/"
		return c
	}
	enc := func(c map[string]any) json.RawMessage { b, _ := json.Marshal(c); return b }
	cfg, err := REST{}.Parse(enc(good()))
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.NeedsKey || cfg.URLs[0] != "https://dev.example.com" {
		t.Fatalf("cfg = %+v", cfg)
	}
	c := good()
	c["secret"] = "s3"
	cfg, _ = REST{}.Parse(enc(c))
	if cfg.Secrets["secret"] != "s3" || strings.Contains(string(cfg.Public), "s3") || !strings.Contains(string(cfg.Public), `"timeoutSeconds":30`) {
		t.Fatalf("cfg = %+v", cfg)
	}
	step := func(c map[string]any, i int) map[string]any { return c["steps"].([]any)[i].(map[string]any) }
	mut := map[string]func(c map[string]any){
		"http url":       func(c map[string]any) { c["url"] = "http://x.example.com" },
		"no steps":       func(c map[string]any) { c["steps"] = []any{} },
		"abs path":       func(c map[string]any) { step(c, 0)["path"] = "https://evil.example.com/x" },
		"double slash":   func(c map[string]any) { step(c, 0)["path"] = "//evil.example.com/x" },
		"relative path":  func(c map[string]any) { step(c, 0)["path"] = "api" },
		"dotdot":         func(c map[string]any) { step(c, 0)["path"] = "/a/../b" },
		"query in path":  func(c map[string]any) { step(c, 0)["path"] = "/a?x=1" },
		"bad method":     func(c map[string]any) { step(c, 0)["method"] = "TRACE" },
		"bad role":       func(c map[string]any) { step(c, 0)["role"] = "x" },
		"unknown var":    func(c map[string]any) { step(c, 0)["path"] = "/{{nope}}" },
		"var before":     func(c map[string]any) { step(c, 0)["path"] = "/{{var.later}}" },
		"key in header":  func(c map[string]any) { step(c, 1)["headers"] = map[string]any{"X": "{{cert.key}}"} },
		"key in query":   func(c map[string]any) { step(c, 1)["query"] = map[string]any{"k": "{{cert.key}}"} },
		"key in path":    func(c map[string]any) { step(c, 1)["path"] = "/{{cert.key}}" },
		"key in global":  func(c map[string]any) { c["headers"] = map[string]any{"X": "{{cert.key}}"} },
		"var in global":  func(c map[string]any) { c["headers"] = map[string]any{"X": "{{var.a}}"} },
		"key in check":   func(c map[string]any) { step(c, 2)["bodyType"] = "raw"; step(c, 2)["body"] = "{{cert.key}}" },
		"header crlf":    func(c map[string]any) { step(c, 0)["headers"] = map[string]any{"X": "a\r\nb"} },
		"header name":    func(c map[string]any) { step(c, 0)["headers"] = map[string]any{"Host": "x"} },
		"no deploy":      func(c map[string]any) { step(c, 1)["role"] = "call" },
		"no check after": func(c map[string]any) { step(c, 2)["role"] = "call" },
		"check no ptr":   func(c map[string]any) { delete(step(c, 2), "fingerprintPointer") },
		"bad ptr":        func(c map[string]any) { step(c, 2)["fingerprintPointer"] = "data" },
		"bad json body":  func(c map[string]any) { step(c, 1)["body"] = `{"a":` },
		"bad status":     func(c map[string]any) { step(c, 0)["expectedStatus"] = map[string]any{"min": 300, "max": 200} },
		"bad extract": func(c map[string]any) {
			step(c, 0)["extract"] = map[string]any{"a b": map[string]any{"from": "json", "path": "/x"}}
		},
		"extract kind": func(c map[string]any) {
			step(c, 0)["extract"] = map[string]any{"a": map[string]any{"from": "body", "path": "/x"}}
		},
		"empty multipart": func(c map[string]any) { step(c, 1)["bodyType"] = "multipart"; step(c, 1)["parts"] = []any{} },
		"unknown field":   func(c map[string]any) { c["insecureSkipVerify"] = true },
		"pem in header":   func(c map[string]any) { step(c, 0)["headers"] = map[string]any{"X": "{{cert.leaf}}"} },
		"pem in query":    func(c map[string]any) { step(c, 0)["query"] = map[string]any{"x": "{{cert.fullchain}}"} },
		"pem in filename": func(c map[string]any) {
			step(c, 1)["bodyType"] = "multipart"
			step(c, 1)["parts"] = []any{map[string]any{"name": "k", "value": "x", "filename": "{{cert.chain}}"}}
		},
		"timeout": func(c map[string]any) { c["timeoutSeconds"] = 1 },
	}
	for name, m := range mut {
		c := good()
		m(c)
		if _, err := (REST{}).Parse(enc(c)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// 11 steps
	c = good()
	var many []any
	for i := 0; i < 11; i++ {
		many = append(many, step(good(), 0))
	}
	c["steps"] = many
	if _, err := (REST{}).Parse(enc(c)); err == nil {
		t.Error("11 steps accepted")
	}
	// Irrelevant fields are ignored, not rejected.
	c = good()
	step(c, 0)["form"] = map[string]any{"a": "{{nope}}"}
	step(c, 0)["body"] = "{{nope}}"
	step(c, 1)["certificatePointer"] = "junk"
	if _, err := (REST{}).Parse(enc(c)); err != nil {
		t.Errorf("irrelevant fields rejected: %v", err)
	}
	// A deploy step may use the key in body, form and parts.
	c = good()
	step(c, 1)["bodyType"] = "multipart"
	step(c, 1)["parts"] = []any{map[string]any{"name": "k", "value": "{{cert.key}}", "filename": "k.pem"}}
	if _, err := (REST{}).Parse(enc(c)); err != nil {
		t.Errorf("key in parts rejected: %v", err)
	}
}

func TestRESTRegistryShape(t *testing.T) {
	if _, err := targets.SecretProps((REST{}).Schema()); err != nil {
		t.Fatal(err)
	}
	if (REST{}).Type() != "rest" || (REST{}).RunsOn() != targets.Server {
		t.Fatal("bad identity")
	}
}

func TestRESTLiteralQueryAndFormEncoded(t *testing.T) {
	f := &restFake{h: func(w http.ResponseWriter, r *http.Request, body string) { jsonOut(w, `{"fp":"x"}`) }}
	srv := httptest.NewServer(f)
	defer srv.Close()
	cfg := map[string]any{"steps": []any{
		map[string]any{"name": "d", "role": "deploy", "method": "POST", "path": "/d", "bodyType": "form",
			"query": map[string]any{"q": "a&b=c+d#e f"}, "form": map[string]any{"k": "x&y=z+1 2"}},
		map[string]any{"name": "v", "role": "check", "method": "GET", "path": "/v", "fingerprintPointer": "/fp"},
	}}
	m, _ := akMaterial(t)
	_, _ = restTarget().Deploy(context.Background(), restReq(t, srv.URL, cfg, m))
	c := f.calls[0]
	q, _ := url.ParseQuery(c.RawQuery)
	fv, _ := url.ParseQuery(c.Body)
	if len(q) != 1 || q.Get("q") != "a&b=c+d#e f" || len(fv) != 1 || fv.Get("k") != "x&y=z+1 2" {
		t.Fatalf("query=%q body=%q", c.RawQuery, c.Body)
	}
}

func TestRESTPreCheckFailureStillDeploys(t *testing.T) {
	installed := ""
	f := &restFake{h: func(w http.ResponseWriter, r *http.Request, body string) {
		if r.Method == "POST" {
			var b map[string]string
			_ = json.Unmarshal([]byte(body), &b)
			installed = restFP(t, b["certificate"])
			jsonOut(w, `{"ok":true}`)
			return
		}
		if installed == "" {
			w.WriteHeader(404)
			return
		}
		jsonOut(w, `{"data":{"fingerprint":"`+installed+`"}}`)
	}}
	srv := httptest.NewServer(f)
	defer srv.Close()
	cfg := kioskCfg()
	cfg["headers"] = map[string]any{}
	m, _ := akMaterial(t)
	res, err := restTarget().Deploy(context.Background(), restReq(t, srv.URL, cfg, m))
	if err != nil || res.Detail != "deployed" {
		t.Fatalf("res=%+v err=%v", res, err)
	}
}

func TestRESTSnippetRedactsBeforeTruncating(t *testing.T) {
	// The secret straddles the 200-byte cut.
	pad := strings.Repeat("x", restErrCap-5)
	f := &restFake{h: func(w http.ResponseWriter, r *http.Request, body string) {
		w.WriteHeader(500)
		_, _ = io.WriteString(w, pad+restSecret+"tail")
	}}
	srv := httptest.NewServer(f)
	defer srv.Close()
	cfg := kioskCfg()
	cfg["headers"] = map[string]any{}
	step := cfg["steps"].([]any)[0].(map[string]any)
	step["role"] = "call"
	cfg["steps"] = append([]any{step}, cfg["steps"].([]any)[1:]...)
	m, _ := akMaterial(t)
	_, err := restTarget().Deploy(context.Background(), restReq(t, srv.URL, cfg, m))
	if err == nil || strings.Contains(err.Error(), restSecret[:4]) {
		t.Fatalf("err = %v", err)
	}
}
