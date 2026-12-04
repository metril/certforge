package deploy

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

var tvals = map[string]string{
	"username": "admin", "secret": "p&ss w/rd", "var.tok": "t1",
	"cert.name": "web", "cert.key": "KEYPEM",
}

func TestTmplRefs(t *testing.T) {
	got, err := tmplRefs("a {{username}} {{ var.tok }} {{cert.leaf}} {{secret}}")
	if err != nil || !reflect.DeepEqual(got, []string{"username", "var.tok", "cert.leaf", "secret"}) {
		t.Fatalf("got %v %v", got, err)
	}
	for _, bad := range []string{"{{nope}}", "{{var.}}", "{{cert.x}}", "{{var.a.b}}"} {
		if _, err := tmplRefs(bad); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
	if r, err := tmplRefs("plain {{ not closed"); err != nil || len(r) != 0 {
		t.Fatalf("%v %v", r, err)
	}
}

func TestTmplExpandEncodings(t *testing.T) {
	cases := []struct {
		enc  tmplEnc
		want string
	}{
		{encRaw, "p&ss w/rd"},
		{encURL, "p%26ss+w%2Frd"},
		{encPath, "p&ss%20w%2Frd"},
		{encHeader, "p&ss w/rd"},
	}
	for _, c := range cases {
		got, err := tmplExpand("{{secret}}", tvals, c.enc, false)
		if err != nil || got != c.want {
			t.Errorf("enc %d: %q %v", c.enc, got, err)
		}
	}
}

func TestTmplExpandHeaderRejectsLineBreak(t *testing.T) {
	v := map[string]string{"secret": "a\r\nX-Evil: 1"}
	_, err := tmplExpand("Bearer {{secret}}", v, encHeader, false)
	if err == nil || strings.Contains(err.Error(), "X-Evil") {
		t.Fatalf("err = %v", err)
	}
	if _, err := tmplExpand("{{secret}}", v, encRaw, false); err != nil {
		t.Fatal("raw must be verbatim")
	}
}

func TestTmplExpandUnknownAndKey(t *testing.T) {
	if _, err := tmplExpand("{{var.later}}", tvals, encRaw, false); err == nil {
		t.Fatal("missing var accepted")
	}
	if _, err := tmplExpand("{{cert.key}}", tvals, encRaw, false); err == nil {
		t.Fatal("key allowed")
	}
	if got, err := tmplExpand("{{cert.key}}", tvals, encRaw, true); err != nil || got != "KEYPEM" {
		t.Fatalf("%q %v", got, err)
	}
}

func TestTmplExpandJSONStaysValid(t *testing.T) {
	v := map[string]string{"secret": "q\"uo\\te\nnl", "var.tok": "t"}
	got, err := tmplExpandJSON(`{"a":"{{secret}}","n":5,"l":["x{{var.tok}}",true],"o":{"k":"{{var.tok}}"}}`, v, false)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal([]byte(got), &m); err != nil {
		t.Fatalf("invalid json %s: %v", got, err)
	}
	if m["a"] != v["secret"] || m["n"].(float64) != 5 || m["l"].([]any)[0] != "xt" || m["o"].(map[string]any)["k"] != "t" {
		t.Fatalf("m = %v", m)
	}
}

func TestTmplJSONErrors(t *testing.T) {
	if _, err := tmplExpandJSON(`{"a":`, tvals, false); err == nil {
		t.Fatal("invalid json accepted")
	}
	if _, err := tmplExpandJSON(`{} {}`, tvals, false); err == nil {
		t.Fatal("trailing data accepted")
	}
	if _, err := tmplExpandJSON(`{"a":"{{cert.key}}"}`, tvals, false); err == nil {
		t.Fatal("key allowed in json")
	}
	if r, err := tmplJSONRefs(`{"{{secret}}":"{{var.x}}"}`); err != nil || !reflect.DeepEqual(r, []string{"var.x"}) {
		t.Fatalf("%v %v", r, err)
	}
}
