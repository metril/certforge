package deploy

import (
	"encoding/json"
	"slices"
	"testing"

	"github.com/metril/certforge/internal/targets"
)

// Every credentialFields value must name a property of its target's schema,
// and every key a credential kind field the target accepts.
func TestCredentialFieldsNameSchemaProperties(t *testing.T) {
	for _, tg := range []targets.Target{REST{}} {
		schema := tg.Schema()
		var doc struct {
			Props map[string]json.RawMessage `json:"properties"`
		}
		if err := json.Unmarshal(schema, &doc); err != nil {
			t.Fatal(err)
		}
		fields := targets.CredentialFieldsOf(schema)
		if len(fields) == 0 {
			t.Fatalf("%s: no credentialFields", tg.Type())
		}
		for from, to := range fields {
			if _, ok := doc.Props[to]; !ok {
				t.Errorf("%s: credentialFields %q maps to %q, not a schema property", tg.Type(), from, to)
			}
			if !slices.Contains(targets.SecretFields("token"), from) && !slices.Contains(targets.SecretFields("password"), from) {
				t.Errorf("%s: credentialFields key %q is not a credential field", tg.Type(), from)
			}
		}
	}
}
