//go:build integration

package api

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/metril/certforge/internal/api/gen"
	"github.com/metril/certforge/internal/authn"
	"github.com/metril/certforge/internal/authz"
	"github.com/metril/certforge/internal/db/dbtest"
	"github.com/metril/certforge/internal/db/sqlcgen"
	"github.com/metril/certforge/internal/delivery"
	"github.com/metril/certforge/internal/deploy"
	"github.com/metril/certforge/internal/targets"
)

// fakeKVTarget stands in for deploy.VaultKV in server-grant tests: it
// records every write in memory instead of touching a real Vault. Parse
// delegates to the real VaultKV so a vault-kv deploy target created
// through the API still validates its config shape (mount, path, keys,
// includeKey) exactly like production; only Deploy itself is faked.
type fakeKVTarget struct {
	mu    sync.Mutex
	calls []targets.Request
	err   error
}

func (f *fakeKVTarget) Type() string                 { return "vault-kv" }
func (f *fakeKVTarget) Name() string                 { return "Vault KV" }
func (f *fakeKVTarget) Schema() json.RawMessage      { return (deploy.VaultKV{}).Schema() }
func (f *fakeKVTarget) RunsOn() targets.Mode         { return targets.Server }
func (f *fakeKVTarget) KeyPolicy() targets.KeyPolicy { return targets.Optional }

func (f *fakeKVTarget) Parse(raw json.RawMessage) (targets.Config, error) {
	return (deploy.VaultKV{}).Parse(raw)
}

func (f *fakeKVTarget) Deploy(_ context.Context, req targets.Request) (targets.Result, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return targets.Result{}, f.err
	}
	f.calls = append(f.calls, req)
	return targets.Result{Detail: fmt.Sprintf("fake/%s (version %d)", req.CertID, len(f.calls))}, nil
}

func (f *fakeKVTarget) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.calls)
}

// asOrg is f.as, but for a principal bound to org rather than f.org
// (TestServerGrantCrossOrg404 needs a second org f.as cannot address).
func asOrg(role string, org uuid.UUID) context.Context {
	return authn.WithPrincipal(context.Background(), authn.Principal{Kind: authn.KindUser, UserID: uuid.New(),
		Roles: []string{role}, Bindings: []authn.Binding{{Role: role, OrgID: &org}}, OrgIDs: []uuid.UUID{org}})
}

// targetCreator returns admin when config's own includeKey is true (needs
// keys:export, batch-5 review) and operator otherwise: these fixture
// helpers exist to set up a target for a later test, not to re-test
// createDeployTarget's own gate (TestServerTargetIncludeKeyRequiresKeysExport
// does that), so they always use a principal that can actually create what
// was asked for.
func (f *agentFixture) targetCreator(config map[string]interface{}) context.Context {
	if v, _ := config["includeKey"].(bool); v {
		return f.as("admin")
	}
	return f.as("operator")
}

// serverTarget swaps the fixture onto a fresh registry holding only a
// fakeKVTarget under "vault-kv" (Register panics on a duplicate type, so a
// live real-VaultKV entry can't just be re-registered in place the way the
// old deploy.Registry allowed) — set on both Deps.Targets and Dispatcher.Reg,
// the same registry instance production always keeps them sharing — then
// creates a vault-kv deploy target through the real API (so its config is
// genuinely validated: fakeKVTarget.Parse delegates to the real VaultKV),
// so Deploy calls never touch a real Vault.
func (f *agentFixture) serverTarget(t *testing.T, name string, config map[string]interface{}) (uuid.UUID, *fakeKVTarget) {
	t.Helper()
	if config == nil {
		config = map[string]interface{}{}
	}
	fake := &fakeKVTarget{}
	reg := targets.NewRegistry()
	targets.RegisterBuiltins(reg)
	reg.Register(fake)
	f.srv.d.Targets = reg
	f.srv.d.Dispatcher.Reg = reg
	res, err := f.srv.CreateDeployTarget(f.targetCreator(config), gen.CreateDeployTargetRequestObject{OrgId: f.org,
		Body: &gen.DeployTargetInput{Name: name, Type: gen.DeployTargetType("vault-kv"), Config: config}})
	if err != nil {
		t.Fatal(err)
	}
	id := res.(gen.CreateDeployTarget201JSONResponse).Id
	return id, fake
}

// realServerTarget creates a vault-kv deploy target through the real API,
// like serverTarget, but leaves the registry's "vault-kv" entry as the
// real deploy.VaultKV{Vault: vaultProvider} — for a test that needs an
// actual Vault client (pointed at a fake Vault httptest server via
// setVaultSettings), not the in-memory fakeKVTarget.
func (f *agentFixture) realServerTarget(t *testing.T, name string, config map[string]interface{}) uuid.UUID {
	t.Helper()
	if config == nil {
		config = map[string]interface{}{}
	}
	res, err := f.srv.CreateDeployTarget(f.targetCreator(config), gen.CreateDeployTargetRequestObject{OrgId: f.org,
		Body: &gen.DeployTargetInput{Name: name, Type: gen.DeployTargetType("vault-kv"), Config: config}})
	if err != nil {
		t.Fatal(err)
	}
	return res.(gen.CreateDeployTarget201JSONResponse).Id
}

// agentTarget creates a traefik (agent-run) deploy target, for the "server
// grant on an agent target is 422" case.
func (f *agentFixture) agentTarget(t *testing.T, name string) uuid.UUID {
	t.Helper()
	res, err := f.srv.CreateDeployTarget(f.as("operator"), gen.CreateDeployTargetRequestObject{OrgId: f.org,
		Body: &gen.DeployTargetInput{Name: name, Type: gen.DeployTargetType("traefik"), Config: map[string]interface{}{"dir": "/etc/traefik/dynamic"}}})
	if err != nil {
		t.Fatal(err)
	}
	return res.(gen.CreateDeployTarget201JSONResponse).Id
}

// p12Layout stores a layout whose sole file is p12, never pem-only, for
// TestServerGrantValidation's "layout must be PEM-only" case.
func (f *agentFixture) p12Layout(t *testing.T, name string) uuid.UUID {
	t.Helper()
	files, _ := json.Marshal([]delivery.OutputFile{{Path: "/keystore.p12", Format: "p12", Mode: "0600"}})
	l, err := f.q.CreateLayout(context.Background(), sqlcgen.CreateLayoutParams{OrgID: f.org, Name: name, Files: files, ExtraCertIds: []uuid.UUID{}})
	if err != nil {
		t.Fatal(err)
	}
	return l.ID
}

// pemKeyLayout stores a PEM layout whose sole part is "key" (needs a key,
// but is still PEM-only), for TestServerGrantUpdateNeedsKeyGate.
func (f *agentFixture) pemKeyLayout(t *testing.T, name, path string) uuid.UUID {
	t.Helper()
	files, _ := json.Marshal([]delivery.OutputFile{{Path: path, Format: "pem", Parts: []string{"key"}, Mode: "0600"}})
	l, err := f.q.CreateLayout(context.Background(), sqlcgen.CreateLayoutParams{OrgID: f.org, Name: name, Files: files, ExtraCertIds: []uuid.UUID{}})
	if err != nil {
		t.Fatal(err)
	}
	return l.ID
}

// serverDeployment reads a server grant's own deployment row directly.
func (f *agentFixture) serverDeployment(t *testing.T, grantID uuid.UUID) (status string, versionID *uuid.UUID, lastError string) {
	t.Helper()
	err := f.pool.QueryRow(context.Background(), `SELECT status, version_id, last_error FROM server_deployments WHERE grant_id = $1`, grantID).
		Scan(&status, &versionID, &lastError)
	if err != nil {
		t.Fatal(err)
	}
	return status, versionID, lastError
}

// TestServerGrantLifecycle covers create (which deploys the certificate's
// current version to the fake KV), a new version enqueuing a fresh deploy,
// redeployGrant going pending then deployed, and delete leaving no further
// jobs enqueued.
func TestServerGrantLifecycle(t *testing.T) {
	f := newAgentFixture(t)
	ctx := context.Background()
	op := f.as("operator")
	targetID, fake := f.serverTarget(t, "vault", nil)
	certID, v1 := f.currentCert(t, "web")

	res, err := f.srv.CreateServerGrant(op, gen.CreateServerGrantRequestObject{OrgId: f.org, Id: targetID,
		Body: &gen.ServerGrantInput{CertificateId: certID}})
	if err != nil {
		t.Fatal(err)
	}
	g := res.(gen.CreateServerGrant201JSONResponse)
	if g.RunsOn != gen.RunsOnServer || g.ClientId != nil || g.ClientName != nil || g.Deployment != nil || g.ServerDeployment == nil {
		t.Fatalf("created grant shape = %+v", g)
	}
	if g.ServerDeployment.Status != gen.ServerDeploymentStatusPending {
		t.Fatalf("status = %s, want pending", g.ServerDeployment.Status)
	}
	if f.deployJobs.count(g.Id, v1) != 1 {
		t.Fatalf("deploy jobs for v1 = %d, want 1", f.deployJobs.count(g.Id, v1))
	}

	// Run the queued job: the fake KV receives the certificate's files and
	// the deployment becomes deployed.
	if err := f.srv.d.Dispatcher.Deploy(ctx, g.Id, v1); err != nil {
		t.Fatal(err)
	}
	if fake.count() != 1 {
		t.Fatalf("fake KV writes = %d, want 1", fake.count())
	}
	if status, vid, _ := f.serverDeployment(t, g.Id); status != "deployed" || vid == nil || *vid != v1 {
		t.Fatalf("deployment = %s %v, want deployed %s", status, vid, v1)
	}

	// A new certificate version: Dispatcher.OnVersion (the
	// issuance.VersionListener path) enqueues a fresh deploy and marks the
	// deployment pending again.
	v2 := f.secondVersion(t, certID, "02")
	f.srv.d.Dispatcher.OnVersion(ctx, certID, v2)
	if f.deployJobs.count(g.Id, v2) != 1 {
		t.Fatalf("deploy jobs for v2 = %d, want 1", f.deployJobs.count(g.Id, v2))
	}
	if status, vid, _ := f.serverDeployment(t, g.Id); status != "pending" || vid == nil || *vid != v2 {
		t.Fatalf("deployment after OnVersion = %s %v, want pending %s", status, vid, v2)
	}
	if err := f.srv.d.Dispatcher.Deploy(ctx, g.Id, v2); err != nil {
		t.Fatal(err)
	}
	if fake.count() != 2 {
		t.Fatalf("fake KV writes = %d, want 2", fake.count())
	}

	// redeployGrant re-enqueues the same version and marks it pending; the
	// response itself reflects the pending state (read after commit).
	rres, err := f.srv.RedeployGrant(op, gen.RedeployGrantRequestObject{OrgId: f.org, Id: g.Id})
	if err != nil {
		t.Fatal(err)
	}
	rg := rres.(gen.RedeployGrant200JSONResponse)
	if rg.ServerDeployment.Status != gen.ServerDeploymentStatusPending {
		t.Fatalf("status after redeploy = %s, want pending", rg.ServerDeployment.Status)
	}
	if f.deployJobs.count(g.Id, v2) != 2 {
		t.Fatalf("deploy jobs for v2 after redeploy = %d, want 2", f.deployJobs.count(g.Id, v2))
	}
	if err := f.srv.d.Dispatcher.Deploy(ctx, g.Id, v2); err != nil {
		t.Fatal(err)
	}
	if fake.count() != 3 {
		t.Fatalf("fake KV writes after redeploy = %d, want 3", fake.count())
	}
	// batch-5 review: grant.redeploy's own audit details carry includeKey,
	// the same as grant.create.
	if d := f.lastAuditDetails(t, "grant.redeploy", g.Id.String()); !strings.Contains(d, `"includeKey"`) {
		t.Fatalf("grant.redeploy audit details missing includeKey: %s", d)
	}

	// Delete: the grant and its server_deployments row (ON DELETE CASCADE)
	// are gone, and a later OnVersion for the same certificate enqueues
	// nothing more for it.
	if _, err := f.srv.DeleteGrant(op, gen.DeleteGrantRequestObject{OrgId: f.org, Id: g.Id, Params: gen.DeleteGrantParams{}}); err != nil {
		t.Fatal(err)
	}
	if d := f.lastAuditDetails(t, "grant.delete", g.Id.String()); !strings.Contains(d, `"includeKey"`) {
		t.Fatalf("grant.delete audit details missing includeKey: %s", d)
	}
	var status string
	err = f.pool.QueryRow(ctx, `SELECT status FROM server_deployments WHERE grant_id = $1`, g.Id).Scan(&status)
	if !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("server_deployments after delete: err = %v, want ErrNoRows", err)
	}
	f.srv.d.Dispatcher.OnVersion(ctx, certID, v2)
	if f.deployJobs.count(g.Id, v2) != 2 {
		t.Fatalf("deploy jobs for v2 after delete = %d, want still 2 (no further jobs)", f.deployJobs.count(g.Id, v2))
	}
}

// TestServerDeployStaleVersionSkipped covers the batch-5 review fix: a job
// for an older version that finishes after a newer version has already
// taken over (server_deployments.version_id moved on) must do nothing at
// all — no target write, no state change — rather than overwrite the
// target with stale material and mark it deployed.
func TestServerDeployStaleVersionSkipped(t *testing.T) {
	f := newAgentFixture(t)
	ctx := context.Background()
	op := f.as("operator")
	targetID, fake := f.serverTarget(t, "vault", nil)
	certID, v1 := f.currentCert(t, "web")

	res, err := f.srv.CreateServerGrant(op, gen.CreateServerGrantRequestObject{OrgId: f.org, Id: targetID,
		Body: &gen.ServerGrantInput{CertificateId: certID}})
	if err != nil {
		t.Fatal(err)
	}
	g := res.(gen.CreateServerGrant201JSONResponse)

	// v2 arrives before the v1 job ever runs: OnVersion moves
	// server_deployments.version_id to v2 and enqueues v2's own job.
	v2 := f.secondVersion(t, certID, "02")
	f.srv.d.Dispatcher.OnVersion(ctx, certID, v2)

	// The (now stale) v1 job finally runs: Deploy must return nil, touch
	// neither the target nor server_deployments' state.
	if err := f.srv.d.Dispatcher.Deploy(ctx, g.Id, v1); err != nil {
		t.Fatalf("stale v1 job: err = %v, want nil", err)
	}
	if fake.count() != 0 {
		t.Fatalf("fake KV writes for a stale v1 job = %d, want 0", fake.count())
	}
	if status, vid, _ := f.serverDeployment(t, g.Id); status != "pending" || vid == nil || *vid != v2 {
		t.Fatalf("deployment after a stale v1 job = %s %v, want pending %s (untouched)", status, vid, v2)
	}

	// The real (v2) job still deploys normally afterward.
	if err := f.srv.d.Dispatcher.Deploy(ctx, g.Id, v2); err != nil {
		t.Fatal(err)
	}
	if fake.count() != 1 {
		t.Fatalf("fake KV writes after the real v2 job = %d, want 1", fake.count())
	}
	if status, vid, _ := f.serverDeployment(t, g.Id); status != "deployed" || vid == nil || *vid != v2 {
		t.Fatalf("deployment after v2 = %s %v, want deployed %s", status, vid, v2)
	}
}

// TestUpdateLayoutServerGrantPEMOnly covers the batch-5 review fix:
// UpdateLayout refuses to turn a layout a live server grant depends on
// into anything but PEM (the p12/jks/der 422 createServerGrant already
// enforces on the layout it was given, now enforced continuously), and an
// allowed update enqueues that grant's own redeploy.
func TestUpdateLayoutServerGrantPEMOnly(t *testing.T) {
	f := newAgentFixture(t)
	ctx := context.Background()
	op := f.as("operator")
	targetID, fake := f.serverTarget(t, "vault", nil)
	certID, v1 := f.currentCert(t, "web")
	layoutID := f.layout(t, "l1", "/etc/ssl/web.pem")

	res, err := f.srv.CreateServerGrant(op, gen.CreateServerGrantRequestObject{OrgId: f.org, Id: targetID,
		Body: &gen.ServerGrantInput{CertificateId: certID, LayoutId: &layoutID}})
	if err != nil {
		t.Fatal(err)
	}
	g := res.(gen.CreateServerGrant201JSONResponse)
	if err := f.srv.d.Dispatcher.Deploy(ctx, g.Id, v1); err != nil {
		t.Fatal(err)
	}
	if fake.count() != 1 {
		t.Fatalf("fake KV writes at create = %d, want 1", fake.count())
	}

	// A non-PEM file is 422, exactly like createServerGrant's own rule — a
	// valid p12 password is included so the only thing that can possibly
	// refuse this update is the PEM-only rule itself, not an unrelated
	// missing-password 422 that would happen to carry the same status.
	pw := "a-valid-p12-password"
	p12Body := &gen.LayoutInput{Name: "l1", Password: &pw,
		Files: []gen.OutputFile{{Path: "/keystore.p12", Format: gen.OutputFormat("p12"), Mode: "0600"}}}
	_, err = f.srv.UpdateLayout(op, gen.UpdateLayoutRequestObject{OrgId: f.org, Id: layoutID, Body: p12Body})
	wantStatus(t, err, 422)
	if status, _, _ := f.serverDeployment(t, g.Id); status != "deployed" {
		t.Fatalf("a rejected update must not touch the deployment: status = %s, want deployed", status)
	}

	// A PEM-only update is allowed and enqueues the server grant's redeploy.
	if _, err := f.srv.UpdateLayout(op, gen.UpdateLayoutRequestObject{OrgId: f.org, Id: layoutID, Body: layoutInput("l1", "/etc/ssl/web2.pem")}); err != nil {
		t.Fatal(err)
	}
	if status, vid, _ := f.serverDeployment(t, g.Id); status != "pending" || vid == nil || *vid != v1 {
		t.Fatalf("deployment after a pem-only layout update = %s %v, want pending %s", status, vid, v1)
	}
	if err := f.srv.d.Dispatcher.Deploy(ctx, g.Id, v1); err != nil {
		t.Fatal(err)
	}
	if fake.count() != 2 {
		t.Fatalf("fake KV writes after the layout update's redeploy = %d, want 2", fake.count())
	}
}

// TestServerGrantUpdateNeedsKeyGate covers the batch-5 review fix:
// updateServerGrant runs the same needsKey→keys:export and has-key 422
// checks createServerGrant does, not just the PEM-only format check — a
// layout edit that newly needs a key is gated exactly like a create would
// be, both for the caller's own permission and for the certificate having
// a stored key at all. Both grants here live on an includeKey:true target
// (final review finding 4 changed what a key-needing layout on an
// includeKey:false target means — always 422, not a permission gate; see
// TestServerGrantKeyLayoutRequiresIncludeKey), so keyLayoutID's own gate
// is purely the keys:export/has-key one this test targets.
func TestServerGrantUpdateNeedsKeyGate(t *testing.T) {
	f := newAgentFixture(t)
	op := f.as("operator")
	admin := f.as("admin")

	plainLayoutID := f.layout(t, "plain", "/etc/ssl/plain.pem")
	keyLayoutID := f.pemKeyLayout(t, "keyed", "/etc/ssl/plain.key")

	// includeKey:true (created by admin, targetCreator's own rule): any
	// grant onto it needs keys:export regardless of its layout.
	targetID, _ := f.serverTarget(t, "vault", map[string]interface{}{"includeKey": true})
	certID, _ := f.currentCert(t, "web")
	res, err := f.srv.CreateServerGrant(admin, gen.CreateServerGrantRequestObject{OrgId: f.org, Id: targetID,
		Body: &gen.ServerGrantInput{CertificateId: certID, LayoutId: &plainLayoutID}})
	if err != nil {
		t.Fatal(err)
	}
	g := res.(gen.CreateServerGrant201JSONResponse)

	// Editing its layout to one that also needs a key is 403 for operator,
	// 200 for admin (who holds keys:export) — the target already needs one
	// regardless, so this isolates the keys:export gate from finding 4's
	// new includeKey-mismatch 422.
	_, err = f.srv.UpdateGrant(op, gen.UpdateGrantRequestObject{OrgId: f.org, Id: g.Id,
		Body: &gen.GrantUpdate{Delivery: gen.GrantDelivery("push"), LayoutId: &keyLayoutID}})
	wantStatus(t, err, 403)
	if _, err := f.srv.UpdateGrant(admin, gen.UpdateGrantRequestObject{OrgId: f.org, Id: g.Id,
		Body: &gen.GrantUpdate{Delivery: gen.GrantDelivery("push"), LayoutId: &keyLayoutID}}); err != nil {
		t.Fatalf("admin update to a key-needing layout: %v", err)
	}
	if d := f.lastAuditDetails(t, "grant.update", g.Id.String()); !strings.Contains(d, `"includeKey"`) {
		t.Fatalf("grant.update audit details missing includeKey: %s", d)
	}

	// A keyless certificate on an includeKey:true target: even an admin
	// (keys:export held) gets the has-key 422 — at create time, since
	// finding 4 means the has-key check now only ever runs alongside
	// includeKey:true, which gates unconditionally regardless of layout
	// (the plain layout here needs no key of its own).
	leafDER, _, _ := realCert(t, "server-grant-keyless.example.test", 9601)
	body := pemCert(leafDER)
	ures, err := f.srv.UploadCertificate(op, gen.UploadCertificateRequestObject{OrgId: f.org,
		Body: &gen.CertificateUpload{Name: "server-grant-keyless", CertificatePem: &body}})
	if err != nil {
		t.Fatal(err)
	}
	keylessCertID := ures.(gen.UploadCertificate201JSONResponse).Id
	targetID2, _ := f.serverTarget(t, "vault2", map[string]interface{}{"includeKey": true})
	_, err = f.srv.CreateServerGrant(admin, gen.CreateServerGrantRequestObject{OrgId: f.org, Id: targetID2,
		Body: &gen.ServerGrantInput{CertificateId: keylessCertID, LayoutId: &plainLayoutID}})
	wantStatus(t, err, 422)
}

// TestServerGrantKeyLayoutRequiresIncludeKey covers the final review
// finding 4 controller ruling: a layout that renders a private key on a
// target without includeKey is refused (422) at both create and update,
// regardless of the caller's own permissions (even an admin holding
// keys:export) — Dispatcher.Deploy only ever fetches a key when the
// target's own includeKey is set, so this combination could never actually
// be deployed; it must never be storable in the first place.
func TestServerGrantKeyLayoutRequiresIncludeKey(t *testing.T) {
	f := newAgentFixture(t)
	admin := f.as("admin")

	plainLayoutID := f.layout(t, "plain2", "/etc/ssl/plain2.pem")
	keyLayoutID := f.pemKeyLayout(t, "keyed2", "/etc/ssl/plain2.key")
	targetID, _ := f.serverTarget(t, "vault-nokey", nil)
	certID, _ := f.currentCert(t, "web2")

	_, err := f.srv.CreateServerGrant(admin, gen.CreateServerGrantRequestObject{OrgId: f.org, Id: targetID,
		Body: &gen.ServerGrantInput{CertificateId: certID, LayoutId: &keyLayoutID}})
	wantStatus(t, err, 422)

	res, err := f.srv.CreateServerGrant(admin, gen.CreateServerGrantRequestObject{OrgId: f.org, Id: targetID,
		Body: &gen.ServerGrantInput{CertificateId: certID, LayoutId: &plainLayoutID}})
	if err != nil {
		t.Fatal(err)
	}
	g := res.(gen.CreateServerGrant201JSONResponse)
	_, err = f.srv.UpdateGrant(admin, gen.UpdateGrantRequestObject{OrgId: f.org, Id: g.Id,
		Body: &gen.GrantUpdate{Delivery: gen.GrantDelivery("push"), LayoutId: &keyLayoutID}})
	wantStatus(t, err, 422)
}

// TestServerGrantValidation covers createServerGrant's own checks: an
// agent-run target is 422, a non-PEM layout is 422, includeKey without
// keys:export is 403, and a duplicate (target, certificate) pair is 409.
func TestServerGrantValidation(t *testing.T) {
	f := newAgentFixture(t)
	op := f.as("operator")
	admin := f.as("admin")

	agentTargetID := f.agentTarget(t, "traefik")
	certID1, _ := f.currentCert(t, "web1")
	_, err := f.srv.CreateServerGrant(op, gen.CreateServerGrantRequestObject{OrgId: f.org, Id: agentTargetID,
		Body: &gen.ServerGrantInput{CertificateId: certID1}})
	wantStatus(t, err, 422)

	targetID2, _ := f.serverTarget(t, "vault2", nil)
	certID2, _ := f.currentCert(t, "web2")
	layoutID := f.p12Layout(t, "p12-layout")
	_, err = f.srv.CreateServerGrant(op, gen.CreateServerGrantRequestObject{OrgId: f.org, Id: targetID2,
		Body: &gen.ServerGrantInput{CertificateId: certID2, LayoutId: &layoutID}})
	wantStatus(t, err, 422)

	targetID3, _ := f.serverTarget(t, "vault-key", map[string]interface{}{"includeKey": true})
	certID3, _ := f.currentCert(t, "web3")
	_, err = f.srv.CreateServerGrant(op, gen.CreateServerGrantRequestObject{OrgId: f.org, Id: targetID3,
		Body: &gen.ServerGrantInput{CertificateId: certID3}})
	wantStatus(t, err, 403)
	// The same call succeeds for an admin (who holds keys:export, a
	// global-only action).
	if _, err := f.srv.CreateServerGrant(admin, gen.CreateServerGrantRequestObject{OrgId: f.org, Id: targetID3,
		Body: &gen.ServerGrantInput{CertificateId: certID3}}); err != nil {
		t.Fatalf("admin create with includeKey: %v", err)
	}

	targetID4, _ := f.serverTarget(t, "vault4", nil)
	certID4, _ := f.currentCert(t, "web4")
	if _, err := f.srv.CreateServerGrant(op, gen.CreateServerGrantRequestObject{OrgId: f.org, Id: targetID4,
		Body: &gen.ServerGrantInput{CertificateId: certID4}}); err != nil {
		t.Fatal(err)
	}
	_, err = f.srv.CreateServerGrant(op, gen.CreateServerGrantRequestObject{OrgId: f.org, Id: targetID4,
		Body: &gen.ServerGrantInput{CertificateId: certID4}})
	wantStatus(t, err, 409)
}

// TestServerGrantCrossOrg404 covers the pre-flight ruling: update, delete
// and redeploy on a server grant from a different org are all 404 (the
// grant is org-scoped through deploy_targets.org_id, never findable from
// another org).
func TestServerGrantCrossOrg404(t *testing.T) {
	f := newAgentFixture(t)
	op := f.as("operator")
	targetID, _ := f.serverTarget(t, "vault", nil)
	certID, _ := f.currentCert(t, "web")
	res, err := f.srv.CreateServerGrant(op, gen.CreateServerGrantRequestObject{OrgId: f.org, Id: targetID,
		Body: &gen.ServerGrantInput{CertificateId: certID}})
	if err != nil {
		t.Fatal(err)
	}
	g := res.(gen.CreateServerGrant201JSONResponse)

	org2 := dbtest.Org(t, f.pool)
	ctx2 := asOrg("operator", org2)

	_, err = f.srv.UpdateGrant(ctx2, gen.UpdateGrantRequestObject{OrgId: org2, Id: g.Id,
		Body: &gen.GrantUpdate{Delivery: gen.GrantDelivery("push")}})
	wantStatus(t, err, 404)

	_, err = f.srv.RedeployGrant(ctx2, gen.RedeployGrantRequestObject{OrgId: org2, Id: g.Id})
	wantStatus(t, err, 404)

	_, err = f.srv.DeleteGrant(ctx2, gen.DeleteGrantRequestObject{OrgId: org2, Id: g.Id, Params: gen.DeleteGrantParams{}})
	wantStatus(t, err, 404)
}

// TestServerGrantInvisibleToAgents covers the pre-flight ruling that a
// server grant never enters agents.Service's own machinery: OnVersion and
// SweepDeployments run clean (no error, no deployments row ever created
// for it — the deployments table is agent grants only), and it never shows
// up in ListCertificateDeployments, the client-grant deployment listing.
func TestServerGrantInvisibleToAgents(t *testing.T) {
	f := newAgentFixture(t)
	ctx := context.Background()
	op := f.as("operator")
	targetID, _ := f.serverTarget(t, "vault", nil)
	certID, v1 := f.currentCert(t, "web")
	res, err := f.srv.CreateServerGrant(op, gen.CreateServerGrantRequestObject{OrgId: f.org, Id: targetID,
		Body: &gen.ServerGrantInput{CertificateId: certID}})
	if err != nil {
		t.Fatal(err)
	}
	g := res.(gen.CreateServerGrant201JSONResponse)

	if err := f.svc.SweepDeployments(ctx); err != nil {
		t.Fatalf("SweepDeployments: %v", err)
	}
	f.svc.OnVersion(ctx, certID, v1) // logs only on error; nothing to assert but that it doesn't touch this grant

	var n int
	if err := f.pool.QueryRow(ctx, `SELECT count(*) FROM deployments WHERE grant_id = $1`, g.Id).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Fatalf("deployments rows for a server grant = %d, want 0", n)
	}

	lres, err := f.srv.ListCertificateDeployments(op, gen.ListCertificateDeploymentsRequestObject{OrgId: f.org, Id: certID})
	if err != nil {
		t.Fatal(err)
	}
	if items := lres.(gen.ListCertificateDeployments200JSONResponse).Items; len(items) != 0 {
		t.Fatalf("ListCertificateDeployments = %+v, want empty (server grants are not client deployments)", items)
	}
}

// fakeVaultKVDenied is a minimal Vault KV v2 stand-in whose write always
// fails with an error that echoes token (mirroring how a real Vault error
// can quote the caller's own token back, for example a permission-denied
// message) and a long filler, for TestServerDeployFailureRecorded's
// redaction and truncation coverage. /v1/auth/token/lookup-self is handled
// the same way fakeVaultPKI's is, for the client's background renewal loop.
func fakeVaultKVDenied(t *testing.T, token, filler string) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/auth/token/lookup-self", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"ttl": 3600, "policies": []string{"default"}, "renewable": false}})
	})
	mux.HandleFunc("/v1/secret/data/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusForbidden)
		msg := fmt.Sprintf("permission denied for token %q: %s", r.Header.Get("X-Vault-Token"), filler)
		_ = json.NewEncoder(w).Encode(map[string]any{"errors": []string{msg}})
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

// TestServerDeployFailureRecorded covers Dispatcher.Deploy's failure path
// end to end, through the real deploy.VaultKV and internal/vault.Client
// (not a fake Target): the deployment status becomes failed, last_error is
// truncated to <= 1000 bytes on a valid UTF-8 boundary, and — the batch-5
// review's own ask — the caller's Vault token never appears in it, even
// though the fake Vault's own error text echoes it back verbatim. Token
// redaction itself happens inside internal/vault.Client.Redact (also
// covered directly by TestClientRedactsToken); this test is the one that
// proves the whole server-deploy path never loses that property between
// the client and server_deployments.last_error.
func TestServerDeployFailureRecorded(t *testing.T) {
	f := newAgentFixture(t)
	ctx := context.Background()
	op := f.as("operator")

	token := "s.thisIsASecretVaultToken1234567890"
	// 3-byte runes so a naive byte-1000 cut lands mid-character.
	filler := strings.Repeat("世", 400)
	fv := fakeVaultKVDenied(t, token, filler)
	f.setVaultSettings(t, `{"address":"`+fv.URL+`","authMethod":"token","token":"`+token+`"}`)

	targetID := f.realServerTarget(t, "vault", nil)
	certID, v1 := f.currentCert(t, "web")
	res, err := f.srv.CreateServerGrant(op, gen.CreateServerGrantRequestObject{OrgId: f.org, Id: targetID,
		Body: &gen.ServerGrantInput{CertificateId: certID}})
	if err != nil {
		t.Fatal(err)
	}
	g := res.(gen.CreateServerGrant201JSONResponse)

	if err := f.srv.d.Dispatcher.Deploy(ctx, g.Id, v1); err == nil {
		t.Fatal("Deploy returned no error")
	}

	status, vid, lastError := f.serverDeployment(t, g.Id)
	if status != "failed" {
		t.Fatalf("status = %s, want failed", status)
	}
	if vid == nil || *vid != v1 {
		t.Fatalf("version_id = %v, want %s", vid, v1)
	}
	if len(lastError) > 1000 {
		t.Fatalf("last_error length = %d, want <= 1000", len(lastError))
	}
	if !utf8.ValidString(lastError) {
		t.Fatalf("last_error is not valid UTF-8 (truncated mid-rune): %q", lastError)
	}
	if strings.Contains(lastError, token) {
		t.Fatalf("last_error leaks the Vault token: %q", lastError)
	}
	if !strings.Contains(lastError, "permission denied") {
		t.Fatalf("last_error lost the underlying error text: %q", lastError)
	}
}

// TestServerGrantExtraCertRedeployed covers final review finding 5 (first
// half): OnVersion also enqueues live server grants whose layout's
// extra_cert_ids contains the certificate that just got a new version —
// the grant's own certificate did not change, so it redeploys onto its
// own current version, not the extra certificate's new one.
func TestServerGrantExtraCertRedeployed(t *testing.T) {
	f := newAgentFixture(t)
	ctx := context.Background()
	op := f.as("operator")

	extraCertID, _ := f.currentCert(t, "extra")
	certID, v1 := f.currentCert(t, "main")

	files, err := json.Marshal([]delivery.OutputFile{{Path: "/etc/ssl/main.pem", Format: "pem", Parts: []string{"fullchain"}, Mode: "0644"}})
	if err != nil {
		t.Fatal(err)
	}
	layout, err := f.q.CreateLayout(ctx, sqlcgen.CreateLayoutParams{OrgID: f.org, Name: "extra-layout", Files: files, ExtraCertIds: []uuid.UUID{extraCertID}})
	if err != nil {
		t.Fatal(err)
	}

	targetID, _ := f.serverTarget(t, "vault-extra", nil)
	res, err := f.srv.CreateServerGrant(op, gen.CreateServerGrantRequestObject{OrgId: f.org, Id: targetID,
		Body: &gen.ServerGrantInput{CertificateId: certID, LayoutId: &layout.ID}})
	if err != nil {
		t.Fatal(err)
	}
	g := res.(gen.CreateServerGrant201JSONResponse)
	if f.deployJobs.count(g.Id, v1) != 1 {
		t.Fatalf("deploy jobs at create = %d, want 1", f.deployJobs.count(g.Id, v1))
	}

	extraV2 := f.secondVersion(t, extraCertID, "e2")
	f.srv.d.Dispatcher.OnVersion(ctx, extraCertID, extraV2)

	// The grant's own certificate's current version (v1, unchanged) is
	// what gets redeployed, not the extra certificate's new version.
	if f.deployJobs.count(g.Id, v1) != 2 {
		t.Fatalf("deploy jobs for the grant's own version after the extra cert's new version = %d, want 2", f.deployJobs.count(g.Id, v1))
	}
	if status, vid, _ := f.serverDeployment(t, g.Id); status != "pending" || vid == nil || *vid != v1 {
		t.Fatalf("deployment after extra-cert OnVersion = %s %v, want pending %s", status, vid, v1)
	}
}

// TestServerGrantRedeploysOnCertificateRename covers final review finding
// 5 (second half): a certificate rename re-enqueues its own live server
// grants (Dispatcher.ResyncCertificateRename, composed into serve.go's
// RenameHook alongside agents.Service.ResyncCertificateRename) — a
// vault-kv target's default path embeds the certificate's own name
// ({name}), so the grant must redeploy to write its material at the new
// path even though the version itself did not change.
func TestServerGrantRedeploysOnCertificateRename(t *testing.T) {
	f := newAgentFixture(t)
	op := f.as("operator")

	targetID, _ := f.serverTarget(t, "vault-rename", nil)
	certID, v1 := f.currentCert(t, "rename-me")
	res, err := f.srv.CreateServerGrant(op, gen.CreateServerGrantRequestObject{OrgId: f.org, Id: targetID,
		Body: &gen.ServerGrantInput{CertificateId: certID}})
	if err != nil {
		t.Fatal(err)
	}
	g := res.(gen.CreateServerGrant201JSONResponse)
	if f.deployJobs.count(g.Id, v1) != 1 {
		t.Fatalf("deploy jobs at create = %d, want 1", f.deployJobs.count(g.Id, v1))
	}

	if _, err := f.srv.UpdateCertificate(op, gen.UpdateCertificateRequestObject{OrgId: f.org, Id: certID,
		Body: &gen.CertificateInput{Name: "renamed-now", CommonName: "rename-me.example.test"}}); err != nil {
		t.Fatal(err)
	}

	if f.deployJobs.count(g.Id, v1) != 2 {
		t.Fatalf("deploy jobs after rename = %d, want 2", f.deployJobs.count(g.Id, v1))
	}
	if status, vid, _ := f.serverDeployment(t, g.Id); status != "pending" || vid == nil || *vid != v1 {
		t.Fatalf("deployment after rename = %s %v, want pending %s", status, vid, v1)
	}
}

// TestServerGrantUploadVersionKeylessGate422 covers final review finding 3
// (first half): LiveGrantsNeedKeyTx (UploadVersion's own keyless-upload
// gate, R10) now sees live server grants too, not only agent grants — a
// server grant on an includeKey:true target needs a key exactly like a
// Traefik agent target already does, so uploading a keyless version onto
// a certificate a live server grant depends on is refused (409, the same
// ConflictError this hook has always returned for an agent grant), not
// silently accepted and left for the next deploy to fail with no key to
// render.
func TestServerGrantUploadVersionKeylessGate422(t *testing.T) {
	f := newAgentFixture(t)
	op := f.as("operator")
	admin := f.as("admin")

	targetID, _ := f.serverTarget(t, "vault-upload-gate", map[string]interface{}{"includeKey": true})

	// An uploaded (unmanaged) certificate with a key, so UploadCertificateVersion applies to it.
	leaf1DER, _, key1PKCS8 := realCert(t, "server-grant-upload-gate.example.test", 9701)
	body1 := pemCert(leaf1DER)
	keyBody1 := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key1PKCS8}))
	ures, err := f.srv.UploadCertificate(op, gen.UploadCertificateRequestObject{OrgId: f.org,
		Body: &gen.CertificateUpload{Name: "server-grant-upload-gate", CertificatePem: &body1, PrivateKeyPem: &keyBody1}})
	if err != nil {
		t.Fatal(err)
	}
	certID := ures.(gen.UploadCertificate201JSONResponse).Id

	_, err = f.srv.CreateServerGrant(admin, gen.CreateServerGrantRequestObject{OrgId: f.org, Id: targetID,
		Body: &gen.ServerGrantInput{CertificateId: certID}})
	if err != nil {
		t.Fatal(err)
	}

	leaf2DER, _, _ := realCert(t, "server-grant-upload-gate.example.test", 9702)
	body2 := pemCert(leaf2DER)
	_, err = f.srv.UploadCertificateVersion(op, gen.UploadCertificateVersionRequestObject{OrgId: f.org, Id: certID,
		Body: &gen.CertificateVersionUpload{CertificatePem: &body2}})
	wantStatus(t, err, 409)
}

// TestUpdateDeployTargetIncludeKeyNeedsLiveGrantKeys covers final review
// finding 3 (second half): UpdateDeployTarget turning includeKey on is
// refused (422) when a live server grant on this target has a certificate
// with no stored key — the same has-key rule createServerGrant already
// runs, now also enforced at the target level so a target can never end
// up needing a key none of its grants can supply.
func TestUpdateDeployTargetIncludeKeyNeedsLiveGrantKeys(t *testing.T) {
	f := newAgentFixture(t)
	op := f.as("operator")
	admin := f.as("admin")

	targetID, _ := f.serverTarget(t, "vault-target-gate", nil)
	leafDER, _, _ := realCert(t, "server-target-gate-keyless.example.test", 9702)
	body := pemCert(leafDER)
	ures, err := f.srv.UploadCertificate(op, gen.UploadCertificateRequestObject{OrgId: f.org,
		Body: &gen.CertificateUpload{Name: "server-target-gate-keyless", CertificatePem: &body}})
	if err != nil {
		t.Fatal(err)
	}
	keylessCertID := ures.(gen.UploadCertificate201JSONResponse).Id
	if _, err := f.srv.CreateServerGrant(op, gen.CreateServerGrantRequestObject{OrgId: f.org, Id: targetID,
		Body: &gen.ServerGrantInput{CertificateId: keylessCertID}}); err != nil {
		t.Fatal(err)
	}

	_, err = f.srv.UpdateDeployTarget(admin, gen.UpdateDeployTargetRequestObject{OrgId: f.org, Id: targetID,
		Body: &gen.DeployTargetInput{Name: "vault-target-gate", Type: gen.DeployTargetType("vault-kv"), Config: map[string]interface{}{"includeKey": true}}})
	wantStatus(t, err, 422)
}

// TestUpdateDeployTargetRedeploysServerGrants: editing a server deploy
// target's config enqueues a redeploy of every live server grant on it, in
// the same transaction as the target write (UpdateLayout's convention).
func TestUpdateDeployTargetRedeploysServerGrants(t *testing.T) {
	f := newAgentFixture(t)
	ctx := context.Background()
	op := f.as("operator")
	targetID, fake := f.serverTarget(t, "vault-redeploy", nil)
	certID, v1 := f.currentCert(t, "web")

	res, err := f.srv.CreateServerGrant(op, gen.CreateServerGrantRequestObject{OrgId: f.org, Id: targetID,
		Body: &gen.ServerGrantInput{CertificateId: certID}})
	if err != nil {
		t.Fatal(err)
	}
	g := res.(gen.CreateServerGrant201JSONResponse)
	if err := f.srv.d.Dispatcher.Deploy(ctx, g.Id, v1); err != nil {
		t.Fatal(err)
	}
	if status, _, _ := f.serverDeployment(t, g.Id); status != "deployed" {
		t.Fatalf("deployment before the target update = %s, want deployed", status)
	}

	if _, err := f.srv.UpdateDeployTarget(op, gen.UpdateDeployTargetRequestObject{OrgId: f.org, Id: targetID,
		Body: &gen.DeployTargetInput{Name: "vault-redeploy", Type: gen.DeployTargetType("vault-kv"), Config: map[string]interface{}{"mount": "other"}}}); err != nil {
		t.Fatal(err)
	}
	if status, vid, _ := f.serverDeployment(t, g.Id); status != "pending" || vid == nil || *vid != v1 {
		t.Fatalf("deployment after a target update = %s %v, want pending %s", status, vid, v1)
	}
	if err := f.srv.d.Dispatcher.Deploy(ctx, g.Id, v1); err != nil {
		t.Fatal(err)
	}
	if fake.count() != 2 {
		t.Fatalf("fake KV writes after the target update's redeploy = %d, want 2", fake.count())
	}
}

// TestServerGrantDependentsListed covers final review finding 2:
// LayoutDependents/DeployTargetDependents used to INNER JOIN clients,
// which excludes a server grant (client_id IS NULL) entirely — deleting a
// layout or target used only by a server grant silently succeeded (the
// 409's own len(deps)>0 check saw nothing) instead of naming the
// still-live grant. Both now LEFT JOIN clients and name the deploy target
// in place of a client for a server grant's row.
func TestServerGrantDependentsListed(t *testing.T) {
	f := newAgentFixture(t)
	op := f.as("operator")
	targetID, _ := f.serverTarget(t, "vault-dep", nil)
	certID, _ := f.currentCert(t, "web-dep")
	layoutID := f.layout(t, "dep-layout", "/etc/ssl/dep.pem")

	if _, err := f.srv.CreateServerGrant(op, gen.CreateServerGrantRequestObject{OrgId: f.org, Id: targetID,
		Body: &gen.ServerGrantInput{CertificateId: certID, LayoutId: &layoutID}}); err != nil {
		t.Fatal(err)
	}

	_, err := f.srv.DeleteLayout(op, gen.DeleteLayoutRequestObject{OrgId: f.org, Id: layoutID})
	wantStatus(t, err, 409)
	var he *HTTPError
	if !errors.As(err, &he) || !strings.Contains(he.Detail, "vault-dep/web-dep") {
		t.Fatalf("DeleteLayout 409 = %v, want it to name the target/certificate (vault-dep/web-dep)", err)
	}

	_, err = f.srv.DeleteDeployTarget(op, gen.DeleteDeployTargetRequestObject{OrgId: f.org, Id: targetID})
	wantStatus(t, err, 409)
	if !errors.As(err, &he) || !strings.Contains(he.Detail, "vault-dep/web-dep") {
		t.Fatalf("DeleteDeployTarget 409 = %v, want it to name the target/certificate (vault-dep/web-dep)", err)
	}
}

// TestGrantRunsOnRules covers the generalized runsOn gate on both grant
// paths (Shared contracts Grants row), using a targetstest.Secret
// registered Either so the same type can be created both ways: a
// client-less (server) grant refuses an agent-run target, a client grant
// refuses a server-run target, and a client-less grant onto a NeedsKey
// target still needs keys:export — generalized beyond vault-kv's own
// includeKey field via s.d.Targets.NeedsKey.
func TestGrantRunsOnRules(t *testing.T) {
	f := newAgentFixture(t)
	f.registerTestSecret("test-secret", targets.Either, targets.Optional)
	op := f.as("operator")

	serverT, err := createTestSecret(t, f, "srv", ptr(gen.RunsOn("server")), map[string]interface{}{"url": "https://example.test", "token": "t1"})
	if err != nil {
		t.Fatal(err)
	}
	agentT, err := createTestSecret(t, f, "agt", ptr(gen.RunsOn("agent")), map[string]interface{}{"url": "https://example.test", "token": "t1"})
	if err != nil {
		t.Fatal(err)
	}
	keyT, err := createTestSecret(t, f, "srv-key", ptr(gen.RunsOn("server")),
		map[string]interface{}{"url": "https://example.test", "token": "t1", "includeKey": true})
	if err != nil {
		t.Fatal(err)
	}

	certID, _ := f.currentCert(t, "web-runson")

	// A client-less grant onto an agent-run target: 422.
	_, err = f.srv.CreateServerGrant(op, gen.CreateServerGrantRequestObject{OrgId: f.org, Id: agentT.Id,
		Body: &gen.ServerGrantInput{CertificateId: certID}})
	wantStatus(t, err, 422)
	if !strings.Contains(err.Error(), "runs on agents") {
		t.Fatalf("error = %v, want mention of runs on agents", err)
	}

	// A client grant onto a server-run target: 422.
	client := f.activeClient(t, "runson-client")
	_, err = f.srv.CreateGrant(op, gen.CreateGrantRequestObject{OrgId: f.org, Id: client.ID,
		Body: &gen.GrantInput{CertificateId: certID, Delivery: "pull", DeployTargetId: &serverT.Id}})
	wantStatus(t, err, 422)

	// A client-less grant onto a NeedsKey target (includeKey, via
	// s.d.Targets.NeedsKey rather than a vault-kv-specific field): 403
	// without keys:export, 201 with it.
	_, err = f.srv.CreateServerGrant(op, gen.CreateServerGrantRequestObject{OrgId: f.org, Id: keyT.Id,
		Body: &gen.ServerGrantInput{CertificateId: certID}})
	wantStatus(t, err, 403)
	if _, err := f.srv.CreateServerGrant(f.as("admin"), gen.CreateServerGrantRequestObject{OrgId: f.org, Id: keyT.Id,
		Body: &gen.ServerGrantInput{CertificateId: certID}}); err != nil {
		t.Fatalf("admin create server grant on keyed target: %v", err)
	}
}

// TestServerGrantLayoutKeyCollision422 covers B8: a layout whose files land
// two on one vault-kv document field is refused on grant create and update.
func TestServerGrantLayoutKeyCollision422(t *testing.T) {
	f := newAgentFixture(t)
	op := f.as("operator")
	targetID, _ := f.serverTarget(t, "vault-collide", map[string]interface{}{"keys": map[string]interface{}{"cert": "b.pem"}})
	certID, _ := f.currentCert(t, "collide")
	files, _ := json.Marshal([]delivery.OutputFile{{Path: "/a/cert.pem", Format: "pem", Parts: []string{"leaf"}, Mode: "0644"}, {Path: "/c/b.pem", Format: "pem", Parts: []string{"chain"}, Mode: "0644"}})
	l, err := f.q.CreateLayout(context.Background(), sqlcgen.CreateLayoutParams{OrgID: f.org, Name: "collide", Files: files, ExtraCertIds: []uuid.UUID{}})
	if err != nil {
		t.Fatal(err)
	}
	_, err = f.srv.CreateServerGrant(op, gen.CreateServerGrantRequestObject{OrgId: f.org, Id: targetID,
		Body: &gen.ServerGrantInput{CertificateId: certID, LayoutId: &l.ID}})
	wantStatus(t, err, 422)

	res, err := f.srv.CreateServerGrant(op, gen.CreateServerGrantRequestObject{OrgId: f.org, Id: targetID,
		Body: &gen.ServerGrantInput{CertificateId: certID}})
	if err != nil {
		t.Fatal(err)
	}
	_, err = f.srv.UpdateGrant(op, gen.UpdateGrantRequestObject{OrgId: f.org, Id: res.(gen.CreateServerGrant201JSONResponse).Id,
		Body: &gen.GrantUpdate{LayoutId: &l.ID}})
	wantStatus(t, err, 422)
}

// TestServerGrantRejectsTargetOptions: a server grant's target (vault-kv)
// has no grant options, so PATCH with targetOptions is a 422, not a
// silent drop. (ServerGrantInput has no targetOptions field to reject.)
func TestServerGrantRejectsTargetOptions(t *testing.T) {
	f := newAgentFixture(t)
	op := f.as("operator")
	targetID, _ := f.serverTarget(t, "vault", nil)
	certID, _ := f.currentCert(t, "web")
	res, err := f.srv.CreateServerGrant(op, gen.CreateServerGrantRequestObject{OrgId: f.org, Id: targetID,
		Body: &gen.ServerGrantInput{CertificateId: certID}})
	if err != nil {
		t.Fatal(err)
	}
	g := res.(gen.CreateServerGrant201JSONResponse)
	_, err = f.srv.UpdateGrant(op, gen.UpdateGrantRequestObject{OrgId: f.org, Id: g.Id, Body: &gen.GrantUpdate{
		Delivery: push(), Steps: []gen.GrantStep{}, TargetOptions: map[string]interface{}{"defaultCert": true}}})
	wantStatus(t, err, 422)
	if _, err := f.srv.UpdateGrant(op, gen.UpdateGrantRequestObject{OrgId: f.org, Id: g.Id, Body: &gen.GrantUpdate{
		Delivery: push(), Steps: []gen.GrantStep{}, TargetOptions: map[string]interface{}{}}}); err != nil {
		t.Fatal(err)
	}
}

// monitorForGrant reads the grant-owned monitor row, if any.
func (f *agentFixture) monitorForGrant(t *testing.T, grantID uuid.UUID) (id uuid.UUID, host, state string, certID *uuid.UUID, ok bool) {
	t.Helper()
	err := f.pool.QueryRow(context.Background(),
		`SELECT id, host, state, expected_cert_id FROM external_monitors WHERE grant_id = $1`, grantID).Scan(&id, &host, &state, &certID)
	if errors.Is(err, pgx.ErrNoRows) {
		return uuid.Nil, "", "", nil, false
	}
	if err != nil {
		t.Fatal(err)
	}
	return id, host, state, certID, true
}

func TestServerGrantVerifyLifecycle(t *testing.T) {
	f := newAgentFixture(t)
	ctx := context.Background()
	op := f.as("operator")
	targetID, _ := f.serverTarget(t, "vault", nil)
	certID, _ := f.currentCert(t, "web")
	yes := true

	res, err := f.srv.CreateServerGrant(op, gen.CreateServerGrantRequestObject{OrgId: f.org, Id: targetID,
		Body: &gen.ServerGrantInput{CertificateId: certID, AutoRemediate: &yes, Verify: &gen.GrantVerify{Host: "old.example.test", Port: 8443}}})
	if err != nil {
		t.Fatal(err)
	}
	g := res.(gen.CreateServerGrant201JSONResponse)
	if !g.AutoRemediate || g.Verify == nil || g.Verify.Host != "old.example.test" || g.Verify.Port != 8443 || g.MonitorId == nil {
		t.Fatalf("created grant = %+v", g)
	}
	mid, host, _, exp, ok := f.monitorForGrant(t, g.Id)
	if !ok || host != "old.example.test" || exp == nil || *exp != certID || mid != *g.MonitorId {
		t.Fatalf("monitor row = %v %s %v %v", mid, host, exp, ok)
	}
	if d := f.lastAuditDetails(t, "grant.create", g.Id.String()); !strings.Contains(d, `"autoRemediate"`) || !strings.Contains(d, `"verify"`) {
		t.Fatalf("audit details: %s", d)
	}

	// The grant-owned monitor cannot be edited as a monitor, but can be deleted.
	_, err = f.srv.UpdateMonitor(op, gen.UpdateMonitorRequestObject{OrgId: f.org, Id: mid, Body: monitorInput("x", "other.example.test")})
	wantStatus(t, err, 409)

	// Same endpoint: state survives; new host: state resets to unknown.
	if _, err := f.pool.Exec(ctx, `UPDATE external_monitors SET state = 'ok' WHERE id = $1`, mid); err != nil {
		t.Fatal(err)
	}
	upd := func(v *gen.GrantVerify, auto bool) gen.Grant {
		t.Helper()
		r, err := f.srv.UpdateGrant(op, gen.UpdateGrantRequestObject{OrgId: f.org, Id: g.Id,
			Body: &gen.GrantUpdate{Delivery: gen.GrantDelivery("push"), AutoRemediate: auto, Verify: v}})
		if err != nil {
			t.Fatal(err)
		}
		return gen.Grant(r.(gen.UpdateGrant200JSONResponse))
	}
	upd(&gen.GrantVerify{Host: "old.example.test", Port: 8443}, false)
	if _, _, state, _, _ := f.monitorForGrant(t, g.Id); state != "ok" {
		t.Fatalf("state after unchanged verify = %s, want ok", state)
	}
	u := upd(&gen.GrantVerify{Host: "new.example.test", Port: 8443}, true)
	if !u.AutoRemediate || u.Verify == nil || u.Verify.Host != "new.example.test" {
		t.Fatalf("updated grant = %+v", u)
	}
	if id2, host, state, _, _ := f.monitorForGrant(t, g.Id); id2 != mid || host != "new.example.test" || state != "unknown" {
		t.Fatalf("monitor after host change = %v %s %s", id2, host, state)
	}

	// Null removes the monitor; setting it again creates a new one.
	if u = upd(nil, true); u.Verify != nil || u.MonitorId != nil {
		t.Fatalf("grant after verify removed = %+v", u)
	}
	if _, _, _, _, ok := f.monitorForGrant(t, g.Id); ok {
		t.Fatal("monitor still exists after verify removed")
	}
	upd(&gen.GrantVerify{Host: "new.example.test", Port: 443}, true)
	if _, _, _, _, ok := f.monitorForGrant(t, g.Id); !ok {
		t.Fatal("monitor not recreated")
	}

	// Deleting the grant cascades to its monitor.
	if _, err := f.srv.DeleteGrant(op, gen.DeleteGrantRequestObject{OrgId: f.org, Id: g.Id, Params: gen.DeleteGrantParams{}}); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := f.pool.QueryRow(ctx, `SELECT count(*) FROM external_monitors WHERE org_id = $1`, f.org).Scan(&n); err != nil || n != 0 {
		t.Fatalf("monitors after grant delete = %d err %v", n, err)
	}
}

func TestServerGrantVerifyDeleteMonitorAllowed(t *testing.T) {
	f := newAgentFixture(t)
	op := f.as("operator")
	targetID, _ := f.serverTarget(t, "vault", nil)
	certID, _ := f.currentCert(t, "web")
	res, err := f.srv.CreateServerGrant(op, gen.CreateServerGrantRequestObject{OrgId: f.org, Id: targetID,
		Body: &gen.ServerGrantInput{CertificateId: certID, Verify: &gen.GrantVerify{Host: "a.example.test", Port: 443}}})
	if err != nil {
		t.Fatal(err)
	}
	g := res.(gen.CreateServerGrant201JSONResponse)
	if _, err := f.srv.DeleteMonitor(op, gen.DeleteMonitorRequestObject{OrgId: f.org, Id: *g.MonitorId}); err != nil {
		t.Fatal(err)
	}
	got, err := f.srv.serverGrantByID(context.Background(), f.org, g.Id)
	if err != nil || got.Verify != nil || got.MonitorId != nil {
		t.Fatalf("grant after monitor delete = %+v err %v", got, err)
	}
}

func TestClientGrantVerifyRejected(t *testing.T) {
	f := newAgentFixture(t)
	op := f.as("operator")
	c := f.activeClient(t, "web-1")
	certID, _ := f.currentCert(t, "web")
	layout := f.layout(t, "pem", "/etc/ssl/web.pem")
	res, err := f.srv.CreateGrant(op, gen.CreateGrantRequestObject{OrgId: f.org, Id: c.ID, Body: &gen.GrantInput{CertificateId: certID, Delivery: push(), LayoutId: &layout}})
	if err != nil {
		t.Fatal(err)
	}
	g := res.(gen.CreateGrant201JSONResponse)
	_, err = f.srv.UpdateGrant(op, gen.UpdateGrantRequestObject{OrgId: f.org, Id: g.Id,
		Body: &gen.GrantUpdate{Delivery: push(), LayoutId: &layout, Verify: &gen.GrantVerify{Host: "a.example.test", Port: 443}}})
	wantStatus(t, err, 422)
}

func TestServerGrantVerifyOverCapAndInvalid(t *testing.T) {
	f := newAgentFixture(t)
	op := f.as("operator")
	targetID, _ := f.serverTarget(t, "vault", nil)
	certID, _ := f.currentCert(t, "web")

	_, err := f.srv.CreateServerGrant(op, gen.CreateServerGrantRequestObject{OrgId: f.org, Id: targetID,
		Body: &gen.ServerGrantInput{CertificateId: certID, Verify: &gen.GrantVerify{Host: "a.example.test", Port: 70000}}})
	wantStatus(t, err, 422)

	if _, err := f.pool.Exec(context.Background(),
		`INSERT INTO external_monitors (org_id, name, host, port, interval_seconds) SELECT $1, 'm' || g, 'h.example.test', 443, 3600 FROM generate_series(1, 500) g`, f.org); err != nil {
		t.Fatal(err)
	}
	_, err = f.srv.CreateServerGrant(op, gen.CreateServerGrantRequestObject{OrgId: f.org, Id: targetID,
		Body: &gen.ServerGrantInput{CertificateId: certID, Verify: &gen.GrantVerify{Host: "a.example.test", Port: 443}}})
	wantStatus(t, err, 422)
	var n int
	if err := f.pool.QueryRow(context.Background(), `SELECT count(*) FROM client_cert_grants WHERE client_id IS NULL`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("grants after over-cap create = %d err %v (tx must roll back)", n, err)
	}
}

// TestServerGrantUnchangedVerifyNeedsNoAlertsWrite: alerts:write guards
// adding, moving or removing the grant's monitor, not every edit of a grant
// that happens to have one — a clients:write caller can still change its
// layout when the endpoint stays the same, and is refused when it moves.
func TestServerGrantUnchangedVerifyNeedsNoAlertsWrite(t *testing.T) {
	f := newAgentFixture(t)
	op := f.as("operator")
	targetID, _ := f.serverTarget(t, "vault", nil)
	certID, _ := f.currentCert(t, "web")
	res, err := f.srv.CreateServerGrant(op, gen.CreateServerGrantRequestObject{OrgId: f.org, Id: targetID,
		Body: &gen.ServerGrantInput{CertificateId: certID, Verify: &gen.GrantVerify{Host: "kvm.example.test", Port: 443}}})
	if err != nil {
		t.Fatal(err)
	}
	g := res.(gen.CreateServerGrant201JSONResponse)

	clientsOnly := authn.WithPrincipal(context.Background(), authn.Principal{
		Kind: authn.KindAPIKey, UserID: uuid.New(), OrgIDs: []uuid.UUID{f.org},
		Bindings: []authn.Binding{{Role: authz.RoleAdmin}},
		APIKey:   &authn.APIKeyInfo{ID: uuid.New(), Scopes: []string{"clients:write"}, OrgID: &f.org},
	})
	same := &gen.GrantVerify{Host: "kvm.example.test", Port: 443}
	if _, err := f.srv.UpdateGrant(clientsOnly, gen.UpdateGrantRequestObject{OrgId: f.org, Id: g.Id,
		Body: &gen.GrantUpdate{Delivery: gen.GrantDelivery("push"), Verify: same}}); err != nil {
		t.Fatalf("unchanged verify with clients:write only: %v", err)
	}
	_, err = f.srv.UpdateGrant(clientsOnly, gen.UpdateGrantRequestObject{OrgId: f.org, Id: g.Id,
		Body: &gen.GrantUpdate{Delivery: gen.GrantDelivery("push"), Verify: &gen.GrantVerify{Host: "kvm.example.test", Port: 8443}}})
	wantStatus(t, err, 403)
	_, err = f.srv.UpdateGrant(clientsOnly, gen.UpdateGrantRequestObject{OrgId: f.org, Id: g.Id,
		Body: &gen.GrantUpdate{Delivery: gen.GrantDelivery("push"), Verify: nil}})
	wantStatus(t, err, 403)
}

// TestServerGrantVerifyInterval: the interval round-trips on create and
// read-back, an interval-only change keeps monitor state, and it needs
// alerts:write.
func TestServerGrantVerifyInterval(t *testing.T) {
	f := newAgentFixture(t)
	op := f.as("operator")
	ctx := context.Background()
	targetID, _ := f.serverTarget(t, "vault", nil)
	certID, _ := f.currentCert(t, "web")
	iv := 900
	res, err := f.srv.CreateServerGrant(op, gen.CreateServerGrantRequestObject{OrgId: f.org, Id: targetID,
		Body: &gen.ServerGrantInput{CertificateId: certID, Verify: &gen.GrantVerify{Host: "kvm.example.test", Port: 443, IntervalSeconds: &iv}}})
	if err != nil {
		t.Fatal(err)
	}
	g := res.(gen.CreateServerGrant201JSONResponse)
	if g.Verify == nil || g.Verify.IntervalSeconds == nil || *g.Verify.IntervalSeconds != 900 {
		t.Fatalf("create verify = %+v", g.Verify)
	}
	if _, err := f.pool.Exec(ctx, `UPDATE external_monitors SET state = 'ok' WHERE grant_id = $1`, g.Id); err != nil {
		t.Fatal(err)
	}
	clientsOnly := authn.WithPrincipal(context.Background(), authn.Principal{
		Kind: authn.KindAPIKey, UserID: uuid.New(), OrgIDs: []uuid.UUID{f.org},
		Bindings: []authn.Binding{{Role: authz.RoleAdmin}},
		APIKey:   &authn.APIKeyInfo{ID: uuid.New(), Scopes: []string{"clients:write"}, OrgID: &f.org},
	})
	iv2 := 1800
	body := &gen.GrantUpdate{Delivery: gen.GrantDelivery("push"), Verify: &gen.GrantVerify{Host: "kvm.example.test", Port: 443, IntervalSeconds: &iv2}}
	_, err = f.srv.UpdateGrant(clientsOnly, gen.UpdateGrantRequestObject{OrgId: f.org, Id: g.Id, Body: body})
	wantStatus(t, err, 403)
	// omitted interval keeps the current one without alerts:write
	if _, err := f.srv.UpdateGrant(clientsOnly, gen.UpdateGrantRequestObject{OrgId: f.org, Id: g.Id,
		Body: &gen.GrantUpdate{Delivery: gen.GrantDelivery("push"), Verify: &gen.GrantVerify{Host: "kvm.example.test", Port: 443}}}); err != nil {
		t.Fatalf("omitted interval: %v", err)
	}
	if _, err := f.srv.UpdateGrant(op, gen.UpdateGrantRequestObject{OrgId: f.org, Id: g.Id, Body: body}); err != nil {
		t.Fatal(err)
	}
	var got int
	var state string
	if err := f.pool.QueryRow(ctx, `SELECT interval_seconds, state FROM external_monitors WHERE grant_id = $1`, g.Id).Scan(&got, &state); err != nil {
		t.Fatal(err)
	}
	if got != 1800 || state != "ok" {
		t.Fatalf("interval = %d state = %q; want 1800, ok", got, state)
	}
	// default on create
	certID2, _ := f.currentCert(t, "web2")
	res, err = f.srv.CreateServerGrant(op, gen.CreateServerGrantRequestObject{OrgId: f.org, Id: targetID,
		Body: &gen.ServerGrantInput{CertificateId: certID2, Verify: &gen.GrantVerify{Host: "b.example.test", Port: 443}}})
	if err != nil {
		t.Fatal(err)
	}
	if v := res.(gen.CreateServerGrant201JSONResponse).Verify; v == nil || v.IntervalSeconds == nil || *v.IntervalSeconds != 3600 {
		t.Fatalf("default verify = %+v", v)
	}
}

// TestServerGrantVerifyPostDeployDelay: default 15, set on create, omitted
// on update keeps it, an update changes it, out of range is 422.
func TestServerGrantVerifyPostDeployDelay(t *testing.T) {
	f := newAgentFixture(t)
	op := f.as("operator")
	targetID, _ := f.serverTarget(t, "vault", nil)
	certID, _ := f.currentCert(t, "web")
	create := func(c uuid.UUID, d *int) gen.CreateServerGrant201JSONResponse {
		t.Helper()
		res, err := f.srv.CreateServerGrant(op, gen.CreateServerGrantRequestObject{OrgId: f.org, Id: targetID,
			Body: &gen.ServerGrantInput{CertificateId: c, Verify: &gen.GrantVerify{Host: "kvm.example.test", Port: 443, PostDeployDelaySeconds: d}}})
		if err != nil {
			t.Fatal(err)
		}
		return res.(gen.CreateServerGrant201JSONResponse)
	}
	delay := func(v *gen.GrantVerify) int {
		t.Helper()
		if v == nil || v.PostDeployDelaySeconds == nil {
			t.Fatalf("verify = %+v", v)
		}
		return *v.PostDeployDelaySeconds
	}
	g := create(certID, nil)
	if got := delay(g.Verify); got != 15 {
		t.Fatalf("default = %d, want 15", got)
	}
	update := func(d *int) (gen.UpdateGrantResponseObject, error) {
		return f.srv.UpdateGrant(op, gen.UpdateGrantRequestObject{OrgId: f.org, Id: g.Id,
			Body: &gen.GrantUpdate{Delivery: gen.GrantDelivery("push"), Verify: &gen.GrantVerify{Host: "kvm.example.test", Port: 443, PostDeployDelaySeconds: d}}})
	}
	d60 := 60
	if _, err := update(&d60); err != nil {
		t.Fatal(err)
	}
	if _, err := update(nil); err != nil {
		t.Fatal(err)
	}
	var got int
	if err := f.pool.QueryRow(context.Background(), `SELECT post_deploy_delay_seconds FROM external_monitors WHERE grant_id = $1`, g.Id).Scan(&got); err != nil || got != 60 {
		t.Fatalf("delay = %d (%v), want 60 kept on omit", got, err)
	}
	bad := 601
	_, err := update(&bad)
	wantStatus(t, err, 422)
	certID2, _ := f.currentCert(t, "web2")
	if got := delay(create(certID2, new(int)).Verify); got != 0 {
		t.Fatalf("explicit 0 = %d", got)
	}
}

func TestServerGrantStepsCannotCrossOrgs(t *testing.T) {
	f := newAgentFixture(t)
	op := f.as("operator")
	ctx := context.Background()
	q := sqlcgen.New(f.pool)
	other := dbtest.Org(t, f.pool)
	oa, err := q.CreateAction(ctx, sqlcgen.CreateActionParams{OrgID: other, Name: "w", Kind: "wait",
		Phase: "post_deploy", Config: []byte(`{"seconds":1}`), TimeoutSeconds: 60})
	if err != nil {
		t.Fatal(err)
	}
	og, err := q.CreateActionGroup(ctx, sqlcgen.CreateActionGroupParams{OrgID: other, Name: "g", ActionIds: []uuid.UUID{oa.ID}})
	if err != nil {
		t.Fatal(err)
	}
	targetID, _ := f.serverTarget(t, "vault-x", nil)
	certID, _ := f.currentCert(t, "web-x")
	for _, steps := range [][]gen.GrantStep{stepsOf(oa.ID), {groupStep(og.ID)}} {
		_, err := f.srv.CreateServerGrant(op, gen.CreateServerGrantRequestObject{OrgId: f.org, Id: targetID,
			Body: &gen.ServerGrantInput{CertificateId: certID, Steps: &steps}})
		wantStatus(t, err, 422)
		if got := problemTitle(err); got != "Invalid steps[0]" {
			t.Fatalf("title %q", got)
		}
	}
}

// TestGetCertificateGrantCount covers the detail response's grantCount: it
// counts live agent and server grants alike, as the list does.
func TestGetCertificateGrantCount(t *testing.T) {
	f := newAgentFixture(t)
	op := f.as("operator")
	targetID, _ := f.serverTarget(t, "vault", nil)
	certID, _ := f.currentCert(t, "web")
	count := func() int {
		t.Helper()
		res, err := f.srv.GetCertificate(op, gen.GetCertificateRequestObject{OrgId: f.org, Id: certID})
		if err != nil {
			t.Fatal(err)
		}
		n := res.(gen.GetCertificate200JSONResponse).GrantCount
		if n == nil {
			t.Fatal("grantCount missing")
		}
		return *n
	}
	if n := count(); n != 0 {
		t.Fatalf("grantCount with no grants = %d, want 0", n)
	}
	c := f.activeClient(t, "web-1")
	layout := f.layout(t, "pem", "/etc/ssl/web.pem")
	if _, err := f.srv.CreateGrant(op, gen.CreateGrantRequestObject{OrgId: f.org, Id: c.ID,
		Body: &gen.GrantInput{CertificateId: certID, Delivery: push(), LayoutId: &layout}}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.srv.CreateServerGrant(op, gen.CreateServerGrantRequestObject{OrgId: f.org, Id: targetID,
		Body: &gen.ServerGrantInput{CertificateId: certID}}); err != nil {
		t.Fatal(err)
	}
	if n := count(); n != 2 {
		t.Fatalf("grantCount = %d, want 2", n)
	}
}
