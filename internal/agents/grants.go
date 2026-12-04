package agents

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/riverqueue/river"

	"github.com/metril/certforge/internal/actions"
	"github.com/metril/certforge/internal/agentproto"
	"github.com/metril/certforge/internal/audit"
	"github.com/metril/certforge/internal/db/sqlcgen"
	"github.com/metril/certforge/internal/delivery"
	"github.com/metril/certforge/internal/render"
	"github.com/metril/certforge/internal/targets"
)

// GrantInput is a grant's settable fields.
type GrantInput struct {
	CertID        uuid.UUID
	Delivery      string
	LayoutID      *uuid.UUID
	TargetID      *uuid.UUID
	Steps         []actions.Step
	AutoRemediate bool
	// TargetOptions is the grant's per-type target options (targetOptions);
	// empty or null means none and is stored as {}.
	TargetOptions json.RawMessage
	// RequireKey, when set, is called once the grant is known to hand a
	// private key to the agent (a key-bearing layout or any agent target);
	// its error refuses the write. The API layer wires keys:export here.
	RequireKey func(ctx context.Context) error
}

// RefKind names the delivery object whose change triggers Resync.
type RefKind int

// Resync triggers.
const (
	RefLayout RefKind = iota + 1
	RefTarget
	RefHook
	// RefGroup is an action group edit.
	RefGroup
	// RefCredential is a deploy credential rotation: every live grant whose
	// target uses it is re-rendered (the files and version are unchanged, so
	// an agent reinstalls nothing).
	RefCredential
)

func (in GrantInput) validate() error {
	if in.Delivery != "push" && in.Delivery != "pull" {
		return invalid("delivery", "delivery must be push or pull")
	}
	if in.LayoutID == nil && in.TargetID == nil {
		return invalid("layoutId", "choose a layout, a deploy target, or both")
	}
	if len(in.Steps) > actions.MaxSteps {
		return invalid("steps", "a grant has at most %d steps", actions.MaxSteps)
	}
	for i, st := range in.Steps {
		if (st.Action == nil) == (st.Group == nil) {
			return invalid(fmt.Sprintf("steps[%d]", i), "set exactly one of action or group")
		}
	}
	return nil
}

// targetOptions is TargetOptions as stored: {} when empty or null.
func (in GrantInput) targetOptions() []byte {
	if emptyOptions(in.TargetOptions) {
		return []byte("{}")
	}
	return in.TargetOptions
}

// emptyOptions reports whether raw carries no options: empty, null or {}.
func emptyOptions(raw []byte) bool {
	var m map[string]json.RawMessage
	return json.Unmarshal(raw, &m) != nil || len(m) == 0
}

// stepsJSON is Steps as stored: [] when empty.
func (in GrantInput) stepsJSON() []byte {
	if len(in.Steps) == 0 {
		return []byte("[]")
	}
	b, _ := json.Marshal(in.Steps)
	return b
}

// CheckSteps locks the actions and groups the steps name FOR SHARE (groups
// first, then the actions they and the steps name), expands them in order
// and requires every action to be able to run on mode (Agent or Server).
// Errors name steps[i].
func (s *Service) CheckSteps(ctx context.Context, q *sqlcgen.Queries, orgID uuid.UUID, steps []actions.Step, mode targets.Mode, targetType string) error {
	if len(steps) == 0 {
		return nil
	}
	var groupIDs, actionIDs []uuid.UUID
	for _, st := range steps {
		if st.Group != nil {
			groupIDs = append(groupIDs, *st.Group)
		}
		if st.Action != nil {
			actionIDs = append(actionIDs, *st.Action)
		}
	}
	groups := map[uuid.UUID][]uuid.UUID{}
	if len(groupIDs) > 0 {
		rows, err := q.LockActionGroupsInOrg(ctx, sqlcgen.LockActionGroupsInOrgParams{Ids: uniq(groupIDs), OrgID: orgID})
		if err != nil {
			return err
		}
		for _, g := range rows {
			groups[g.ID] = g.ActionIds
			actionIDs = append(actionIDs, g.ActionIds...)
		}
	}
	refs := map[uuid.UUID]actions.ActionRef{}
	if len(actionIDs) > 0 {
		locked, err := q.LockActionsInOrg(ctx, sqlcgen.LockActionsInOrgParams{Ids: uniq(actionIDs), OrgID: orgID})
		if err != nil {
			return err
		}
		rows, err := q.ActionsByIDs(ctx, locked)
		if err != nil {
			return err
		}
		for _, a := range rows {
			ref := actions.ActionRef{ID: a.ID, Kind: a.Kind, Phase: a.Phase, Optional: a.Optional,
				TimeoutSeconds: int(a.TimeoutSeconds), Config: a.Config}
			if k, ok := actions.Default.Get(a.Kind); ok {
				ref.RunsOn = k.RunsOn()
			}
			refs[a.ID] = ref
		}
	}
	lookup := func(id uuid.UUID) (actions.ActionRef, bool) { r, ok := refs[id]; return r, ok }
	if _, err := actions.Expand(steps, groups, lookup); err != nil {
		var fe *delivery.FieldError
		if errors.As(err, &fe) {
			return invalid(fe.Field, "%s", fe.Msg)
		}
		return err
	}
	for i, st := range steps {
		one, _ := actions.Expand([]actions.Step{st}, groups, lookup)
		if actions.RunsOnMismatch(one, mode) >= 0 {
			if mode == targets.Server {
				return invalid(fmt.Sprintf("steps[%d]", i), "this step runs on an agent, not the server")
			}
			return invalid(fmt.Sprintf("steps[%d]", i), "this step runs on the server, not an agent")
		}
		if j := actions.Compatible(one, targetType); j >= 0 {
			return invalid(fmt.Sprintf("steps[%d]", i), "a %s step does not fit this grant's %s target", one[j].Kind, targetType)
		}
	}
	return nil
}

func (s *Service) checkRefs(ctx context.Context, q *sqlcgen.Queries, orgID uuid.UUID, in GrantInput) error {
	r, err := q.CheckGrantRefs(ctx, sqlcgen.CheckGrantRefsParams{CertID: in.CertID, OrgID: orgID,
		LayoutID: in.LayoutID, TargetID: in.TargetID, ActionIds: []uuid.UUID{}})
	if err != nil {
		return err
	}
	switch {
	case !r.CertOk:
		return invalid("certificateId", "certificate %s is not in this org", in.CertID)
	case !r.LayoutOk:
		return invalid("layoutId", "layout %s is not in this org", *in.LayoutID)
	case !r.TargetOk:
		return invalid("deployTargetId", "deploy target %s is not in this org", *in.TargetID)
	}
	// steps is plain JSON with no FK, so an action or group could otherwise
	// be deleted between this check and the write below. CheckSteps locks
	// the referenced rows FOR SHARE in this transaction (see the package
	// comment for the global lock order: referenced rows, then client, then
	// deployments), so DeleteAction/DeleteActionGroup either serialize with
	// this grant winning (and then see it as a dependent) or win and the
	// lookup here reports the missing row.
	if err := s.CheckSteps(ctx, q, orgID, in.Steps, targets.Agent, ""); err != nil {
		return err
	}
	// output_spec_id and deploy_target_id are real FKs: an insert/update
	// that sets them would otherwise take this lock implicitly, at whatever
	// point the statement runs (in CreateGrant, after the client lock).
	// Locking them explicitly here, before the client, matches a layout or
	// deploy target update, which locks its own row before locking affected
	// clients via Resync; without this a grant write and a layout/target
	// update could deadlock the same way as the hook case above. The lock
	// mode matters too: LockLayoutForGrant/LockTargetForGrant take FOR
	// SHARE, which actually conflicts with an UPDATE's implicit FOR NO KEY
	// UPDATE (FOR KEY SHARE would not: Postgres treats it as compatible
	// with FOR NO KEY UPDATE), so a layout/target PATCH and a grant
	// create/update referencing the same row always serialize instead of
	// each proceeding unaware of the other.
	needsKey := in.TargetID != nil
	if in.LayoutID != nil {
		lo, err := q.LockLayoutForGrant(ctx, sqlcgen.LockLayoutForGrantParams{ID: *in.LayoutID, OrgID: orgID})
		if errors.Is(err, pgx.ErrNoRows) {
			return invalid("layoutId", "layout %s is not in this org", *in.LayoutID)
		} else if err != nil {
			return err
		}
		if !needsKey {
			var files []delivery.OutputFile
			if err := json.Unmarshal(lo.Files, &files); err != nil {
				return err
			}
			needsKey = delivery.NeedsKey(files)
		}
	}
	if in.TargetID != nil {
		t, err := q.LockTargetForGrant(ctx, sqlcgen.LockTargetForGrantParams{ID: *in.TargetID, OrgID: orgID})
		if errors.Is(err, pgx.ErrNoRows) {
			return invalid("deployTargetId", "deploy target %s is not in this org", *in.TargetID)
		} else if err != nil {
			return err
		}
		// A client grant (this package) never targets a server-run type
		// (vault-kv): the mirror of createServerGrant's own "agent target"
		// 422 (Task 11 pre-flight ruling). createServerGrant/updateServerGrant
		// (internal/api/grants.go) are the only path onto a server-run target.
		if t.RunsOn != "agent" {
			return invalid("deployTargetId", "deploy target %s runs on the server, not an agent; grant it from the deploy target instead", *in.TargetID)
		}
	}
	// Locks the certificate FOR KEY SHARE before inserting/updating a row
	// that references it: FOR KEY SHARE conflicts with DeleteCertificate's
	// FOR UPDATE, so the two serialize instead of a delete racing this
	// write (checkRefs's existence check above alone is not enough: the
	// certificate could be deleted between that check and the write).
	// Also serializes against a certificate rename (UpdateCertificate's
	// GetCertificateForUpdate, also FOR UPDATE) and, critically for the
	// needsKey check right after, against issuance.Service.UploadVersion's
	// own FOR UPDATE lock on this same row (fix round 1): FOR KEY SHARE and
	// FOR UPDATE do conflict (unlike FOR KEY SHARE and the plain UPDATE's
	// implicit FOR NO KEY UPDATE that SetCurrentVersion used to rely on),
	// so whichever of a concurrent createGrant/updateGrant and
	// uploadCertificateVersion locks this row first is fully committed (or
	// rolled back) before the other's needsKey/KeylessGrantHook check reads
	// the row — neither can act on a stale view of the other.
	if _, err := q.LockCertificateForGrant(ctx, sqlcgen.LockCertificateForGrantParams{ID: in.CertID, OrgID: orgID}); errors.Is(err, pgx.ErrNoRows) {
		return invalid("certificateId", "certificate %s is not in this org", in.CertID)
	} else if err != nil {
		return err
	}
	// R10: a layout that needs a key, or any deploy target (Traefik always
	// renders fullchain + key), cannot be granted against a certificate
	// whose current version has no stored key (a keyless upload/import).
	// Nothing to check yet (has_version false, C3) is not refused: the
	// grant is created ahead of the certificate's first version the same
	// way it already can be for a brand-new managed certificate.
	if needsKey {
		if in.RequireKey != nil {
			if err := in.RequireKey(ctx); err != nil {
				return err
			}
		}
		st, err := q.CertificateCurrentHasKey(ctx, in.CertID)
		if err != nil {
			return err
		}
		if st.HasVersion && !st.HasKey {
			return invalid("certificateId", "certificate %s has no stored private key; its layout or deploy target needs one", in.CertID)
		}
	}
	return nil
}

// LiveGrantsNeedKeyTx reports whether any live grant of certID — agent-run
// or server-run alike (final review finding 3: a server grant needs a key
// too, whenever its target has includeKey or its layout does) — has a
// layout that needs a key or a deploy target that does (reg.NeedsKey: a
// type's own KeyPolicy, generalizing the old vault-kv/traefik special
// case), using q (tx-scoped when called from a transaction that already
// holds a lock serializing this read against a concurrent
// createGrant/updateGrant — see issuance.Service.KeylessGrantHook, wired to
// this function in cmd/certforge/serve.go — or pool-scoped otherwise). A
// plain function, not a *Service method: issuance.KeylessGrantHook's type
// takes a *sqlcgen.Queries, not an internal/agents.Service (which
// internal/issuance must not import, R7), so this is wired directly
// (through a closure binding reg, since KeylessGrantHook's own signature
// has no room for one).
func LiveGrantsNeedKeyTx(ctx context.Context, q *sqlcgen.Queries, reg *targets.Registry, certID uuid.UUID) (bool, error) {
	ids, err := q.LiveGrantIDsForCertAny(ctx, certID)
	if err != nil || len(ids) == 0 {
		return false, err
	}
	rows, err := q.GrantSources(ctx, ids)
	if err != nil {
		return false, err
	}
	for _, r := range rows {
		if r.TargetType != nil {
			needsKey, err := reg.NeedsKey(*r.TargetType, r.TargetConfig)
			if err != nil {
				return false, err
			}
			if needsKey {
				return true, nil
			}
		}
		if len(r.LayoutFiles) == 0 {
			continue
		}
		var files []delivery.OutputFile
		if err := json.Unmarshal(r.LayoutFiles, &files); err != nil {
			return false, err
		}
		if delivery.NeedsKey(files) {
			return true, nil
		}
	}
	return false, nil
}

// LiveGrantsNeedKey is LiveGrantsNeedKeyTx over the service's own
// connection pool, for a caller outside any transaction.
func (s *Service) LiveGrantsNeedKey(ctx context.Context, certID uuid.UUID) (bool, error) {
	return LiveGrantsNeedKeyTx(ctx, s.Q, s.Reg, certID)
}

// clientOf returns the client id behind a grant row's nullable client_id
// column, or an internal error instead of panicking if it is nil. Every
// caller here is a client-grant-only path (render, checkPaths, the grant
// CRUD methods, OnVersion/SweepDeployments's grouping); client_id became
// nullable in migration 00012 for server grants (Task 11), which the query
// layer keeps out of these paths, so nil is not expected to reach any of
// them — this is a defensive backstop against that invariant breaking,
// not a normal code path.
func clientOf(id *uuid.UUID) (uuid.UUID, error) {
	if id == nil {
		return uuid.Nil, errors.New("agents: grant has no client (a server grant reached a client-only path)")
	}
	return *id, nil
}

// openTargetSecrets opens sealed (a deploy target's secret_cfg; nil/empty
// for a target with no stored secrets) into its decrypted secret map — the
// same pattern as s.openPassword and internal/deploy.Dispatcher's own
// openTargetSecrets, this package's server-side counterpart.
func (s *Service) openTargetSecrets(ctx context.Context, sealed []byte) (map[string]string, error) {
	if len(sealed) == 0 {
		return map[string]string{}, nil
	}
	pt, err := s.Box.Open(ctx, sealed)
	if err != nil {
		return nil, err
	}
	var m map[string]string
	if err := json.Unmarshal(pt, &m); err != nil {
		return nil, err
	}
	return m, nil
}

// memoSecretOpener returns an openTargetSecrets that opens each distinct
// sealed value once. It lives for one call (render, Assignments) only: the
// map is never shared across requests, so decrypted secrets are not cached.
// Rows sharing a target carry byte-identical sealed values; callers must not
// modify the returned map.
func (s *Service) memoSecretOpener() func(ctx context.Context, sealed []byte) (map[string]string, error) {
	opened := map[string]map[string]string{}
	return func(ctx context.Context, sealed []byte) (map[string]string, error) {
		if m, ok := opened[string(sealed)]; ok {
			return m, nil
		}
		m, err := s.openTargetSecrets(ctx, sealed)
		if err != nil {
			return nil, err
		}
		opened[string(sealed)] = m
		return m, nil
	}
}

// openCredential opens a joined row's deploy credential (nil when the target
// has none).
func (s *Service) openCredential(ctx context.Context, kind *string, public, sealed []byte) (*targets.Credential, error) {
	return targets.OpenCredential(ctx, s.Box.Open, kind, public, sealed)
}

// targetOf builds the agentproto.Target for one grant's target row: typ
// nil means no target. secrets is the target's decrypted secret_cfg
// (openTargetSecrets), merged back into cfg (targets.Merge) so both what
// Assignments sends an agent and what render hands targets.GrantFiles to
// compute a grant's expected files see the same fully resolved config a
// server-side Request.Config carries (Dispatcher.Deploy) — never just the
// public fields, even though neither shipped type (traefik, vault-kv) has
// a secret field today. cred is the target's deploy credential (nil for none),
// overlaid by targets.Resolve.
func targetOf(typ *string, cfg []byte, secrets map[string]string, cred *targets.Credential, credFields map[string]string, grantOpts []byte) (*agentproto.Target, error) {
	if typ == nil {
		return nil, nil
	}
	merged, err := targets.Resolve(json.RawMessage(cfg), secrets, cred, credFields)
	if err != nil {
		return nil, err
	}
	t := &agentproto.Target{Type: *typ, Config: merged}
	if !emptyOptions(grantOpts) {
		t.GrantOptions = json.RawMessage(grantOpts)
	}
	return t, nil
}

// grantPaths lists the paths a live grant writes (layout files, then its
// target's own, from the registered FileTarget's Paths); it needs no key
// material. typ naming a server-run type (no FileTarget) is a data
// integrity bug — a client grant can never have one — so that is an error,
// not a silent zero paths.
func grantPaths(reg *targets.Registry, layoutFiles []byte, typ *string, cfg, grantOpts []byte, certName string) ([]string, error) {
	var out []string
	if len(layoutFiles) > 0 {
		var layout []delivery.OutputFile
		if err := json.Unmarshal(layoutFiles, &layout); err != nil {
			return nil, err
		}
		for _, f := range layout {
			out = append(out, f.Path)
		}
	}
	if typ != nil {
		target, ok := reg.Get(*typ)
		if !ok {
			return nil, fmt.Errorf("agents: unknown target type %q", *typ)
		}
		ft, ok := target.(targets.FileTarget)
		if !ok {
			return nil, fmt.Errorf("agents: target type %q writes no agent files (a server-run target reached a client-only path)", *typ)
		}
		paths, err := ft.Paths(cfg, grantOpts, certName)
		if err != nil {
			return nil, err
		}
		out = append(out, paths...)
	}
	return out, nil
}

// checkGrantOptions validates a live grant's targetOptions against its
// target's type: any key needs a target type implementing
// targets.GrantOptions; the type parses the rest, and a Traefik certsDir
// may not be the target's own directory (removing the grant would delete the
// watched directory).
func (s *Service) checkGrantOptions(typ *string, cfg, raw []byte) error {
	if emptyOptions(raw) {
		return nil
	}
	const unsupported = "not supported by this target type"
	if typ == nil {
		return invalid("targetOptions", unsupported)
	}
	t, ok := s.Reg.Get(*typ)
	if !ok {
		return fmt.Errorf("agents: unknown target type %q", *typ)
	}
	g, ok := t.(targets.GrantOptions)
	if !ok {
		return invalid("targetOptions", unsupported)
	}
	v, err := g.ParseGrantOptions(raw)
	if err != nil {
		var fe *delivery.FieldError
		if errors.As(err, &fe) {
			return invalid(fe.Field, "%s", fe.Msg)
		}
		return invalid("targetOptions", "%s", err.Error())
	}
	if o, ok := v.(delivery.TraefikGrantOptions); ok && o.CertsDir != "" {
		var c delivery.TraefikConfig
		if err := json.Unmarshal(cfg, &c); err != nil {
			return err
		}
		if path.Clean(o.CertsDir) == path.Clean(c.Dir) {
			return invalid("targetOptions.certsDir", "must not be the Traefik directory itself")
		}
	}
	return nil
}

// defaultCertStores returns the TLS stores r's grant claims as the Traefik
// default certificate, and the cleaned directory they are claimed in; nil
// when r is not a traefik grant with defaultCert set. Options that fail to
// parse claim nothing (checkGrantOptions refuses them on a live grant).
func defaultCertStores(typ *string, cfg, raw []byte) (dir string, stores []string) {
	if typ == nil || *typ != delivery.TargetTraefik {
		return "", nil
	}
	o, err := delivery.ParseTraefikGrantOptions(raw)
	if err != nil || !o.DefaultCert {
		return "", nil
	}
	var c delivery.TraefikConfig
	if json.Unmarshal(cfg, &c) != nil {
		return "", nil
	}
	stores = o.Stores
	if len(stores) == 0 {
		stores = c.Stores
	}
	if len(stores) == 0 {
		stores = []string{"default"}
	}
	return path.Clean(c.Dir), stores
}

// checkPaths refuses a change that makes two grants of one client write the
// same path: the agent would delete one grant's files while removing the
// other's. Grants awaiting removal count with the paths they last rendered;
// certificate names that share a SafeName collide on Traefik paths. It also
// validates each live grant's targetOptions and refuses two of a client's
// grants (removal-pending ones included, with their current options) that
// both set Traefik's default certificate for one directory and store.
func (s *Service) checkPaths(ctx context.Context, q *sqlcgen.Queries, clientIDs []uuid.UUID) error {
	if len(clientIDs) == 0 {
		return nil
	}
	rows, err := q.ClientGrantPaths(ctx, uniq(clientIDs))
	if err != nil {
		return err
	}
	owner := map[string]string{}
	defaults := map[string]string{} // client|dir|store -> certificate name
	for _, r := range rows {
		cid, err := clientOf(r.ClientID)
		if err != nil {
			return err
		}
		if r.RemovedAt == nil {
			if err := s.checkGrantOptions(r.TargetType, r.TargetConfig, r.TargetOptions); err != nil {
				return err
			}
		}
		dir, stores := defaultCertStores(r.TargetType, r.TargetConfig, r.TargetOptions)
		for _, st := range stores {
			k := cid.String() + "\x00" + dir + "\x00" + st
			if other, ok := defaults[k]; ok {
				return conflict("Grants %q and %q on this client both set Traefik's default certificate for store %q in %s. Only one grant may.", other, r.CertificateName, st, dir)
			}
			defaults[k] = r.CertificateName
		}
		var paths []string
		if r.RemovedAt != nil {
			var specs []agentproto.FileSpec
			if len(r.Expected) > 0 {
				if err := json.Unmarshal(r.Expected, &specs); err != nil {
					return err
				}
			}
			for _, f := range specs {
				paths = append(paths, f.Path)
			}
			// expected is empty when this grant's certificate had no
			// current version at its last render (never actually
			// installed), which would otherwise let a removed grant
			// contribute zero paths and silently release its layout/target
			// paths for another grant to claim. Fall back to the paths its
			// current layout/target definition would write; layout/target
			// rows are never deleted while a grant (including a
			// removal-pending one) still references them, so this is
			// always available.
			if len(specs) == 0 {
				if paths, err = grantPaths(s.Reg, r.LayoutFiles, r.TargetType, r.TargetConfig, r.TargetOptions, r.CertificateName); err != nil {
					return err
				}
			}
		} else if paths, err = grantPaths(s.Reg, r.LayoutFiles, r.TargetType, r.TargetConfig, r.TargetOptions, r.CertificateName); err != nil {
			return err
		}
		for _, p := range paths {
			k := cid.String() + "\x00" + p
			if other, ok := owner[k]; ok {
				return conflict("The grants for %q and %q on this client would both write %s; use a different layout path or deploy target.", other, r.CertificateName, p)
			}
			owner[k] = r.CertificateName
		}
	}
	return nil
}

// render recomputes the expected files of grantIDs from their certificate's
// current version and resets their deployments to pending. It returns the
// affected clients and which of them have a push grant among these.
//
// It locks every affected client FOR UPDATE, in id order, before writing
// any deployment row: every caller that writes deployments does so through
// render, so this is the one place a client-row lock happens before a
// deployment-row lock, everywhere. CreateGrant/UpdateGrant already hold
// their single client's lock by the time they call render (re-locking the
// same row here is a no-op); resyncTx (layout/target/hook changes, OnVersion,
// the sweep) does not lock any client beforehand, so without this the two
// families would take the same two locks in opposite orders and could
// deadlock. Locking here first also closes the race where checkPaths reads
// a client's grants without holding its lock: by the time render returns,
// every affected client is locked for the rest of the transaction, so a
// concurrent CreateGrant/UpdateGrant on the same client blocks until this
// transaction commits or rolls back, instead of both computing checkPaths
// against a stale, pre-conflict view.
//
// Full lock order across this package: the grant row itself FOR UPDATE
// first (when the path starts from a grant), then referenced rows (hooks,
// layout/target, certificate), then client rows in id order (here), then
// deployments.
func (s *Service) render(ctx context.Context, q *sqlcgen.Queries, grantIDs []uuid.UUID) ([]uuid.UUID, map[uuid.UUID]bool, error) {
	rows, err := q.GrantSources(ctx, grantIDs)
	if err != nil {
		return nil, nil, err
	}
	clients := make([]uuid.UUID, 0, len(rows))
	for _, r := range rows {
		cid, err := clientOf(r.ClientID)
		if err != nil {
			return nil, nil, err
		}
		clients = append(clients, cid)
	}
	clients = uniq(clients)
	if len(clients) > 0 {
		if _, err := q.LockClientsByID(ctx, clients); err != nil {
			return nil, nil, err
		}
	}
	// Layouts among these grants may bundle extra certificates; fetch every
	// distinct one's current_version_id in a single round trip rather than
	// one query per grant.
	var wantExtras []uuid.UUID
	for _, r := range rows {
		wantExtras = append(wantExtras, r.LayoutExtraCertIds...)
	}
	extraCurrent := map[uuid.UUID]*uuid.UUID{} // cert id -> current_version_id
	if len(wantExtras) > 0 {
		vrows, err := q.CurrentVersionsForCerts(ctx, uniq(wantExtras))
		if err != nil {
			return nil, nil, err
		}
		for _, v := range vrows {
			extraCurrent[v.ID] = v.CurrentVersionID
		}
	}

	push := map[uuid.UUID]bool{}
	openSecrets := s.memoSecretOpener()
	// Keyed on (version id, withKey): the same version can be loaded twice
	// in one batch, once as a grant's own certificate (withKey=true) and
	// once as another grant's extra certificate (withKey=false) — rows come
	// from GrantSources with no ORDER BY, so either request can run first.
	// Keying on version id alone let whichever ran first answer the other's
	// request too, either failing a key-bearing render with ErrNoKey or
	// handing an extra a key-bearing copy it never asked for.
	type materialKey struct {
		versionID uuid.UUID
		withKey   bool
	}
	materials := map[materialKey]render.Material{}
	loadMaterial := func(certID, versionID uuid.UUID, withKey bool) (render.Material, error) {
		k := materialKey{versionID, withKey}
		if m, ok := materials[k]; ok {
			return m, nil
		}
		m, err := s.Certs.WithQueries(q).Material(ctx, certID, versionID, withKey)
		if err != nil {
			return render.Material{}, err
		}
		materials[k] = m
		return m, nil
	}
	for _, r := range rows {
		cid, err := clientOf(r.ClientID)
		if err != nil {
			return nil, nil, err
		}
		if r.Delivery == "push" {
			push[cid] = true
		}
		var target *agentproto.Target
		if r.TargetType != nil {
			secrets, err := openSecrets(ctx, r.TargetSecretCfg)
			if err != nil {
				return nil, nil, err
			}
			cred, err := s.openCredential(ctx, r.CredentialKind, r.CredentialPublic, r.CredentialSecretCfg)
			if err != nil {
				return nil, nil, err
			}
			if target, err = targetOf(r.TargetType, r.TargetConfig, secrets, cred, s.Reg.CredentialFields(*r.TargetType), r.TargetOptions); err != nil {
				return nil, nil, err
			}
		}
		expected := []byte("[]")
		extraVersionIDs := []uuid.UUID{}
		if r.CurrentVersionID != nil {
			var layout *delivery.Layout
			var layoutFiles []delivery.OutputFile
			if len(r.LayoutFiles) > 0 {
				if err := json.Unmarshal(r.LayoutFiles, &layoutFiles); err != nil {
					return nil, nil, err
				}
				files := layoutFiles
				password, err := s.openPassword(ctx, r.LayoutPassword)
				if err != nil {
					return nil, nil, err
				}
				layout = &delivery.Layout{Files: files, ExtraCertIDs: r.LayoutExtraCertIds, Password: password}
			}
			// Same rule as checkRefs: a target or a key-bearing layout file
			// consumes the private key; anything else renders without it.
			m, err := loadMaterial(r.CertID, *r.CurrentVersionID, target != nil || delivery.NeedsKey(layoutFiles))
			if err != nil {
				return nil, nil, err
			}
			extras := map[uuid.UUID]render.Material{}
			if layout != nil {
				for _, eid := range layout.ExtraCertIDs {
					vid := extraCurrent[eid]
					if vid == nil {
						return nil, nil, fmt.Errorf("agents: extra certificate %s has no current version", eid)
					}
					extraVersionIDs = append(extraVersionIDs, *vid)
					em, err := loadMaterial(eid, *vid, false)
					if err != nil {
						return nil, nil, err
					}
					extras[eid] = em
				}
			}
			names := append([]string{r.CertificateCommonName}, r.CertificateSans...)
			files, err := targets.GrantFiles(s.Reg, &m, extras, layout, target, r.CertificateName, names)
			if err != nil {
				return nil, nil, err
			}
			if expected, err = json.Marshal(delivery.Specs(files)); err != nil {
				return nil, nil, err
			}
		} else if target != nil {
			// C3: no version yet, so no key material to render a layout or a
			// target's certificate files from, but the Traefik ACME router
			// file (GrantFiles with nil material) needs no material at all —
			// render and expect it now so the first issuance can validate
			// through Traefik. checkPaths (grantPaths) picks up the same
			// path unconditionally, so this changes only what gets written,
			// never what collision detection already saw.
			names := append([]string{r.CertificateCommonName}, r.CertificateSans...)
			files, err := targets.GrantFiles(s.Reg, nil, nil, nil, target, r.CertificateName, names)
			if err != nil {
				return nil, nil, err
			}
			if expected, err = json.Marshal(delivery.Specs(files)); err != nil {
				return nil, nil, err
			}
		}
		if err := q.UpsertDeployment(ctx, sqlcgen.UpsertDeploymentParams{GrantID: r.ID, VersionID: r.CurrentVersionID,
			Expected: expected, ExtraVersionIds: extraVersionIDs}); err != nil {
			return nil, nil, err
		}
	}
	return clients, push, nil
}

func grantDetails(g sqlcgen.ClientCertGrant) map[string]any {
	return map[string]any{"clientId": g.ClientID, "certificateId": g.CertID, "delivery": g.Delivery,
		"layoutId": g.OutputSpecID, "deployTargetId": g.DeployTargetID, "steps": json.RawMessage(g.Steps), "autoRemediate": g.AutoRemediate}
}

func (s *Service) lockGrant(ctx context.Context, q *sqlcgen.Queries, orgID, id uuid.UUID) (sqlcgen.ClientCertGrant, error) {
	g, err := q.LockGrant(ctx, sqlcgen.LockGrantParams{ID: id, OrgID: orgID})
	if errors.Is(err, pgx.ErrNoRows) {
		return g, notFound("grant %s", id)
	}
	return g, err
}

// lockGrantAny is lockGrant without excluding a removal-pending grant.
func (s *Service) lockGrantAny(ctx context.Context, q *sqlcgen.Queries, orgID, id uuid.UUID) (sqlcgen.ClientCertGrant, error) {
	g, err := q.LockGrantAny(ctx, sqlcgen.LockGrantAnyParams{ID: id, OrgID: orgID})
	if errors.Is(err, pgx.ErrNoRows) {
		return g, notFound("grant %s", id)
	}
	return g, err
}

// CreateGrant grants a certificate to a client and bumps its revision.
func (s *Service) CreateGrant(ctx context.Context, orgID, clientID uuid.UUID, in GrantInput) (uuid.UUID, error) {
	if err := in.validate(); err != nil {
		return uuid.Nil, err
	}
	tx, err := s.Pool.Begin(ctx)
	if err != nil {
		return uuid.Nil, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	q := s.Q.WithTx(tx)
	// Referenced rows lock first, the client last (package comment): hooks,
	// layout/target and the certificate all lock inside checkRefs, then the
	// client below.
	if err := s.checkRefs(ctx, q, orgID, in); err != nil {
		return uuid.Nil, err
	}
	c, err := s.lockClient(ctx, q, orgID, clientID)
	if err != nil {
		return uuid.Nil, err
	}
	if c.Status == "revoked" {
		return uuid.Nil, conflict("Revoked clients cannot receive grants.")
	}
	g, err := q.CreateGrant(ctx, sqlcgen.CreateGrantParams{ClientID: &clientID, CertID: in.CertID, Delivery: in.Delivery,
		OutputSpecID: in.LayoutID, DeployTargetID: in.TargetID, Steps: in.stepsJSON(), AutoRemediate: in.AutoRemediate, TargetOptions: in.targetOptions()})
	if pgCode(err) == pgUniqueViolation {
		return uuid.Nil, conflict("This client already has a grant for that certificate.")
	}
	if err != nil {
		return uuid.Nil, err
	}
	if err := s.checkPaths(ctx, q, []uuid.UUID{clientID}); err != nil {
		return uuid.Nil, err
	}
	_, push, err := s.render(ctx, q, []uuid.UUID{g.ID})
	if err != nil {
		return uuid.Nil, err
	}
	revs, err := s.bump(ctx, q, []uuid.UUID{clientID})
	if err != nil {
		return uuid.Nil, err
	}
	if err := tx.Commit(ctx); err != nil {
		return uuid.Nil, err
	}
	s.nudge(revs, push)
	s.audit(ctx, audit.Event{Action: "grant.create", ResourceType: "grant", ResourceID: g.ID.String(), OrgID: &orgID, Details: grantDetails(g)})
	return g.ID, nil
}

// UpdateGrant replaces a grant's delivery settings (not its certificate).
func (s *Service) UpdateGrant(ctx context.Context, orgID, grantID uuid.UUID, in GrantInput) error {
	tx, err := s.Pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	q := s.Q.WithTx(tx)
	cur, err := s.lockGrant(ctx, q, orgID, grantID)
	if err != nil {
		return err
	}
	clientID, err := clientOf(cur.ClientID)
	if err != nil {
		return err
	}
	in.CertID = cur.CertID
	if err := in.validate(); err != nil {
		return err
	}
	// Referenced rows (hooks, layout/target, certificate) lock before the
	// client, same order as CreateGrant, inside checkRefs. UpdateGrant never
	// changes the certificate, but checkRefs still locks and re-checks it
	// (the needsKey rule can newly apply when a layout/target changes even
	// though the certificate itself does not).
	if err := s.checkRefs(ctx, q, orgID, in); err != nil {
		return err
	}
	if _, err := q.LockClientByID(ctx, clientID); err != nil {
		return err
	}
	g, err := q.UpdateGrant(ctx, sqlcgen.UpdateGrantParams{Delivery: in.Delivery, OutputSpecID: in.LayoutID,
		DeployTargetID: in.TargetID, Steps: in.stepsJSON(), AutoRemediate: in.AutoRemediate, TargetOptions: in.targetOptions(), ID: grantID})
	if err != nil {
		return err
	}
	if err := s.checkPaths(ctx, q, []uuid.UUID{clientID}); err != nil {
		return err
	}
	_, push, err := s.render(ctx, q, []uuid.UUID{grantID})
	if err != nil {
		return err
	}
	revs, err := s.bump(ctx, q, []uuid.UUID{clientID})
	if err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return err
	}
	s.nudge(revs, push)
	s.audit(ctx, audit.Event{Action: "grant.update", ResourceType: "grant", ResourceID: grantID.String(), OrgID: &orgID,
		Details: map[string]any{"before": grantDetails(cur), "after": grantDetails(g)}})
	return nil
}

// DeleteGrant queues the grant's files for removal by an enrolled agent, or
// deletes it at once when no agent can act on it, or when force is set
// (the agent is gone for good and will never confirm removal: force skips
// waiting on it and hard-deletes a removal-pending or still-live grant
// right away, audited with details["forced"] = true). A live grant force-
// deleted this way is never nudged; the agent notices it is gone the next
// time it reconciles and treats its files as orphaned, the same as any
// other grant the server no longer lists.
func (s *Service) DeleteGrant(ctx context.Context, orgID, grantID uuid.UUID, force bool) error {
	tx, err := s.Pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	q := s.Q.WithTx(tx)
	// LockGrantAny, not lockGrant: this grant may already be removal-
	// pending (force needs to reach it too; a plain, non-forced call on
	// one that already is has nothing left to do and returns below).
	g, err := s.lockGrantAny(ctx, q, orgID, grantID)
	if err != nil {
		return err
	}
	if g.RemovedAt != nil && !force {
		return nil
	}
	clientID, err := clientOf(g.ClientID)
	if err != nil {
		return err
	}
	c, err := q.GetClientByID(ctx, clientID)
	if err != nil {
		return err
	}
	// A revoked client, or a pending one that never applied a revision
	// (never enrolled, or enrolled but never actually deployed anything),
	// has no agent that could ever remove this grant's files, so the row
	// is deleted at once. A pending client with applied_revision > 0 has
	// deployed before (it was active, then re-enrolled or its certificate
	// expired and it dropped back to pending) and may still have files on
	// disk from this grant, so it keeps the soft-delete path: the row
	// stays removal-pending until that client reconnects and reports the
	// files gone. force, or a grant that is already removal-pending
	// (nothing left to wait on but the agent, which force skips), always
	// deletes at once.
	immediate := force || g.RemovedAt != nil || c.Status == "revoked" || (c.Status == "pending" && c.AppliedRevision == 0)
	var revs []sqlcgen.BumpClientRevisionsRow
	if immediate {
		err = q.DeleteGrantRow(ctx, grantID)
	} else if revs, err = s.bump(ctx, q, []uuid.UUID{clientID}); err == nil && len(revs) != 1 {
		err = errors.New("agents: bump returned no revision for the grant's client")
	} else if err == nil {
		// The bumped revision is the first one whose assignments list this
		// grant under removed[]; Report only confirms the removal from a
		// report at or past it.
		err = q.MarkGrantRemoved(ctx, sqlcgen.MarkGrantRemovedParams{ID: grantID, RemovedRevision: revs[0].DesiredRevision})
	}
	if err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return err
	}
	s.nudge(revs, map[uuid.UUID]bool{clientID: g.Delivery == "push"})
	d := grantDetails(g)
	d["immediate"] = immediate
	if force {
		d["forced"] = true
	}
	s.audit(ctx, audit.Event{Action: "grant.delete", ResourceType: "grant", ResourceID: grantID.String(), OrgID: &orgID, Details: d})
	return nil
}

// Redeploy forces a grant to reinstall: it bumps the grant's redeploy_seq
// (so the agent's needsDeploy sees it as changed even when the version and
// rendered files are identical, forcing a fresh write and hook run), marks
// the deployment pending and nudges its agent.
func (s *Service) Redeploy(ctx context.Context, orgID, grantID uuid.UUID) error {
	tx, err := s.Pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	q := s.Q.WithTx(tx)
	g, err := s.lockGrant(ctx, q, orgID, grantID)
	if err != nil {
		return err
	}
	clientID, err := clientOf(g.ClientID)
	if err != nil {
		return err
	}
	if err := q.BumpRedeploySeqs(ctx, []uuid.UUID{grantID}); err != nil {
		return err
	}
	_, push, err := s.render(ctx, q, []uuid.UUID{grantID})
	if err != nil {
		return err
	}
	revs, err := s.bump(ctx, q, []uuid.UUID{clientID})
	if err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return err
	}
	s.nudge(revs, push)
	s.audit(ctx, audit.Event{Action: "grant.redeploy", ResourceType: "grant", ResourceID: grantID.String(), OrgID: &orgID,
		Details: map[string]any{"clientId": g.ClientID, "certificateId": g.CertID}})
	return nil
}

// resyncTx re-renders ids and bumps their clients inside the caller's
// transaction; the caller runs the returned nudge after commit.
func (s *Service) resyncTx(ctx context.Context, q *sqlcgen.Queries, ids []uuid.UUID, checkPaths bool) (func(), error) {
	if len(ids) == 0 {
		return func() {}, nil
	}
	clients, push, err := s.render(ctx, q, ids)
	if err != nil {
		return nil, err
	}
	if checkPaths {
		if err := s.checkPaths(ctx, q, clients); err != nil {
			return nil, err
		}
	}
	revs, err := s.bump(ctx, q, clients)
	if err != nil {
		return nil, err
	}
	return func() { s.nudge(revs, push) }, nil
}

// resyncGrantsOneClient re-renders one client's grants in their own
// transaction.
func (s *Service) resyncGrantsOneClient(ctx context.Context, ids []uuid.UUID) error {
	tx, err := s.Pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	nudge, err := s.resyncTx(ctx, s.Q.WithTx(tx), ids, false)
	if err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return err
	}
	nudge()
	return nil
}

// resyncGrants re-renders ids, one transaction per client: OnVersion and
// SweepDeployments can be asked to re-render grants of many clients at
// once, and a render failure for one client (for example a corrupted
// deploy target config) must not roll back or delay every other client's
// already-computed update. Every client is attempted; the first error is
// returned (so the caller still knows something needs attention and, for
// SweepDeployments, river retries), but only after every client has had
// its own chance to commit.
func (s *Service) resyncGrants(ctx context.Context, ids []uuid.UUID) error {
	if len(ids) == 0 {
		return nil
	}
	groups, err := s.Q.GrantClientIDs(ctx, ids)
	if err != nil {
		return err
	}
	byClient := map[uuid.UUID][]uuid.UUID{}
	for _, g := range groups {
		cid, err := clientOf(g.ClientID)
		if err != nil {
			return err
		}
		byClient[cid] = append(byClient[cid], g.ID)
	}
	var firstErr error
	for clientID, grantIDs := range byClient {
		if err := s.resyncGrantsOneClient(ctx, grantIDs); err != nil {
			s.log().Error("agents: re-render failed for one client; continuing with the rest", "client", clientID, "err", err)
			if firstErr == nil {
				firstErr = err
			}
		}
	}
	return firstErr
}

// Resync re-renders every live grant using a changed layout, target or hook
// inside q, the transaction that made the change, so the change and its
// deployments commit together (R7). A layout or target change that makes
// two of a client's grants write one path fails with a conflict. The caller
// runs the returned nudge after commit.
func (s *Service) Resync(ctx context.Context, q *sqlcgen.Queries, ref RefKind, id uuid.UUID) (func(), error) {
	var ids []uuid.UUID
	var err error
	switch ref {
	case RefLayout:
		ids, err = q.LiveGrantIDsUsingLayout(ctx, &id)
	case RefTarget:
		ids, err = q.LiveGrantIDsUsingTarget(ctx, &id)
	case RefHook:
		ids, err = q.LiveGrantIDsUsingAction(ctx, id)
	case RefGroup:
		ids, err = q.LiveGrantIDsUsingActionGroup(ctx, id)
	case RefCredential:
		ids, err = q.LiveGrantIDsUsingCredential(ctx, &id)
	}
	if err != nil {
		return nil, err
	}
	return s.resyncTx(ctx, q, ids, ref != RefHook && ref != RefGroup)
}

// ResyncCertificateRename re-renders every live grant of certID inside q,
// the transaction that just renamed the certificate (issuance.Store's
// UpdateCertificate rename hook): a Traefik target's generated files live
// under certs/<SafeName(certificate name)>, so a rename can both make two
// of a client's grants collide (checked, 409 fails the rename) and leaves
// deployments.expected holding stale pre-rename paths until something
// re-renders them. The caller runs the returned nudge after commit.
func (s *Service) ResyncCertificateRename(ctx context.Context, q *sqlcgen.Queries, certID uuid.UUID) (func(), error) {
	ids, err := q.LiveGrantIDsForCert(ctx, certID)
	if err != nil {
		return nil, err
	}
	return s.resyncTx(ctx, q, ids, true)
}

// onVersionTimeout bounds one OnVersion call.
const onVersionTimeout = 2 * time.Minute

// OnVersion implements issuance.VersionListener: every live grant of the
// certificate gets the new version's digests and its agent a nudge.
func (s *Service) OnVersion(ctx context.Context, certID, versionID uuid.UUID) {
	// Bounded: the caller's context may be detached (context.WithoutCancel),
	// and a wedged render must not hold a pool connection forever.
	ctx, cancel := context.WithTimeout(ctx, onVersionTimeout)
	defer cancel()
	ids, err := s.Q.LiveGrantIDsForCert(ctx, certID)
	if err == nil {
		var extraIDs []uuid.UUID
		if extraIDs, err = s.Q.LiveGrantIDsForExtraCert(ctx, certID); err == nil {
			err = s.resyncGrants(ctx, uniq(append(ids, extraIDs...)))
		}
	}
	if err != nil {
		s.log().Error("agents: deployments not updated for a new certificate version; the hourly sweep retries", "cert", certID, "version", versionID, "err", err)
	}
}

// SweepDeployments re-renders every live grant whose deployment is not on
// its certificate's current version. It covers an OnVersion that failed, or
// never ran because the process stopped after the issuance commit.
func (s *Service) SweepDeployments(ctx context.Context) error {
	ids, err := s.Q.StaleDeploymentGrantIDs(ctx)
	if err != nil {
		return err
	}
	if len(ids) > 0 {
		s.log().Info("agents: re-rendering deployments behind their certificate's current version", "grants", len(ids))
	}
	return s.resyncGrants(ctx, ids)
}

// SweepArgs is the hourly river job that runs SweepDeployments.
type SweepArgs struct{}

// Kind is the river job kind.
func (SweepArgs) Kind() string { return "certforge_agent_deployment_sweep" }

// SweepWorker runs SweepArgs.
type SweepWorker struct {
	river.WorkerDefaults[SweepArgs]
	S *Service
}

// Work runs one sweep.
func (w *SweepWorker) Work(ctx context.Context, _ *river.Job[SweepArgs]) error {
	return w.S.SweepDeployments(ctx)
}

// RegisterRiver is an issuance.RiverExtra: the sweep worker and its hourly job.
func (s *Service) RegisterRiver(workers *river.Workers) []*river.PeriodicJob {
	river.AddWorker(workers, &SweepWorker{S: s})
	return []*river.PeriodicJob{river.NewPeriodicJob(river.PeriodicInterval(time.Hour),
		func() (river.JobArgs, *river.InsertOpts) { return SweepArgs{}, nil }, nil)}
}

// compile-time check that Service satisfies issuance.VersionListener.
var _ interface {
	OnVersion(context.Context, uuid.UUID, uuid.UUID)
} = (*Service)(nil)
