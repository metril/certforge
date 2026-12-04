package agents

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/metril/certforge/internal/actions"
	"github.com/metril/certforge/internal/agentproto"
	"github.com/metril/certforge/internal/audit"
	"github.com/metril/certforge/internal/db/sqlcgen"
	"github.com/metril/certforge/internal/delivery"
	"github.com/metril/certforge/internal/metrics"
	"github.com/metril/certforge/internal/render"
)

const (
	touchEvery = 10 * time.Second
	seenTTL    = 10 * time.Minute
)

// markSeen records a sighting of id and reports whether last_seen is due a
// write (none in the last touchEvery). Entries idle for seenTTL are pruned,
// at most once per seenTTL, so deleted or revoked clients do not accumulate.
func (s *Service) markSeen(id uuid.UUID, now time.Time) bool {
	s.seenMu.Lock()
	defer s.seenMu.Unlock()
	if s.seen == nil {
		s.seen = map[uuid.UUID]time.Time{}
	}
	if now.Sub(s.seenPruned) >= seenTTL {
		for k, t := range s.seen {
			if now.Sub(t) >= seenTTL {
				delete(s.seen, k)
			}
		}
		s.seenPruned = now
	}
	if now.Sub(s.seen[id]) < touchEvery {
		return false
	}
	s.seen[id] = now
	return true
}

// touch writes last_seen at most every touchEvery per client.
func (s *Service) touch(ctx context.Context, id uuid.UUID) {
	if !s.markSeen(id, s.now()) {
		return
	}
	// Read the cutoff before the write so the settings lookup never sits between a touch and its alert.
	cutoff := s.OnlineCutoff(ctx)
	row, err := s.Q.TouchClient(ctx, id)
	if errors.Is(err, pgx.ErrNoRows) {
		return
	}
	if err != nil {
		s.log().Warn("agents: last_seen not written", "client", id, "err", err)
		return
	}
	if s.Clients != nil && row.PrevLastSeen != nil && row.PrevLastSeen.Before(cutoff) {
		if err := s.Clients.ClientSeen(ctx, ClientSeen{OrgID: row.OrgID, ClientID: id, Name: row.Name, PrevSeen: *row.PrevLastSeen}); err != nil {
			s.log().Warn("agents: client.online not raised", "client", id, "err", err)
		}
	}
}

func specsOf(raw []byte) ([]agentproto.FileSpec, error) {
	var out []agentproto.FileSpec
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// Assignments lists the client's live grants that have a version, plus
// removed grants awaiting confirmation.
func (s *Service) Assignments(ctx context.Context, c sqlcgen.Client) (agentproto.Assignments, error) {
	cur, err := s.Q.GetClientByID(ctx, c.ID)
	if err != nil {
		return agentproto.Assignments{}, err
	}
	rows, err := s.Q.ClientAssignments(ctx, &c.ID)
	if err != nil {
		return agentproto.Assignments{}, err
	}
	specsByGrant, err := s.hookSpecs(ctx, rows)
	if err != nil {
		return agentproto.Assignments{}, err
	}
	openSecrets := s.memoSecretOpener()
	out := agentproto.Assignments{Revision: cur.DesiredRevision, Grants: []agentproto.Assignment{}, Removed: []agentproto.Removal{}}
	for _, r := range rows {
		specs, err := specsOf(r.Expected)
		if err != nil {
			return agentproto.Assignments{}, err
		}
		var target *agentproto.Target
		if r.TargetType != nil {
			secrets, err := openSecrets(ctx, r.TargetSecretCfg)
			if err != nil {
				return agentproto.Assignments{}, err
			}
			cred, err := s.openCredential(ctx, r.CredentialKind, r.CredentialPublic, r.CredentialSecretCfg)
			if err != nil {
				return agentproto.Assignments{}, err
			}
			if target, err = targetOf(r.TargetType, r.TargetConfig, secrets, cred, s.Reg.CredentialFields(*r.TargetType), r.TargetOptions); err != nil {
				return agentproto.Assignments{}, err
			}
		}
		if r.RemovedAt != nil {
			paths := make([]string, 0, len(specs))
			for _, f := range specs {
				paths = append(paths, f.Path)
			}
			out.Removed = append(out.Removed, agentproto.Removal{ID: r.ID, Files: paths, Target: target})
			continue
		}
		// A version-less certificate (C3) is still worth listing when its
		// last render found target files to install (the Traefik ACME
		// router file, gated on acmeServiceUrl by GrantFiles/agents.render);
		// otherwise it is skipped exactly as before this grant could ever
		// have anything to install.
		if r.VersionID == nil && len(specs) == 0 {
			continue
		}
		names := append([]string{r.CertificateCommonName}, r.CertificateSans...)
		a := agentproto.Assignment{ID: r.ID, CertificateID: r.CertID, CertificateName: r.CertificateName, CertificateNames: names, VersionID: r.VersionID,
			RedeploySeq: r.RedeploySeq, Delivery: r.Delivery, Files: specs, Target: target, Hooks: []agentproto.HookSpec{}}
		if r.Fingerprint != nil {
			a.Fingerprint = *r.Fingerprint
		}
		a.Hooks = append(a.Hooks, specsByGrant[r.ID]...)
		out.Grants = append(out.Grants, a)
	}
	s.touch(ctx, c.ID)
	return out, nil
}

// Bundle renders one grant's files for its own agent. Key material leaves
// the server only with an audit row: an audit failure fails the request.
func (s *Service) Bundle(ctx context.Context, c sqlcgen.Client, grantID uuid.UUID) (agentproto.Bundle, error) {
	r, err := s.Q.GrantForBundle(ctx, sqlcgen.GrantForBundleParams{ID: grantID, ClientID: &c.ID})
	if errors.Is(err, pgx.ErrNoRows) {
		return agentproto.Bundle{}, notFound("grant %s", grantID)
	}
	if err != nil {
		return agentproto.Bundle{}, err
	}
	if r.VersionID == nil {
		return agentproto.Bundle{}, notFound("grant %s has no issued version yet", grantID)
	}
	m, err := s.Certs.Material(ctx, r.CertID, *r.VersionID, true)
	if err != nil {
		return agentproto.Bundle{}, err
	}
	b := agentproto.Bundle{VersionID: *r.VersionID, Files: []agentproto.BundleFile{}}
	if len(r.LayoutFiles) > 0 {
		var files []delivery.OutputFile
		if err := json.Unmarshal(r.LayoutFiles, &files); err != nil {
			return agentproto.Bundle{}, err
		}
		password, err := s.openPassword(ctx, r.LayoutPassword)
		if err != nil {
			return agentproto.Bundle{}, err
		}
		// Extras render from the deployment's own extra_version_ids (the
		// versions actually last rendered into this grant's expected
		// digests), never the extra certificates' current versions: a
		// bundle must match what the server already told the agent to
		// expect, even when an extra certificate has since gained a newer
		// version that no resync has picked up yet.
		if len(r.LayoutExtraCertIds) != len(r.ExtraVersionIds) {
			return agentproto.Bundle{}, fmt.Errorf("agents: grant %s: layout has %d extra certificates but %d rendered versions",
				grantID, len(r.LayoutExtraCertIds), len(r.ExtraVersionIds))
		}
		extras := map[uuid.UUID]render.Material{}
		for i, eid := range r.LayoutExtraCertIds {
			em, err := s.Certs.Material(ctx, eid, r.ExtraVersionIds[i], false)
			if err != nil {
				return agentproto.Bundle{}, err
			}
			extras[eid] = em
		}
		layout := delivery.Layout{Files: files, ExtraCertIDs: r.LayoutExtraCertIds, Password: password}
		rendered, err := delivery.RenderLayout(m, extras, layout)
		if err != nil {
			return agentproto.Bundle{}, err
		}
		for _, f := range rendered {
			b.Files = append(b.Files, agentproto.BundleFile{Path: f.Path, Owner: f.Owner, Group: f.Group, Mode: f.Mode, Content: f.Data})
		}
	}
	if r.TargetType != nil {
		mat, err := delivery.TargetMaterial(m)
		if err != nil {
			return agentproto.Bundle{}, err
		}
		b.Material = &mat
	}
	if s.Auditor != nil {
		if err := s.Auditor.Record(ctx, audit.Event{Action: "grant.bundle_fetched", ResourceType: "grant", ResourceID: grantID.String(),
			OrgID: &c.OrgID, Details: map[string]any{"certificateId": r.CertID, "versionId": *r.VersionID}}); err != nil {
			return agentproto.Bundle{}, err
		}
	}
	return b, nil
}

func deploymentEvent(c sqlcgen.Client, d sqlcgen.ClientDeploymentsRow, state, errText string, missing, mismatched []string) audit.Event {
	return audit.Event{Action: "deployment." + state, ResourceType: "grant", ResourceID: d.GrantID.String(), OrgID: &c.OrgID,
		Details: map[string]any{"clientId": c.ID, "certificateId": d.CertID, "versionId": d.VersionID,
			"previousState": d.State, "error": errText, "missing": missing, "mismatched": mismatched}}
}

// transitionOf returns the immediate-alert payload for a state change, or
// false when the new state is not alertable or the deployment has no version.
func transitionOf(c sqlcgen.Client, d sqlcgen.ClientDeploymentsRow, next, errText string) (DeploymentTransition, bool) {
	if (next != stateDrift && next != stateFailed) || d.VersionID == nil {
		return DeploymentTransition{}, false
	}
	return DeploymentTransition{OrgID: c.OrgID, ClientID: c.ID, GrantID: d.GrantID, VersionID: *d.VersionID,
		CertName: d.CertificateName, Target: c.Name, State: next, Error: errText}, true
}

// blameHook names the pre/post-deploy hook behind a failed transition: the
// first reported hook run that exited non-zero.
func (s *Service) blameHook(ctx context.Context, q *sqlcgen.Queries, c sqlcgen.Client, res agentproto.GrantResult, t *DeploymentTransition) {
	if t.State != stateFailed {
		return
	}
	for _, hr := range res.HookRuns {
		// The agent words a hook failure "<phase> hook <name> exited N"; any other
		// error (a reload, a file write) is not the hook's doing.
		if hr.ExitCode == 0 || (hr.Phase != "pre_deploy" && hr.Phase != "post_deploy") || !strings.HasPrefix(res.Error, hr.Phase+" hook ") {
			continue
		}
		t.Phase, t.Action = hr.Phase, "an action"
		if a, err := q.GetAction(ctx, sqlcgen.GetActionParams{ID: hr.HookID, OrgID: c.OrgID}); err == nil {
			t.Action = a.Name
		}
		return
	}
}

// notifyTransitions sends the after-commit alerts; a failed send is logged,
// never returned, so it cannot undo an agent's report.
func (s *Service) notifyTransitions(ctx context.Context, ts []DeploymentTransition) {
	if s.Events == nil {
		return
	}
	for _, t := range ts {
		if err := s.Events.DeploymentChanged(ctx, t); err != nil {
			s.log().Warn("agents: deployment alert not sent", "client", t.ClientID, "grant", t.GrantID, "err", err)
		}
	}
}

func nonNilDigests(in []agentproto.FileDigest) []agentproto.FileDigest {
	if in == nil {
		return []agentproto.FileDigest{}
	}
	return in
}

// Report applies an agent's results: deployment states, hook runs, removal
// confirmations and the applied revision. Results for other clients' or
// older versions are ignored.
func (s *Service) Report(ctx context.Context, c sqlcgen.Client, rep agentproto.Report) error {
	tx, err := s.Pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	q := s.Q.WithTx(tx)
	if _, err := q.LockClientByID(ctx, c.ID); err != nil {
		return err
	}
	rows, err := q.ClientDeployments(ctx, &c.ID)
	if err != nil {
		return err
	}
	byGrant := make(map[uuid.UUID]sqlcgen.ClientDeploymentsRow, len(rows))
	for _, r := range rows {
		byGrant[r.GrantID] = r
	}
	var events []audit.Event
	var transitions []DeploymentTransition
	var changedTo []string
	var remediateGrants []uuid.UUID
	pushRemediate := false
	for _, res := range rep.Results {
		d, ok := byGrant[res.GrantID]
		if !ok {
			continue
		}
		if d.RemovedAt != nil {
			// Only a removal result confirms: no version (a deploy result
			// always names one) and a revision at or past the one that
			// announced the removal, so a deploy result for assignments
			// fetched before the delete cannot delete the row while the
			// files are still on the host.
			if res.State == agentproto.StateOK && res.VersionID == uuid.Nil && rep.Revision >= d.RemovedRevision {
				if err := q.DeleteGrantRow(ctx, d.GrantID); err != nil {
					return err
				}
			}
			continue
		}
		// A result for an older version changes no deployment state, but
		// its hook runs still happened and are kept as history below. A
		// version-less deployment (C3) has no version to match: the agent
		// reports it with a zero-value VersionID (it never fetches a
		// Bundle for one), so it matches the same way uuid.Nil already
		// signals "no version" for a removal's confirmation above.
		sameVersion := (d.VersionID == nil && res.VersionID == uuid.Nil) || (d.VersionID != nil && res.VersionID == *d.VersionID)
		if sameVersion {
			expected, err := specsOf(d.Expected)
			if err != nil {
				return err
			}
			next, errText, missing, mismatched := ReportState(res, expected)
			installed, _ := json.Marshal(nonNilDigests(res.Installed))
			if err := q.SetDeploymentState(ctx, sqlcgen.SetDeploymentStateParams{GrantID: d.GrantID, State: next, Installed: installed, Error: errText}); err != nil {
				return err
			}
			if next != d.State {
				events = append(events, deploymentEvent(c, d, next, errText, missing, mismatched))
				changedTo = append(changedTo, next)
				if t, ok := transitionOf(c, d, next, errText); ok {
					s.blameHook(ctx, q, c, res, &t)
					transitions = append(transitions, t)
				}
				if next == stateDrift && d.AutoRemediate {
					remediateGrants = append(remediateGrants, d.GrantID)
					pushRemediate = pushRemediate || d.Delivery == "push"
				}
			}
		}
		for _, hr := range res.HookRuns {
			if hr.Phase != "pre_deploy" && hr.Phase != "post_deploy" {
				s.log().Warn("agents: hook run with an unknown phase rejected", "client", c.ID, "grant", d.GrantID, "phase", hr.Phase)
				continue
			}
			argv := make([]string, 0, len(hr.Argv))
			for _, a := range hr.Argv {
				argv = append(argv, clip(a, 4096))
			}
			phase := clip(hr.Phase, 32)
			if err := q.InsertHookRun(ctx, sqlcgen.InsertHookRunParams{ClientID: &c.ID, GrantID: d.GrantID, HookID: hr.HookID, OrgID: c.OrgID,
				Phase: phase, Argv: argv, ExitCode: int32(hr.ExitCode), DurationMs: hr.DurationMS,
				Stdout: clip(hr.Stdout, 8192), Stderr: clip(hr.Stderr, 8192)}); err != nil {
				return err
			}
			events = append(events, audit.Event{Action: "hook.run", ResourceType: "grant", ResourceID: d.GrantID.String(), OrgID: &c.OrgID,
				Details: map[string]any{"hookId": hr.HookID, "phase": phase, "exitCode": hr.ExitCode, "durationMs": hr.DurationMS}})
		}
	}
	if err := q.SetAppliedRevision(ctx, sqlcgen.SetAppliedRevisionParams{Revision: rep.Revision, ID: c.ID}); err != nil {
		return err
	}
	var revs []sqlcgen.BumpClientRevisionsRow
	if len(remediateGrants) > 0 {
		if err := q.BumpRedeploySeqs(ctx, uniq(remediateGrants)); err != nil {
			return err
		}
		if revs, err = s.bump(ctx, q, []uuid.UUID{c.ID}); err != nil {
			return err
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return err
	}
	for _, e := range events {
		s.audit(ctx, e)
	}
	for _, to := range changedTo {
		metrics.DeploymentTransitions.WithLabelValues("agent", to).Inc()
	}
	s.notifyTransitions(ctx, transitions)
	s.nudge(revs, map[uuid.UUID]bool{c.ID: pushRemediate})
	s.touch(ctx, c.ID)
	return nil
}

// Heartbeat compares installed files with ok and drifted deployments,
// audits transitions, and bumps the revision for auto-remediating grants.
func (s *Service) Heartbeat(ctx context.Context, c sqlcgen.Client, hb agentproto.Heartbeat) error {
	s.storeRestartTargets(ctx, c.ID, hb.RestartTargets)
	s.storeFileWatch(ctx, c.ID, hb.FileWatch)
	by := map[uuid.UUID][]agentproto.FileDigest{}
	for _, f := range hb.Installed {
		by[f.GrantID] = append(by[f.GrantID], agentproto.FileDigest{Path: f.Path, SHA256: f.SHA256})
	}
	// Steady state first (fix round 2): read without locks and compare; when
	// no deployment changes state there is nothing to write, so skip the
	// transaction and only touch last_seen. A race with this unlocked read
	// is decided again under lock below.
	pre, err := s.Q.ClientDeploymentsNoLock(ctx, &c.ID)
	if err != nil {
		return err
	}
	changed := false
	for _, d := range pre {
		if d.RemovedAt != nil {
			continue
		}
		expected, err := specsOf(d.Expected)
		if err != nil {
			return err
		}
		if next, _, _ := HeartbeatState(d.State, expected, by[d.GrantID]); next != d.State {
			changed = true
			break
		}
	}
	if !changed {
		s.touch(ctx, c.ID)
		return nil
	}
	tx, err := s.Pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	q := s.Q.WithTx(tx)
	if _, err := q.LockClientByID(ctx, c.ID); err != nil {
		return err
	}
	rows, err := q.ClientDeployments(ctx, &c.ID)
	if err != nil {
		return err
	}
	var events []audit.Event
	var transitions []DeploymentTransition
	var changedTo []string
	var remediateGrants []uuid.UUID
	pushRemediate := false
	for _, d := range rows {
		// A version-less deployment (C3) is still compared: its expected
		// file set (the ACME router file, or none) is version-independent,
		// so HeartbeatState's cur/expected/installed comparison works the
		// same as any other deployment.
		if d.RemovedAt != nil {
			continue
		}
		expected, err := specsOf(d.Expected)
		if err != nil {
			return err
		}
		next, missing, mismatched := HeartbeatState(d.State, expected, by[d.GrantID])
		if next == d.State {
			continue
		}
		installed, _ := json.Marshal(nonNilDigests(by[d.GrantID]))
		if err := q.SetDeploymentState(ctx, sqlcgen.SetDeploymentStateParams{GrantID: d.GrantID, State: next, Installed: installed, Error: ""}); err != nil {
			return err
		}
		events = append(events, deploymentEvent(c, d, next, "", missing, mismatched))
		changedTo = append(changedTo, next)
		if t, ok := transitionOf(c, d, next, ""); ok {
			transitions = append(transitions, t)
		}
		if next == stateDrift && d.AutoRemediate {
			remediateGrants = append(remediateGrants, d.GrantID)
			pushRemediate = pushRemediate || d.Delivery == "push"
		}
	}
	var revs []sqlcgen.BumpClientRevisionsRow
	if len(remediateGrants) > 0 {
		if err := q.BumpRedeploySeqs(ctx, uniq(remediateGrants)); err != nil {
			return err
		}
		if revs, err = s.bump(ctx, q, []uuid.UUID{c.ID}); err != nil {
			return err
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return err
	}
	for _, e := range events {
		s.audit(ctx, e)
	}
	for _, to := range changedTo {
		metrics.DeploymentTransitions.WithLabelValues("agent", to).Inc()
	}
	s.notifyTransitions(ctx, transitions)
	s.nudge(revs, map[uuid.UUID]bool{c.ID: pushRemediate})
	s.touch(ctx, c.ID)
	return nil
}

// storeRestartTargets keeps what the agent says it could restart (clipped, at
// most 200); it only informs the hook target picker and never grants anything.
func (s *Service) storeRestartTargets(ctx context.Context, id uuid.UUID, in []agentproto.RestartTarget) {
	out := make([]agentproto.RestartTarget, 0, len(in))
	for _, t := range in {
		if len(out) == 200 {
			break
		}
		if !delivery.RestartTargetRE.MatchString(t.Target) {
			continue
		}
		out = append(out, t)
	}
	b, _ := json.Marshal(out)
	if err := s.Q.SetClientRestartTargets(ctx, sqlcgen.SetClientRestartTargetsParams{ID: id, RestartTargets: b}); err != nil {
		s.log().Warn("agents: restart targets not stored", "client", id, "err", err)
	}
}

// storeFileWatch keeps the agent's file watcher health; an agent without a
// watcher sends none and leaves the stored value alone: a downgraded agent
// is rare, and a pull-mode agent says "pull mode" explicitly.
func (s *Service) storeFileWatch(ctx context.Context, id uuid.UUID, fw *agentproto.FileWatchStatus) {
	if fw == nil {
		return
	}
	active := fw.Active
	if err := s.Q.SetClientFileWatch(ctx, sqlcgen.SetClientFileWatchParams{ID: id, FileWatchActive: &active, FileWatchReason: clip(fw.Reason, 200)}); err != nil {
		s.log().Warn("agents: file watch status not stored", "client", id, "err", err)
	}
}

// hookSpecs builds each grant's agent hooks: its steps expanded in order
// (groups inline), keeping the exec and restart actions, the only kinds an
// agent runs.
func (s *Service) hookSpecs(ctx context.Context, rows []sqlcgen.ClientAssignmentsRow) (map[uuid.UUID][]agentproto.HookSpec, error) {
	parsed := make(map[uuid.UUID][]actions.Step, len(rows))
	var groupIDs, actionIDs []uuid.UUID
	for _, r := range rows {
		steps, err := actions.ParseSteps(r.Steps)
		if err != nil {
			continue
		}
		parsed[r.ID] = steps
		for _, st := range steps {
			if st.Group != nil {
				groupIDs = append(groupIDs, *st.Group)
			}
			if st.Action != nil {
				actionIDs = append(actionIDs, *st.Action)
			}
		}
	}
	groups := map[uuid.UUID][]uuid.UUID{}
	if len(groupIDs) > 0 {
		gs, err := s.Q.ActionGroupsByIDs(ctx, uniq(groupIDs))
		if err != nil {
			return nil, err
		}
		for _, g := range gs {
			groups[g.ID] = g.ActionIds
			actionIDs = append(actionIDs, g.ActionIds...)
		}
	}
	refs := map[uuid.UUID]actions.ActionRef{}
	if len(actionIDs) > 0 {
		as, err := s.Q.ActionsByIDs(ctx, uniq(actionIDs))
		if err != nil {
			return nil, err
		}
		for _, a := range as {
			refs[a.ID] = actions.ActionRef{ID: a.ID, Kind: a.Kind, Phase: a.Phase, Optional: a.Optional,
				TimeoutSeconds: int(a.TimeoutSeconds), Config: a.Config}
		}
	}
	lookup := func(id uuid.UUID) (actions.ActionRef, bool) { r, ok := refs[id]; return r, ok }
	out := make(map[uuid.UUID][]agentproto.HookSpec, len(parsed))
	for id, steps := range parsed {
		expanded, err := actions.Expand(steps, groups, lookup)
		if err != nil {
			continue // a dangling reference is skipped, as a deleted hook always was
		}
		for _, a := range expanded {
			if a.Kind != "exec" && a.Kind != "restart" {
				continue
			}
			var cfg struct {
				Argv        []string `json:"argv"`
				Target      string   `json:"target"`
				OncePerHost bool     `json:"oncePerHost"`
			}
			_ = json.Unmarshal(a.Config, &cfg)
			out[id] = append(out[id], agentproto.HookSpec{ID: a.ID, Phase: a.Phase, Argv: cfg.Argv, Kind: a.Kind, Target: cfg.Target, OncePerHost: cfg.OncePerHost, TimeoutSeconds: a.TimeoutSeconds})
		}
	}
	return out, nil
}
