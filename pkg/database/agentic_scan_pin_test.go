package database

import (
	"context"
	"errors"
	"strings"
	"testing"
)

// CheckPinnedAgenticScan is the one --scan-uuid / scan_uuid rule the CLI and
// the REST agent endpoints share. The CLI's own tests cover its wrapping; this
// pins the decision table and the error's shape.
func TestCheckPinnedAgenticScan(t *testing.T) {
	db := newTestDB(t)
	repo := NewRepository(db)
	ctx := context.Background()
	const other = "11111111-1111-4111-8111-111111111111"
	for _, run := range []*AgenticScan{
		{UUID: "swarm-live", ProjectUUID: DefaultProjectUUID, Mode: "swarm", Status: "running"},
		{UUID: "swarm-done", ProjectUUID: DefaultProjectUUID, Mode: "swarm", Status: "completed"},
		{UUID: "swarm-other", ProjectUUID: other, Mode: "swarm", Status: "running"},
	} {
		if err := repo.CreateAgenticScan(ctx, run); err != nil {
			t.Fatalf("seed %s: %v", run.UUID, err)
		}
	}

	cases := []struct {
		name, uuid, project, mode string
		resuming                  bool
		want                      PinnedRunConflict // "" = allowed
	}{
		{"nil-safe empty uuid", "", "", "swarm", false, ""},
		{"fresh uuid", "fresh", "", "swarm", false, ""},
		{"pre-created row, empty project means default", "swarm-live", "", "swarm", false, ""},
		{"finished", "swarm-done", DefaultProjectUUID, "swarm", false, PinnedRunFinished},
		{"finished, resuming", "swarm-done", DefaultProjectUUID, "swarm", true, ""},
		{"other mode", "swarm-live", DefaultProjectUUID, "audit", false, PinnedRunOtherMode},
		{"other mode, resuming", "swarm-done", DefaultProjectUUID, "audit", true, PinnedRunOtherMode},
		{"other project, resuming", "swarm-other", DefaultProjectUUID, "swarm", true, PinnedRunOtherProject},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := CheckPinnedAgenticScan(ctx, repo, tc.uuid, tc.project, tc.mode, tc.resuming)
			if tc.want == "" {
				if err != nil {
					t.Fatalf("want allowed, got %v", err)
				}
				return
			}
			var pe *PinnedRunError
			if !errors.As(err, &pe) {
				t.Fatalf("want *PinnedRunError, got %v", err)
			}
			if pe.Conflict != tc.want {
				t.Errorf("conflict = %q, want %q", pe.Conflict, tc.want)
			}
			if got := errors.Is(err, ErrScanProjectMismatch); got != (tc.want == PinnedRunOtherProject) {
				t.Errorf("errors.Is(ErrScanProjectMismatch) = %v", got)
			}
			msg := pe.Message("scan_uuid")
			if !strings.HasPrefix(msg, "scan_uuid "+tc.uuid+" ") || strings.Contains(msg, other) {
				t.Errorf("message %q must name the pin and never the other project", msg)
			}
		})
	}

	if err := CheckPinnedAgenticScan(ctx, nil, "swarm-done", "", "swarm", false); err != nil {
		t.Errorf("nil repo must allow: %v", err)
	}
}
