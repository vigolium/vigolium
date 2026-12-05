package database

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
)

// PinnedRunConflict names why a caller-pinned agentic scan UUID was refused.
type PinnedRunConflict string

const (
	// PinnedRunOtherProject: the UUID names a run of another project.
	PinnedRunOtherProject PinnedRunConflict = "other_project"
	// PinnedRunOtherMode: the UUID names a run of another mode.
	PinnedRunOtherMode PinnedRunConflict = "other_mode"
	// PinnedRunFinished: the UUID names a run that already finished, and the
	// caller is not resuming it.
	PinnedRunFinished PinnedRunConflict = "finished"
)

// PinnedRunError reports that a pinned agentic scan UUID names an earlier run
// the caller may not reuse. The other project's UUID is deliberately not
// carried, so the message never discloses it.
type PinnedRunError struct {
	Conflict PinnedRunConflict
	UUID     string
	// ExistingMode and ExistingStatus describe the run the UUID names.
	ExistingMode   string
	ExistingStatus string
	// Mode is the mode of the run the caller wanted to start.
	Mode string
}

// Message renders the refusal with the caller's name for the pin: the CLI
// passes "--scan-uuid", the REST API "scan_uuid".
func (e *PinnedRunError) Message(pin string) string {
	switch e.Conflict {
	case PinnedRunOtherProject:
		return fmt.Sprintf("%s %s names an agentic scan of another project; omit %s or pick a new UUID", pin, e.UUID, pin)
	case PinnedRunOtherMode:
		return fmt.Sprintf("%s %s names an existing %q run, not a new %s run; omit %s or pick a new UUID", pin, e.UUID, e.ExistingMode, e.Mode, pin)
	default:
		return fmt.Sprintf("%s %s names a run that already finished (%s); omit %s or pick a new UUID", pin, e.UUID, e.ExistingStatus, pin)
	}
}

func (e *PinnedRunError) Error() string { return e.Message("scan UUID") }

// Is lets a cross-project refusal match ErrScanProjectMismatch, the error
// CreateAgenticScan returns for the same collision.
func (e *PinnedRunError) Is(target error) bool {
	return target == ErrScanProjectMismatch && e.Conflict == PinnedRunOtherProject
}

// CheckPinnedAgenticScan decides whether a new run of mode in projectUUID may
// use the caller-pinned uuid as its agentic_scans row. It is the one rule the
// CLI (--scan-uuid) and the REST agent endpoints (scan_uuid) both enforce.
//
// A UUID nobody has used is fine. So is a row another node created for this
// very run — same project, same mode, not finished — which is what pinning
// exists for (CreateAgenticScan is a get-or-create). Anything else names an
// earlier run: reusing it would append to that run's runtime.log, replace its
// output and rewrite its status, counts and usage. That returns a
// *PinnedRunError.
//
// When resuming is set (swarm --start-from / start_from), a finished run of
// the same project and mode may be re-entered. Another project's run, or a
// run of another mode, is refused all the same. A nil repo or empty uuid is
// always allowed; a failed lookup is returned as a plain error.
func CheckPinnedAgenticScan(ctx context.Context, repo *Repository, uuid, projectUUID, mode string, resuming bool) error {
	if repo == nil || uuid == "" {
		return nil
	}
	existing, err := repo.GetAgenticScan(ctx, uuid)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		return fmt.Errorf("look up agentic scan %s: %w", uuid, err)
	}
	want := defaultProjectUUID(projectUUID)
	pe := &PinnedRunError{UUID: uuid, ExistingMode: existing.Mode, ExistingStatus: existing.Status, Mode: mode}
	switch {
	case existing.ProjectUUID != want:
		pe.Conflict = PinnedRunOtherProject
	case existing.Mode != mode:
		pe.Conflict = PinnedRunOtherMode
	case !resuming && IsTerminalAgenticScanStatus(existing.Status):
		pe.Conflict = PinnedRunFinished
	default:
		return nil
	}
	return pe
}
