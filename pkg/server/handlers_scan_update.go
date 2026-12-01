package server

import (
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/gofiber/fiber/v3"

	"github.com/vigolium/vigolium/pkg/database"
)

// agenticScanPatch is the body of POST /api/agent/scans/:uuid/update. It
// accepts every agentic-scan field except the row's identity and creation
// metadata and session_dir, which model() clears.
type agenticScanPatch struct {
	database.AgenticScan
}

// model returns the update to apply to scanUUID. Cleared fields are zero, so
// the repository's OmitZero update does not touch those columns.
func (p agenticScanPatch) model(scanUUID string) *database.AgenticScan {
	run := p.AgenticScan
	// Identity and creation metadata: ID is an autoincrement PK with a distinct
	// UUID lookup key, so it must stay zero.
	run.ID = 0
	run.ProjectUUID = ""
	run.CreatedAt = time.Time{}
	// session_dir is the read root of the artifact and log endpoints. Only the
	// server (or the CLI that ran the scan) may record it.
	run.SessionDir = ""
	run.UUID = scanUUID
	return &run
}

// scanPatch is the body of POST /api/scans/:uuid/update: every native-scan
// field except the row's identity and creation metadata. A native scan has no
// session directory, so nothing else is cleared.
type scanPatch struct {
	database.Scan
}

func (p scanPatch) model(scanUUID string) *database.Scan {
	scan := p.Scan
	scan.ProjectUUID = ""
	scan.CreatedAt = time.Time{}
	scan.UUID = scanUUID
	// Stamp UpdatedAt so the row reflects the write — OmitZero would otherwise
	// skip it (the JSON body usually doesn't include updated_at).
	scan.UpdatedAt = time.Now().UTC()
	return &scan
}

// HandleUpdateScan handles POST /api/scans/:uuid/update — partially updates an
// existing native scan record. Fields omitted from the body are left unchanged.
// Immutable fields (uuid, project_uuid, created_at) are ignored if present in
// the request body — the UUID is taken from the path, and project ownership is
// validated against X-Project-UUID before the write.
func (h *Handlers) HandleUpdateScan(c fiber.Ctx) error {
	if h.db == nil {
		return respondError(c, fiber.StatusServiceUnavailable, ErrDatabaseRequired)
	}

	scanUUID := c.Params("uuid")
	if scanUUID == "" {
		return respondErrorMsg(c, fiber.StatusBadRequest, "missing uuid parameter")
	}

	projectUUID := getProjectUUID(c)
	existing, err := h.repo.GetScanByUUID(c.Context(), scanUUID)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return respondError(c, fiber.StatusNotFound, ErrScanNotFound)
		}
		return respondError(c, fiber.StatusInternalServerError, fmt.Errorf("failed to retrieve scan: %w", err))
	}
	// Hide cross-project existence: return 404 rather than 403.
	if existing.ProjectUUID != projectUUID {
		return respondError(c, fiber.StatusNotFound, ErrScanNotFound)
	}

	var patch scanPatch
	if err := c.Bind().JSON(&patch); err != nil {
		return respondError(c, fiber.StatusBadRequest, fmt.Errorf("invalid request body: %w", err))
	}

	if err := h.repo.UpdateScanPartial(c.Context(), patch.model(scanUUID)); err != nil {
		return respondError(c, fiber.StatusInternalServerError, fmt.Errorf("failed to update scan: %w", err))
	}

	updated, err := h.repo.GetScanByUUID(c.Context(), scanUUID)
	if err != nil {
		return respondError(c, fiber.StatusInternalServerError, fmt.Errorf("failed to retrieve updated scan: %w", err))
	}
	return c.JSON(updated)
}

// HandleUpdateAgenticScan handles POST /api/agent/scans/:uuid/update —
// partially updates an existing agentic scan record. Fields omitted from the
// body are left unchanged. Immutable fields (id, uuid, project_uuid,
// created_at) and session_dir are ignored if present in the request body.
func (h *Handlers) HandleUpdateAgenticScan(c fiber.Ctx) error {
	if h.db == nil {
		return respondError(c, fiber.StatusServiceUnavailable, ErrDatabaseRequired)
	}

	scanUUID := c.Params("uuid")
	if scanUUID == "" {
		return respondErrorMsg(c, fiber.StatusBadRequest, "missing uuid parameter")
	}

	projectUUID := getProjectUUID(c)
	existing, err := h.repo.GetAgenticScan(c.Context(), scanUUID)
	if err != nil {
		// GetAgenticScan wraps sql.ErrNoRows; treat any error as not-found
		// rather than 500 since the repo doesn't surface a richer signal.
		return respondError(c, fiber.StatusNotFound, ErrAgentNotFound)
	}
	if existing.ProjectUUID != projectUUID {
		return respondError(c, fiber.StatusNotFound, ErrAgentNotFound)
	}

	var patch agenticScanPatch
	if err := c.Bind().JSON(&patch); err != nil {
		return respondError(c, fiber.StatusBadRequest, fmt.Errorf("invalid request body: %w", err))
	}

	if err := h.repo.UpdateAgenticScan(c.Context(), patch.model(scanUUID)); err != nil {
		return respondError(c, fiber.StatusInternalServerError, fmt.Errorf("failed to update agentic scan: %w", err))
	}

	updated, err := h.repo.GetAgenticScan(c.Context(), scanUUID)
	if err != nil {
		return respondError(c, fiber.StatusInternalServerError, fmt.Errorf("failed to retrieve updated agentic scan: %w", err))
	}
	return c.JSON(updated)
}
