package database

import (
	"context"
	"fmt"
)

// SweepPagesByScore returns the pages a probe sweep stored, highest
// surface_score first (first stored first among equals), with only the columns
// that rank and tell them apart.
func (r *Repository) SweepPagesByScore(ctx context.Context, projectUUID, scanUUID string) ([]*HTTPRecord, error) {
	var rows []*HTTPRecord
	err := r.db.NewSelect().Model(&rows).
		Column("uuid", "scheme", "hostname", "port", "status_code", "response_title", "response_norm_hash", "response_shape", "remarks", "surface_score").
		Where("project_uuid = ?", defaultProjectUUID(projectUUID)).
		Where("scan_uuid = ?", scanUUID).
		Where("source = ?", RecordSourceProbe).
		Where("has_response = ?", true).
		OrderExpr("surface_score DESC, created_at ASC, uuid ASC").
		Scan(ctx)
	if err != nil {
		return nil, fmt.Errorf("list sweep pages: %w", err)
	}
	return rows, nil
}
