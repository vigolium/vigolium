package database

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
)

// scenarioBatchKeepsEveryColumn: a batch whose first record holds column
// defaults must store the other records' own values.
func scenarioBatchKeepsEveryColumn(t *testing.T, db *DB) {
	ctx := context.Background()
	repo := NewRepository(db)
	at := time.Date(2024, 5, 6, 7, 8, 9, 0, time.UTC)

	for name, save := range map[string]func(context.Context, []*HTTPRecord) ([]string, error){
		"SaveRecordsBatch":             repo.SaveRecordsBatch,
		"SaveRecordsBatchSkipExisting": repo.SaveRecordsBatchSkipExisting,
	} {
		t.Run(name, func(t *testing.T) {
			record := func(path string) *HTTPRecord {
				return &HTTPRecord{
					UUID: uuid.NewString(), Scheme: "http", Hostname: "batch.test", Port: 80,
					Method: "GET", Path: path, URL: "http://batch.test" + path,
					HTTPVersion: "HTTP/1.1", RequestHash: uuid.NewString(),
					RawRequest: []byte("GET " + path + " HTTP/1.1\r\nHost: batch.test\r\n\r\n"),
				}
			}
			bare, full := record("/bare"), record("/full")
			full.HasResponse, full.IsAuthenticated, full.ChainTruncated = true, true, true
			full.StatusCode = 200
			full.RawResponse = []byte("HTTP/1.1 200 OK\r\n\r\nhi")
			full.SentAt, full.CreatedAt = at, at

			uuids, err := save(ctx, []*HTTPRecord{bare, full})
			require.NoError(t, err)
			require.ElementsMatch(t, []string{bare.UUID, full.UUID}, uuids)

			got, err := repo.GetRecordByUUID(ctx, full.UUID)
			require.NoError(t, err)
			require.True(t, got.HasResponse, "has_response")
			require.True(t, got.IsAuthenticated, "is_authenticated")
			require.True(t, got.ChainTruncated, "chain_truncated")
			require.Equal(t, 200, got.StatusCode)
			require.True(t, at.Equal(got.SentAt), "sent_at = %v", got.SentAt)
			require.True(t, at.Equal(got.CreatedAt), "created_at = %v", got.CreatedAt)

			got, err = repo.GetRecordByUUID(ctx, bare.UUID)
			require.NoError(t, err)
			require.False(t, got.HasResponse)
			require.WithinDuration(t, time.Now(), got.CreatedAt, 24*time.Hour, "default created_at")
		})
	}
}
