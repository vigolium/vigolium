package cli

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/spf13/cobra"
	"github.com/vigolium/vigolium/internal/atomicfile"
	"github.com/vigolium/vigolium/pkg/apicontract"
	"github.com/vigolium/vigolium/pkg/storage"
	"github.com/vigolium/vigolium/pkg/terminal"
)

var storageResultsCmd = &cobra.Command{
	Use:   "results <scan-uuid>",
	Short: "Download the result bundle for a scan",
	Long:  "Download the results.tar.gz for a native or agentic scan run. Tries native-scans/<uuid> first, then agentic-scans/<uuid>, matching GET /api/storage/results/:scan-uuid.",
	Args:  cobra.ExactArgs(1),
	RunE:  runStorageResults,
}

func init() {
	storageResultsCmd.Flags().StringP("output", "o", "", "Write to this file (default: results-<uuid>.tar.gz in cwd)")
	storageCmd.AddCommand(storageResultsCmd)
}

func runStorageResults(cmd *cobra.Command, args []string) error {
	defer closeDatabaseOnExit()

	sc, projectUUID, err := openStorageClient()
	if err != nil {
		return err
	}
	scanUUID := args[0]
	if _, err := storage.ValidateKey(scanUUID); err != nil {
		return usageErrorf("invalid scan UUID: %w", err)
	}

	output, _ := cmd.Flags().GetString("output")
	if output == "" {
		output = fmt.Sprintf("results-%s.tar.gz", scanUUID)
	}

	keys := []string{
		storage.NativeScanResultKey(scanUUID),
		storage.AgenticScanResultKey(scanUUID),
	}

	var lastErr error
	for _, key := range keys {
		reader, err := sc.Download(context.Background(), projectUUID, key)
		if err != nil {
			lastErr = err
			continue
		}
		defer func() { _ = reader.Close() }()

		if err := writeDownloadedFile(output, reader); err != nil {
			return codedErrorf(apicontract.CodeExportFailed, "write %s: %w", output, err)
		}

		abs, _ := filepath.Abs(output)
		fmt.Fprintf(os.Stderr, "%s Downloaded %s → %s\n",
			terminal.SuccessSymbol(), terminal.Cyan(key), terminal.Gray(abs))
		if globalJSON {
			view := storageObjectView{Key: key, Path: abs}
			if fi, statErr := os.Stat(abs); statErr == nil {
				view.Size = fi.Size()
			}
			return emitMutation(cmd, "", mutationResult{
				Changed: true,
				Action:  "download",
				Items:   []storageObjectView{view},
				Extra:   map[string]any{"scan_uuid": scanUUID},
			}, withProjectScope(projectUUID))
		}
		return nil
	}

	if lastErr == nil {
		lastErr = errors.New("not found")
	}
	return fmt.Errorf("no results found for scan %s: %w", scanUUID, lastErr)
}

// writeDownloadedFile stages r beside dst and renames it into place, so a
// download that fails part-way leaves whatever was at dst untouched instead of
// a truncated archive.
func writeDownloadedFile(dst string, r io.Reader) error {
	return atomicfile.WriteFile(dst, 0o666, func(w *bufio.Writer) error {
		_, err := io.Copy(w, r)
		return err
	})
}
