package cli

import (
	"fmt"
	"os"
	"runtime"
	"time"

	"github.com/spf13/cobra"
	"github.com/vigolium/vigolium/internal/scratch"
	"github.com/vigolium/vigolium/pkg/terminal"
)

var (
	tmpCleanMaxAge time.Duration
	tmpCleanDryRun bool
)

// tmpCleanCandidateCap bounds the paths a --dry-run reports, so a backlog of six
// figures does not become a document of six figures.
const tmpCleanCandidateCap = 200

// tmpCleanHumanCandidates is how many candidate paths the human dry-run output
// prints before summarising the rest.
const tmpCleanHumanCandidates = 20

var kitTmpCleanCmd = &cobra.Command{
	Use:   "tmp-clean",
	Short: "Remove vigolium scratch left in the system temp directory",
	Long: `Remove the temporary scratch vigolium left behind in the system temp directory.

Every scan now allocates its scratch under one root and removes the whole thing
on exit, so a run that finishes - or is interrupted - cleans up after itself.
This command is for what is already there: scratch from runs that were killed,
and the loose per-store directories versions before the scratch root allocated
straight into the temp directory.

That backlog can be very large. One workstation had accumulated 71,614 leftover
dedup directories totalling 108 GB, which is also a startup cost: vigolium's own
dependencies sweep the whole temp directory at startup, so the litter made every
invocation slower in proportion to how much of it there was.

Only names vigolium itself allocates are touched. A scratch directory held
by a running scan is never taken, whatever --max-age says. The loose
entries older versions left directly in the temp directory carry no owner
to check: for them --max-age is the only guard, so --max-age 0 removes all
of them. Use --dry-run first.

Examples:
  vigolium kit tmp-clean                   # collect scratch idle for 6h or more
  vigolium kit tmp-clean --dry-run         # list what would be removed
  vigolium kit tmp-clean --max-age 0       # collect everything not currently held
  vigolium kit tmp-clean -j                # the same, as JSON`,
	Args: cobra.NoArgs,
	RunE: runKitTmpClean,
}

func init() {
	kitCmd.AddCommand(kitTmpCleanCmd)
	kitTmpCleanCmd.Flags().DurationVar(&tmpCleanMaxAge, "max-age", scratch.DefaultMaxAge,
		"Only remove scratch untouched for at least this long (0 removes everything not held by a running scan)")
	kitTmpCleanCmd.Flags().BoolVar(&tmpCleanDryRun, "dry-run", false,
		"List what would be removed, without removing anything")
}

type kitTmpCleanResult struct {
	TempDir  string `json:"temp_dir"`
	Root     string `json:"scratch_root"`
	Abandnd  int    `json:"abandoned_removed"`
	Legacy   int    `json:"legacy_removed"`
	Total    int    `json:"total_removed"`
	Duration string `json:"duration"`
	// Candidates lists the paths a --dry-run would remove, capped at
	// tmpCleanCandidateCap; CandidatesTruncated says the cap cut the list.
	Candidates          []string `json:"candidates,omitempty"`
	CandidatesTruncated bool     `json:"candidates_truncated,omitempty"`
}

// tmpCleanValidate rejects ages the sweep must not be given.
func tmpCleanValidate(maxAge time.Duration, goos string) error {
	if maxAge < 0 {
		return usageErrorf("--max-age must not be negative, got %s", maxAge)
	}
	if maxAge == 0 && goos == "windows" {
		return usageErrorf("--max-age 0 is refused on Windows: there is no liveness check there, so it would remove the scratch of scans that are still running; pass a positive age")
	}
	return nil
}

// tmpCleanRun sweeps (or, for a dry run, lists) and returns the result.
func tmpCleanRun(maxAge time.Duration, dryRun bool) (kitTmpCleanResult, error) {
	started := time.Now()
	result := kitTmpCleanResult{TempDir: os.TempDir(), Root: scratch.Root()}

	// Abandoned process directories first: cheap, and it is the case that
	// recurs. The legacy pass walks the whole temp directory and is the one
	// that can take a while on a large backlog.
	if dryRun {
		rootPaths, err := scratch.PlanRoot(maxAge)
		if err != nil {
			return result, fmt.Errorf("could not read the scratch root: %w", err)
		}
		legacyPaths, err := scratch.PlanLegacy(maxAge)
		if err != nil {
			return result, fmt.Errorf("could not read the temp directory: %w", err)
		}
		result.Abandnd, result.Legacy = len(rootPaths), len(legacyPaths)
		all := append(rootPaths, legacyPaths...)
		if len(all) > tmpCleanCandidateCap {
			all, result.CandidatesTruncated = all[:tmpCleanCandidateCap], true
		}
		result.Candidates = all
	} else {
		abandoned, err := scratch.SweepRoot(maxAge)
		if err != nil {
			return result, fmt.Errorf("could not sweep the scratch root: %w", err)
		}
		legacy, err := scratch.SweepLegacy(maxAge)
		if err != nil {
			return result, fmt.Errorf("could not sweep the temp directory: %w", err)
		}
		result.Abandnd, result.Legacy = abandoned, legacy
	}

	result.Total = result.Abandnd + result.Legacy
	result.Duration = time.Since(started).Round(time.Millisecond).String()
	return result, nil
}

func runKitTmpClean(cmd *cobra.Command, args []string) error {
	if err := tmpCleanValidate(tmpCleanMaxAge, runtime.GOOS); err != nil {
		return err
	}
	result, err := tmpCleanRun(tmpCleanMaxAge, tmpCleanDryRun)
	if err != nil {
		return err
	}

	if globalJSON {
		return emitMutation(cmd, ".", mutationResult{
			Changed: result.Total > 0,
			Action:  "delete",
			DryRun:  tmpCleanDryRun,
			Items:   result,
		})
	}

	if tmpCleanDryRun {
		fmt.Fprintf(os.Stderr, "  %s Would remove %s scratch entr%s from %s %s\n",
			terminal.SuccessSymbol(),
			terminal.Orange(fmt.Sprintf("%d", result.Total)),
			plural(result.Total, "y", "ies"),
			terminal.Cyan(result.TempDir),
			terminal.Gray("(dry run)"))
		shown := result.Candidates
		if len(shown) > tmpCleanHumanCandidates {
			shown = shown[:tmpCleanHumanCandidates]
		}
		for _, path := range shown {
			fmt.Fprintf(os.Stderr, "    %s\n", path)
		}
		if more := result.Total - len(shown); more > 0 {
			fmt.Fprintf(os.Stderr, "    … and %d more\n", more)
		}
		return nil
	}

	fmt.Fprintf(os.Stderr, "  %s Removed %s scratch entr%s from %s %s\n",
		terminal.SuccessSymbol(),
		terminal.Orange(fmt.Sprintf("%d", result.Total)),
		plural(result.Total, "y", "ies"),
		terminal.Cyan(result.TempDir),
		terminal.Gray("in "+result.Duration))
	if result.Total > 0 {
		fmt.Fprintf(os.Stderr, "    %s abandoned by interrupted runs, %s left by versions before the scratch root\n",
			terminal.Orange(fmt.Sprintf("%d", result.Abandnd)),
			terminal.Orange(fmt.Sprintf("%d", result.Legacy)))
	}
	return nil
}
