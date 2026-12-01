package cli

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"regexp"
	"runtime"
	"slices"
	"sort"
	"strings"
	"sync/atomic"
	"time"

	"github.com/spf13/cobra"
	"go.uber.org/zap"

	"github.com/vigolium/vigolium/internal/runner"
	"github.com/vigolium/vigolium/pkg/apicontract"
	"github.com/vigolium/vigolium/pkg/cli/internal/clicommon"
	"github.com/vigolium/vigolium/pkg/contract"
	"github.com/vigolium/vigolium/pkg/database"
	"github.com/vigolium/vigolium/pkg/procutil"
	"github.com/vigolium/vigolium/pkg/terminal"
)

// scanStopBy names who stopped this invocation's scan through a stop request
// ("" when nobody did); withFailOnGate reports it as the interrupt's cause.
var scanStopBy atomic.Value

// noteScanStopRequest records (or, with "", clears) the stop request that
// ended this invocation's scan.
func noteScanStopRequest(by string) { scanStopBy.Store(strings.TrimSpace(by)) }

// scanStopRequestedBy names who stopped this invocation's scan, "" for nobody.
func scanStopRequestedBy() string {
	v, _ := scanStopBy.Load().(string)
	return v
}

// interruptSelfOnStopRequest ends a direct scan-url / scan-request pass on a
// stop request by interrupting this process, exactly as Ctrl-C would: the
// invocation's one signal context stops the batch and every row is finalized
// as interrupted. Signalling our own pid is safe where signalling a recorded
// one is not. Where the platform cannot deliver os.Interrupt to itself
// (Windows) the request is still recorded and the invocation's context is
// cancelled directly, which is all the signal does on this path.
func interruptSelfOnStopRequest(req runner.StopRequest) {
	by := req.By
	if by == "" {
		by = "unknown"
	}
	noteScanStopRequest(by)
	if err := signalSelfInterrupt(); err != nil {
		// The platform cannot signal itself. On this path the signal only
		// cancels the invocation's context, so cancel it directly.
		if cancel := lightweightScanCancel.Load(); cancel != nil {
			(*cancel)()
		}
	}
}

// signalSelfInterrupt delivers os.Interrupt to this process. A variable so a
// test can stand in for a platform that cannot do it (Windows).
var signalSelfInterrupt = func() error {
	p, err := os.FindProcess(os.Getpid())
	if err != nil {
		return err
	}
	return p.Signal(os.Interrupt)
}

var (
	scanStopWait    bool
	scanStopTimeout time.Duration
)

var scanStopCmd = &cobra.Command{
	Use:   "stop <scan-uuid|prefix>",
	Short: "Ask a running scan to stop, or finalize one whose process is gone",
	Long: `Stop a native scan started by another process: a CLI scan, a scan the
REST server runs, or a -S/--db-isolate scan whose row lives in a scratch file.

The scan is not signalled. A stop request is written on the scan's row
(stop_requested_at) and, when the scan's session directory is on this host, a
stop sentinel is dropped next to its status.json. The running process checks
both with every heartbeat (every 10s), stops like a Ctrl-C, finalizes its row as
cancelled with stop_reason user_stopped, and exits 5 (interrupted).

A scan whose row still says running but whose process is gone (nothing written
for 2 minutes, or the pid is dead on this host) is finalized as abandoned
instead, like 'vigolium log ls --reap'. A scan that already finished is left as
it is (changed: false).

--wait polls until the scan acknowledges by finishing. If it does not within
--timeout, the result names its pid so you can interrupt it by hand
(kill -INT <pid>); nothing is ever signalled automatically.

Pause and resume are REST-only (POST /api/scans/<uuid>/pause|resume on the
server that runs the scan).`,
	Example: FormatExamples(
		"# Ask a scan to stop and wait for it to finish",
		"vigolium scan stop 7c0e1a2b --wait -j",
		"# Fire and forget",
		"vigolium scan stop 7c0e1a2b-…-uuid",
	),
	Args: cobra.ExactArgs(1),
	RunE: runScanStop,
}

var scanLsCmd = &cobra.Command{
	Use:     "ls",
	Aliases: []string{"list"},
	Short:   "List scan sessions (alias of 'vigolium log ls')",
	Long: `List native scan and agentic scan sessions, newest first, with their
liveness. The same command as 'vigolium log ls': same flags, same -j rows.`,
	Example: FormatExamples(
		"# Running and recent scans",
		"vigolium scan ls -j",
		"# Finalize scans whose process died",
		"vigolium scan ls --reap",
	),
	Args: cobra.NoArgs,
	RunE: runLogLs,
}

func init() {
	scanCmd.AddCommand(scanStopCmd)
	f := scanStopCmd.Flags()
	f.BoolVar(&scanStopWait, "wait", false, "Wait until the scan has finished (acknowledged the stop)")
	f.DurationVar(&scanStopTimeout, "timeout", 60*time.Second, "With --wait, how long to wait before giving up and naming the pid")

	// The alias shares log ls' flags (same variables), so the two cannot
	// drift. log.go's init has registered them by now: the files of a package
	// are initialized in name order.
	scanCmd.AddCommand(scanLsCmd)
	scanLsCmd.Flags().AddFlagSet(logLsCmd.Flags())

	registerCommandSchema(contract.Command{Name: "scan ls", Item: logRowView{}, Extras: logLsExtras{},
		Description: "Alias of log ls: native and agentic scan sessions with liveness; --reap adds reaped and status_files_removed."})
	registerCommandSchema(contract.Command{Name: "scan stop", Item: scanStopView{},
		Description: "The scan a stop was asked of: action stop_requested (the request was written on its row and/or session sentinel), reaped (its process was gone; finalized as abandoned) or already_finished (changed false). --wait adds acknowledged; a scan that does not stop in time is exit 1 wait_timeout with a manual kill hint."})
}

// scanStopView is the one item `scan stop -j` reports.
type scanStopView struct {
	ScanUUID string `json:"scan_uuid"`
	// Action: stop_requested | reaped | already_finished.
	Action string `json:"action"`
	// Status is the stored status after the action; EffectiveStatus is what
	// to act on (see scan status).
	Status          string `json:"status"`
	EffectiveStatus string `json:"effective_status"`
	// Via lists where the stop request was written: "db" (the row) and/or
	// "sentinel" (the session's stop file).
	Via         []string `json:"via"`
	RequestedBy string   `json:"requested_by,omitempty"`
	// Acknowledged is set under --wait: whether the scan finished in time.
	Acknowledged *bool  `json:"acknowledged,omitempty"`
	PID          int    `json:"pid,omitempty"`
	RunnerHost   string `json:"runner_host,omitempty"`
	// Hint is the manual fallback when the scan did not acknowledge.
	Hint string `json:"hint,omitempty"`
}

// Control actions `scan stop` and `agent cancel` report.
const (
	stopActionRequested       = "stop_requested"
	cancelActionRequested     = "cancel_requested"
	stopActionReaped          = "reaped"
	stopActionAlreadyFinished = "already_finished"
)

// stopRequester names this process as the asker of a stop request.
func stopRequester() string {
	who := "cli"
	if u := strings.TrimSpace(os.Getenv("USER")); u != "" {
		who += " " + u
	}
	if h, err := os.Hostname(); err == nil && h != "" {
		who += "@" + h
	}
	return fmt.Sprintf("%s (pid %d)", who, os.Getpid())
}

func runScanStop(cmd *cobra.Command, args []string) error {
	defer syncLogger()
	defer closeDatabaseOnExit()

	if scanStopTimeout < 0 {
		return usageErrorf("--timeout must not be negative (got %s)", scanStopTimeout)
	}
	ref := strings.TrimSpace(args[0])
	if ref == "" {
		return usageErrorf("scan stop needs a scan UUID or a unique prefix of one")
	}
	settings, err := clicommon.LoadSettings(globalConfig)
	if err != nil {
		return err
	}
	sessionsDir := settings.ScanningStrategy.ScanLogs.EffectiveSessionsDir()
	ctx := context.Background()
	t, err := openRunTarget(ctx, "scans", sessionsDir, ref)
	if err != nil {
		return err
	}
	uuid, repo := t.uuid, t.repo

	reader := &scanStatusReader{repo: repo, sessionsDir: sessionsDir}
	view, err := reader.read(ctx, uuid)
	if err != nil {
		return err
	}
	if err := t.inProject(view.ProjectUUID, apicontract.CodeScanNotFound, "scan"); err != nil {
		return err
	}

	out := scanStopView{ScanUUID: uuid, Via: []string{}, PID: view.PID, RunnerHost: view.RunnerHost}
	changed := false
	switch view.EffectiveStatus {
	case effStatusRunning:
		by := stopRequester()
		out.Action, out.RequestedBy = stopActionRequested, by
		if repo != nil && slices.Contains(view.Source, "db") {
			ok, err := repo.RequestScanStop(ctx, uuid, by)
			if err != nil {
				return fmt.Errorf("record the stop request on scan %s: %w", uuid, err)
			}
			if ok {
				out.Via = append(out.Via, "db")
			}
		}
		if _, err := runner.WriteStopSentinel(sessionsDir, uuid, by); err == nil {
			out.Via = append(out.Via, "sentinel")
		}
		if len(out.Via) == 0 {
			return fmt.Errorf("could not deliver a stop request to scan %s: its row is not in this store and its session directory is not on this host", uuid)
		}
		changed = true
	case effStatusAbandoned:
		out.Action = stopActionReaped
		if repo == nil || !slices.Contains(view.Source, "db") {
			out.Action = stopActionAlreadyFinished
			out.Hint = "the scan's process is gone and its row is not in this store; nothing to stop"
			break
		}
		row, err := repo.GetScanByUUID(ctx, uuid)
		if err != nil {
			return err
		}
		var last time.Time
		if view.Liveness.LastWriteAt != nil {
			last, _ = time.Parse(time.RFC3339Nano, *view.Liveness.LastWriteAt)
		}
		ok, err := repo.ReapAbandonedScan(ctx, row, last)
		if err != nil {
			return fmt.Errorf("finalize abandoned scan %s: %w", uuid, err)
		}
		changed = ok
		if ok {
			out.Via = append(out.Via, "db")
		}
	default:
		out.Action = stopActionAlreadyFinished
	}

	var waitErr error
	if out.Action == stopActionRequested && scanStopWait {
		w := &scanWaiter{
			uuid:          uuid,
			probe:         func(ctx context.Context) (*scanStatusView, error) { return reader.read(ctx, uuid) },
			clock:         realWaitClock{},
			timeout:       scanStopTimeout,
			poll:          time.Second,
			notFoundGrace: 0,
		}
		final, err := w.wait(ctx)
		ack := err == nil
		out.Acknowledged = &ack
		if final != nil {
			view = final
		}
		if !ack {
			out.Hint = stopFallbackHint(view)
			waitErr = clicommon.CLIError{
				Err:  fmt.Errorf("scan %s did not stop within --timeout %s", uuid, scanStopTimeout),
				Code: apicontract.CodeWaitTimeout,
				Hint: out.Hint,
			}
		}
	}

	// Re-read so the reported status is the one after the action.
	if after, err := reader.read(ctx, uuid); err == nil {
		view = after
	}
	out.Status, out.EffectiveStatus = view.Status, view.EffectiveStatus
	if out.PID == 0 {
		out.PID, out.RunnerHost = view.PID, view.RunnerHost
	}

	if globalJSON {
		if err := emitMutation(cmd, "", mutationResult{
			Changed: changed,
			Action:  out.Action,
			Items:   out,
			Query:   []string{"scan", "status", uuid},
		}); err != nil {
			return err
		}
		return waitErr
	}
	printScanStopHuman(out)
	return waitErr
}

// stopFallbackHint is the manual step when a scan did not acknowledge a stop
// request: interrupt its process by hand, when it runs on this host.
func stopFallbackHint(v *scanStatusView) string {
	host, _ := os.Hostname()
	return stopFallbackHintFor(runtime.GOOS, host, v)
}

// stopFallbackHintFor is stopFallbackHint for the OS goos and this host's name.
func stopFallbackHintFor(goos, host string, v *scanStatusView) string {
	if v != nil && v.PID > 0 && (v.RunnerHost == "" || v.RunnerHost == host) {
		if goos == "windows" {
			return fmt.Sprintf("end it by hand: %s (check `%s` first: the pid is what the scan recorded; this ends it at once, without the graceful stop Ctrl-C gives)",
				procutil.InterruptCommand(goos, v.PID), procutil.InspectCommand(goos, v.PID))
		}
		return fmt.Sprintf("interrupt it by hand: %s (check `%s` first: the pid is what the scan recorded)",
			procutil.InterruptCommand(goos, v.PID), procutil.InspectCommand(goos, v.PID))
	}
	if v != nil && v.RunnerHost != "" {
		return fmt.Sprintf("the scan runs on %s; interrupt its process there (pid %d)", v.RunnerHost, v.PID)
	}
	return "the request stays on the row; the scan stops at its next heartbeat"
}

func printScanStopHuman(v scanStopView) {
	if globalSilent {
		return
	}
	switch v.Action {
	case stopActionRequested:
		fmt.Printf("%s stop requested for scan %s (via %s)\n", terminal.InfoSymbol(), v.ScanUUID, strings.Join(v.Via, ", "))
		if v.Acknowledged != nil && *v.Acknowledged {
			fmt.Printf("%s scan %s is %s\n", terminal.SuccessSymbol(), v.ScanUUID, v.EffectiveStatus)
		} else if v.Acknowledged == nil {
			fmt.Printf("  it stops at its next heartbeat (≤10s); wait for it: vigolium scan wait %s\n", v.ScanUUID)
		}
	case stopActionReaped:
		fmt.Printf("%s scan %s was abandoned (its process is gone); finalized as failed, stop_reason abandoned\n", terminal.InfoSymbol(), v.ScanUUID)
	default:
		fmt.Printf("%s scan %s is not running (%s); nothing to stop\n", terminal.InfoSymbol(), v.ScanUUID, v.EffectiveStatus)
	}
	if v.Hint != "" {
		fmt.Printf("  %s\n", v.Hint)
	}
}

// runTarget is the run a control verb (scan stop, agent cancel) acts on.
type runTarget struct {
	uuid string
	// repo is nil when the shared store cannot be opened: only the session
	// sentinel can carry the request then.
	repo        *database.Repository
	projectUUID string
}

// openRunTarget opens the shared store with write intent (the request is a
// write) and resolves ref against table and the session directories under
// sessionsDir, within the active project.
func openRunTarget(ctx context.Context, table, sessionsDir, ref string) (runTarget, error) {
	var t runTarget
	var db *database.DB
	if d, err := getDB(); err == nil {
		db, t.repo = d, database.NewRepository(d)
	} else {
		zap.L().Debug("database unavailable; only the session sentinel can be written", zap.String("table", table), zap.Error(err))
	}
	if t.repo != nil && !statelessReadRequested() {
		var err error
		if t.projectUUID, err = resolveProjectUUID(); err != nil {
			return t, err
		}
	}
	var err error
	t.uuid, err = resolveRunRef(ctx, db, t.projectUUID, ref, func(prefix string) []string {
		return sessionDirsWithPrefix(sessionsDir, prefix)
	}, table)
	return t, err
}

// inProject is the not-found error (code) for a run whose row belongs to
// another project than the one the command is scoped to; nil otherwise.
func (t runTarget) inProject(runProject string, code apicontract.ErrorCode, noun string) error {
	if runProject == "" || t.projectUUID == "" || runProject == t.projectUUID {
		return nil
	}
	return codedErrorf(code, "no %s %s in this project (it belongs to project %s; pass --project-uuid to act on it)", noun, t.uuid, runProject)
}

// runRefShape is what a run reference may contain: a UUID or a prefix of one.
var runRefShape = regexp.MustCompile(`^[0-9a-fA-F-]+$`)

// resolveRunRef resolves a run reference — a full UUID, or a unique prefix of
// at least database.MinUUIDPrefix characters — against tables ("scans" and/or
// "agentic_scans") within projectUUID ("" reads across projects). extra lists
// further candidates for a prefix from outside the store (session directories
// of scratch-database runs). A full UUID is returned as is: whether it exists
// is the caller's question. A table whose lookup fails is skipped while
// another one answers (a store without the agentic table still resolves
// native scans).
func resolveRunRef(ctx context.Context, db *database.DB, projectUUID, ref string, extra func(prefix string) []string, tables ...string) (string, error) {
	ref = strings.ToLower(strings.TrimSpace(ref))
	if scanUUIDShape.MatchString(ref) {
		return ref, nil
	}
	if !runRefShape.MatchString(ref) {
		return "", usageErrorf("%q is not a run UUID or a UUID prefix", ref)
	}
	if len(ref) < database.MinUUIDPrefix {
		return "", usageErrorf("UUID prefix %q is too short: give at least %d characters", ref, database.MinUUIDPrefix)
	}
	return matchRunPrefix(ctx, db, projectUUID, ref, extra, tables...)
}

// matchRunPrefix is resolveRunRef's lookup of an already validated prefix.
func matchRunPrefix(ctx context.Context, db *database.DB, projectUUID, ref string, extra func(prefix string) []string, tables ...string) (string, error) {
	seen := map[string]bool{}
	var matches []string
	add := func(u string) {
		if u != "" && !seen[u] {
			seen[u] = true
			matches = append(matches, u)
		}
	}
	if db != nil {
		repo := database.NewRepository(db)
		var lookupErr error
		answered := false
		for _, table := range tables {
			full, candidates, err := repo.ResolveUUIDPrefix(ctx, table, projectUUID, ref)
			switch {
			case errors.Is(err, sql.ErrNoRows):
			case err != nil:
				lookupErr = err
				continue
			case full != "":
				add(full)
			default:
				for _, u := range candidates {
					add(u)
				}
			}
			answered = true
		}
		if !answered && lookupErr != nil {
			return "", fmt.Errorf("look up %q: %w", ref, lookupErr)
		}
	}
	if extra != nil {
		for _, u := range extra(ref) {
			add(u)
		}
	}
	switch len(matches) {
	case 0:
		code := apicontract.CodeScanNotFound
		if slices.Contains(tables, "agentic_scans") {
			code = apicontract.CodeNotFound
		}
		return "", codedErrorf(code, "no run matches %q", ref)
	case 1:
		return matches[0], nil
	}
	sort.Strings(matches)
	return "", clicommon.CLIError{
		Err:  fmt.Errorf("UUID prefix %q matches %d runs: %s", ref, len(matches), strings.Join(matches, ", ")),
		Code: apicontract.CodeAmbiguousID,
		Hint: "give more characters of the UUID",
	}
}

// sessionDirsWithPrefix lists the session directories under sessionsDir whose
// name starts with prefix: the runs on this host, including scratch-database
// runs whose row no shared store holds.
func sessionDirsWithPrefix(sessionsDir, prefix string) []string {
	entries, err := os.ReadDir(sessionsDir)
	if err != nil {
		return nil
	}
	var out []string
	for _, e := range entries {
		if e.IsDir() && strings.HasPrefix(strings.ToLower(e.Name()), prefix) && scanUUIDShape.MatchString(e.Name()) {
			out = append(out, e.Name())
		}
	}
	return out
}
