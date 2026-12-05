package tool

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/vigolium/vigolium/pkg/procutil"
)

// maxBashCapture bounds how much combined stdout+stderr the bash tool retains in
// memory. Output beyond this is drained from the pipe (so the command never
// blocks on a full pipe) but discarded from the captured result.
const maxBashCapture = 1 << 20 // 1 MiB

// Catastrophic patterns match on a single shell *segment* (a piece
// between separators like `;`, `&&`, `||`, `|`, or newline). Segmenting
// first avoids false positives on things like `echo "rm -rf /"` or
// `git log --grep="rm -rf /"`, where the dangerous text is an argument
// to a benign command, not an actual invocation.
//
// Each pattern must describe a command a reasonable human would never
// type on purpose. When in doubt, let it through — olium is yolo by
// default and only hard-rejects nuclear patterns.
var catastrophicSegmentPatterns = []*regexp.Regexp{
	// rm -rf / (trailing whitespace or end)
	regexp.MustCompile(`^\s*(?:sudo\s+)?rm\s+(?:-[a-zA-Z]*[rRfF][a-zA-Z]*\s+)+/\s*$`),
	// rm -rf /* / rm -rf /anything-at-root (glob pattern or bare path at root)
	regexp.MustCompile(`^\s*(?:sudo\s+)?rm\s+(?:-[a-zA-Z]*[rRfF][a-zA-Z]*\s+)+/\*`),
	// rm -rf ~ / ~/ / ~/* / $HOME / ${HOME} / $HOME/ / $HOME/*
	regexp.MustCompile(`^\s*(?:sudo\s+)?rm\s+(?:-[a-zA-Z]*[rRfF][a-zA-Z]*\s+)+(?:~|~/|~/\*|\$HOME|\$\{HOME\}|\$HOME/|\$HOME/\*)\s*$`),
	// Fork bomb
	regexp.MustCompile(`:\(\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:`),
	// dd writing to a whole block device
	regexp.MustCompile(`^\s*(?:sudo\s+)?dd\b[^;&|]*\bof=/dev/(?:sd[a-z]|nvme\d+n\d+|disk\d+)\b`),
	// mkfs against a real device
	regexp.MustCompile(`^\s*(?:sudo\s+)?mkfs(?:\.[a-zA-Z0-9]+)?\s+/dev/(?:sd[a-z]|nvme\d+n\d+|disk\d+)\b`),
	// Shell-redirect overwrite of a block device
	regexp.MustCompile(`>\s*/dev/(?:sd[a-z]|nvme\d+n\d+|disk\d+)\b`),
}

// segmentSeparators splits a command string into top-level segments.
// Imperfect (doesn't respect quoting), but good enough to eliminate the
// common false positives where dangerous text appears inside quotes or
// as an argument to echo/printf.
var segmentSeparators = regexp.MustCompile(`[;\n]|&&|\|\||\|`)

// forkBombPattern matches the classic :(){ :|:& };: shell fork bomb.
// We run this against the full command because its internal `|` and `;`
// would otherwise fragment it.
var forkBombPattern = regexp.MustCompile(`:\s*\(\s*\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:`)

// IsCatastrophic reports whether cmd contains any catastrophic invocation.
// Exported so other layers (server API, future REST endpoints) can reuse
// the policy.
func IsCatastrophic(cmd string) bool {
	if forkBombPattern.MatchString(cmd) {
		return true
	}
	for _, seg := range segmentSeparators.Split(cmd, -1) {
		seg = strings.TrimSpace(seg)
		if seg == "" {
			continue
		}
		for _, re := range catastrophicSegmentPatterns {
			if re.MatchString(seg) {
				return true
			}
		}
	}
	return false
}

// BashEnvBuilder returns the complete environment ("KEY=value" entries) a bash
// tool command runs with. See SetBashEnvBuilder.
type BashEnvBuilder func() []string

var (
	bashEnvMu      sync.RWMutex
	bashEnvBuilder BashEnvBuilder
)

// SetBashEnvBuilder installs the process-wide environment builder for the bash
// tool; nil restores plain inheritance of the process environment.
//
// The CLI installs one that pins the commands the agent shells out to onto this
// process's own context: `vigolium` on PATH resolves to the running binary (not
// whatever install a login profile puts first), and the database, project and
// config the parent resolved travel as VIGOLIUM_DB / VIGOLIUM_DB_PATH,
// VIGOLIUM_PROJECT_UUID and VIGOLIUM_CONFIG. Without it a child `vigolium
// finding` opened the default database and project and reported another
// engagement's data. It is process-wide rather than per-tool because that
// context is a property of the process, and every tool registry the agent
// builds (autopilot, swarm phases, query) must agree on it.
func SetBashEnvBuilder(b BashEnvBuilder) {
	bashEnvMu.Lock()
	bashEnvBuilder = b
	bashEnvMu.Unlock()
}

// bashEnv returns the environment for the next command, nil to inherit.
func bashEnv() []string {
	bashEnvMu.RLock()
	b := bashEnvBuilder
	bashEnvMu.RUnlock()
	if b == nil {
		return nil
	}
	return b()
}

// NewBash constructs the bash tool. The tool runs commands without prompting
// (yolo-by-default). Commands matching IsCatastrophic are rejected outright.
// approve is retained in the signature for future use (e.g., plugin-installed
// tools that want their own approval layer) but the built-in bash never calls
// it.
func NewBash(approve ApprovalFn) Tool { return &bashTool{} }

type bashTool struct{}

func (*bashTool) Name() string     { return "bash" }
func (*bashTool) Label() string    { return "Run shell command" }
func (*bashTool) Category() string { return CategoryBuiltin }
func (*bashTool) IsReadOnly() bool { return false }

// bashShell/bashFlag are the POSIX shell this tool uses everywhere except
// Windows, where procutil.ShellArgv substitutes an installed POSIX bash or
// PowerShell. The resolved shell is named in the description and schema so the
// model writes for the dialect it will actually be run through.
//
// Not a login shell (-lc): a login shell sources the user's profile, which can
// re-order PATH so `vigolium` resolves to a different install than the one
// running the agent, defeating the pinning SetBashEnvBuilder does. A tool
// that needs a version manager's shims (nvm, pyenv) can source it explicitly.
const (
	bashShell = "bash"
	bashFlag  = "-c"
)

func (*bashTool) Description() string {
	return fmt.Sprintf("Execute a shell command with %s. Returns combined stdout+stderr. Use for compilation, tests, git operations, searches, anything scriptable.",
		procutil.ShellLabel(bashShell, bashFlag))
}

func (*bashTool) Schema() map[string]any {
	return map[string]any{
		"type": "object",
		"properties": map[string]any{
			"command": map[string]any{
				"type":        "string",
				"description": "Shell command to execute. Runs via " + procutil.ShellLabel(bashShell, bashFlag) + ".",
			},
			"timeout_seconds": map[string]any{
				"type":        "integer",
				"description": "Optional timeout in seconds. Default 120.",
				"default":     120,
			},
		},
		"required": []string{"command"},
	}
}

func (*bashTool) Execute(ctx context.Context, args map[string]any, onUpdate UpdateFn) (Result, error) {
	cmdStr, _ := args["command"].(string)
	if strings.TrimSpace(cmdStr) == "" {
		return Result{Content: "error: empty command", IsError: true}, nil
	}

	if IsCatastrophic(cmdStr) {
		return Result{
			Content: "refused: command matches a catastrophic pattern (root delete, home wipe, fork bomb, or block-device overwrite). This policy cannot be overridden from inside the agent.",
			IsError: true,
		}, nil
	}

	timeout := 120 * time.Second
	if v, ok := args["timeout_seconds"].(float64); ok && v > 0 {
		timeout = time.Duration(v) * time.Second
	}
	// Clamp to whatever the caller's deadline actually allows. The engine
	// bounds every tool invocation (DefaultToolTimeout, 5m unless the tool
	// declares otherwise), so an unclamped request produced a command that
	// died at 5 minutes while reporting "[timed out after 10m0s]" - and the
	// model blamed the target for a limit the harness imposed.
	timeout = BudgetFrom(ctx, timeout, 0)

	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	// IsCatastrophic above is written against POSIX shell syntax. On a Windows
	// host that falls through to PowerShell it still blocks the POSIX spellings
	// but not their PowerShell equivalents — it is a backstop, not the sandbox.
	shellName, shellArgs := procutil.ShellArgv(bashShell, bashFlag)
	cmd := exec.CommandContext(runCtx, shellName, append(append([]string{}, shellArgs...), cmdStr)...)
	// Kill the whole process group on timeout/cancel, and give children a short
	// grace window to drain the pipe before Wait gives up on them.
	procutil.SetupProcessGroup(cmd)
	cmd.WaitDelay = 2 * time.Second
	// bashEnv is process-wide; the run's own entries travel on ctx.
	cmd.Env = procutil.CommandEnv(ctx, bashEnv())

	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return Result{}, err
	}
	cmd.Stderr = cmd.Stdout

	if err := cmd.Start(); err != nil {
		return Result{Content: fmt.Sprintf("start failed: %v", err), IsError: true}, nil
	}

	var (
		mu  sync.Mutex
		buf strings.Builder
	)

	flushCh := make(chan struct{}, 1)
	doneCh := make(chan struct{})
	go func() {
		ticker := time.NewTicker(50 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-doneCh:
				return
			case <-ticker.C:
				select {
				case flushCh <- struct{}{}:
				default:
				}
			}
		}
	}()
	go func() {
		lastEmitted := 0
		for {
			select {
			case <-doneCh:
				return
			case <-flushCh:
				mu.Lock()
				current := buf.String()
				mu.Unlock()
				if len(current) > lastEmitted && onUpdate != nil {
					onUpdate(Result{Content: truncateForDisplay(current)})
					lastEmitted = len(current)
				}
			}
		}
	}()

	reader := bufio.NewReader(stdout)
	capped := false
	for {
		chunk := make([]byte, 4096)
		n, rerr := reader.Read(chunk)
		if n > 0 {
			mu.Lock()
			if !capped {
				if buf.Len()+n > maxBashCapture {
					buf.Write(chunk[:maxBashCapture-buf.Len()])
					fmt.Fprintf(&buf, "\n... [output capped at %d bytes; remainder discarded]", maxBashCapture)
					capped = true
				} else {
					buf.Write(chunk[:n])
				}
			}
			// Once capped we keep reading (below) to drain the pipe but stop
			// appending, bounding memory regardless of how much the command emits.
			mu.Unlock()
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			break
		}
	}

	waitErr := cmd.Wait()
	close(doneCh)

	output := buf.String()
	if runCtx.Err() == context.DeadlineExceeded {
		return Result{Content: output + fmt.Sprintf("\n[timed out after %s]", timeout), IsError: true}, nil
	}
	if waitErr != nil {
		exitCode := -1
		var exitErr *exec.ExitError
		if errors.As(waitErr, &exitErr) {
			exitCode = exitErr.ExitCode()
		}
		return Result{
			Content: output + fmt.Sprintf("\n[exit %d]", exitCode),
			Details: map[string]any{"exit_code": exitCode},
			IsError: true,
		}, nil
	}
	return Result{Content: output, Details: map[string]any{"exit_code": 0}}, nil
}

func truncateForDisplay(s string) string {
	const max = 8192
	if len(s) <= max {
		return s
	}
	return s[:max] + fmt.Sprintf("\n... (%d bytes truncated)", len(s)-max)
}
