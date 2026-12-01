package agent

import (
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"
)

// Characterization tests for the "bring your own key" credential swap: they
// pin what stagePioliumCodexCred, SweepStalePioliumAuth and copyFileMode do
// today. A test whose comment starts with "CHARACTERIZATION:" pins behaviour
// that looks wrong; a later fix should change that test on purpose.
//
// Every credential here is a placeholder string and every path is under
// t.TempDir(). The on-disk names are spelled out as literals on purpose: a
// crashed run leaves these files behind, so a later build must still find
// them under the same names.

const (
	originalAuthFixture = "ORIGINAL-AUTH-FIXTURE"
	overrideAuthFixture = "OVERRIDE-AUTH-FIXTURE"

	byokAuthName   = "auth.json"
	byokLockName   = ".vigolium-auth.lock"
	byokBackupStem = "auth.json.vigolium-bak-"

	byokLockStartedAt = "2026-01-01T00:00:00Z"
)

// writeFile writes content and then sets mode explicitly, so the permission
// bits do not depend on the process umask.
func writeFile(t *testing.T, path, content string, mode os.FileMode) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), mode); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatalf("chmod %s: %v", path, err)
	}
}

func read(t *testing.T, path string) string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return string(raw)
}

func exists(path string) bool {
	_, err := os.Lstat(path)
	return err == nil
}

// deadPID returns the PID of a process that has already exited.
func deadPID(t *testing.T) int {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=^$")
	if err := cmd.Run(); err != nil {
		t.Fatalf("spawn helper process: %v", err)
	}
	return cmd.Process.Pid
}

// dirNames lists the entry names of dir in sorted order, so a test can state
// everything a directory holds and catch a file that should not be there.
func dirNames(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read dir %s: %v", dir, err)
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		names = append(names, e.Name())
	}
	return names
}

func wantDirNames(t *testing.T, dir string, want ...string) {
	t.Helper()
	slices.Sort(want)
	if got := dirNames(t, dir); !slices.Equal(got, want) {
		t.Errorf("directory holds %q, want %q", got, want)
	}
}

func wantPerm(t *testing.T, path string, want os.FileMode) {
	t.Helper()
	if runtime.GOOS == "windows" {
		return // permission bits are not meaningful on Windows
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat %s: %v", path, err)
	}
	if got := info.Mode().Perm(); got != want {
		t.Errorf("%s has mode %o, want %o", filepath.Base(path), got, want)
	}
}

// byokCredFile writes a placeholder per-run credential outside the agent
// directory. Its mode is looser than 0600 so a test can see that the staged
// copy is tightened.
func byokCredFile(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "byok-cred.json")
	writeFile(t, path, content, 0o644)
	return path
}

// writeAuthLock writes a lock breadcrumb the way a run that is holding the
// agent directory would have left it.
func writeAuthLock(t *testing.T, dir, run string, pid int) pioliumLockBreadcrumb {
	t.Helper()
	bc := pioliumLockBreadcrumb{
		Run:        run,
		PID:        pid,
		StartedAt:  byokLockStartedAt,
		CredTarget: filepath.Join(dir, byokAuthName),
	}
	blob, err := json.Marshal(bc)
	if err != nil {
		t.Fatalf("marshal breadcrumb: %v", err)
	}
	writeFile(t, filepath.Join(dir, byokLockName), string(blob)+"\n", 0o600)
	return bc
}

// ---------- stagePioliumCodexCred ----------

func TestStagePioliumCodexCred_StageAndRestore(t *testing.T) {
	agentDir := t.TempDir()
	authPath := filepath.Join(agentDir, byokAuthName)
	backupPath := filepath.Join(agentDir, byokBackupStem+"run-1")
	lockPath := filepath.Join(agentDir, byokLockName)
	writeFile(t, authPath, originalAuthFixture, 0o600)
	credPath := byokCredFile(t, overrideAuthFixture)

	cleanup, err := stagePioliumCodexCred(credPath, agentDir, "run-1")
	if err != nil {
		t.Fatalf("stage: %v", err)
	}
	if cleanup == nil {
		t.Fatal("stage returned a nil cleanup")
	}

	// While staged: the override is live, the original is set aside, and the
	// lock names this process.
	wantDirNames(t, agentDir, byokLockName, byokAuthName, byokBackupStem+"run-1")
	if got := read(t, authPath); got != overrideAuthFixture {
		t.Errorf("auth.json while staged = %q, want the override", got)
	}
	wantPerm(t, authPath, 0o600)
	if got := read(t, backupPath); got != originalAuthFixture {
		t.Errorf("backup = %q, want the original", got)
	}
	wantPerm(t, lockPath, 0o600)

	var bc struct {
		Run        string `json:"run"`
		PID        int    `json:"pid"`
		StartedAt  string `json:"started_at"`
		CredTarget string `json:"cred_target"`
	}
	if err := json.Unmarshal([]byte(read(t, lockPath)), &bc); err != nil {
		t.Fatalf("lock breadcrumb is not JSON: %v", err)
	}
	if bc.Run != "run-1" {
		t.Errorf("breadcrumb run = %q, want run-1", bc.Run)
	}
	if bc.PID != os.Getpid() {
		t.Errorf("breadcrumb pid = %d, want this process %d", bc.PID, os.Getpid())
	}
	if bc.CredTarget != authPath {
		t.Errorf("breadcrumb cred_target = %q, want %q", bc.CredTarget, authPath)
	}
	if _, err := time.Parse(time.RFC3339, bc.StartedAt); err != nil {
		t.Errorf("breadcrumb started_at = %q, want an RFC 3339 time: %v", bc.StartedAt, err)
	}

	cleanup()

	wantDirNames(t, agentDir, byokAuthName)
	if got := read(t, authPath); got != originalAuthFixture {
		t.Errorf("auth.json after cleanup = %q, want the original", got)
	}
	wantPerm(t, authPath, 0o600)
	if exists(backupPath) || exists(lockPath) {
		t.Errorf("backup and lock must be gone after cleanup (backup=%v lock=%v)", exists(backupPath), exists(lockPath))
	}

	// A second call changes nothing and does not panic.
	cleanup()

	wantDirNames(t, agentDir, byokAuthName)
	if got := read(t, authPath); got != originalAuthFixture {
		t.Errorf("auth.json after second cleanup = %q, want the original", got)
	}
	// The operator's own credential file is only read, never changed.
	if got := read(t, credPath); got != overrideAuthFixture {
		t.Errorf("credential source = %q, want it untouched", got)
	}
}

// A cleanup that already ran must stay a no-op even when a later run is
// holding the same directory: it may not remove that run's credential or lock.
func TestStagePioliumCodexCred_SecondCleanupDoesNotTouchLaterRun(t *testing.T) {
	agentDir := t.TempDir()
	authPath := filepath.Join(agentDir, byokAuthName)
	writeFile(t, authPath, originalAuthFixture, 0o600)

	cleanup1, err := stagePioliumCodexCred(byokCredFile(t, overrideAuthFixture), agentDir, "run-1")
	if err != nil {
		t.Fatalf("stage run-1: %v", err)
	}
	cleanup1()

	cleanup2, err := stagePioliumCodexCred(byokCredFile(t, overrideAuthFixture+"-2"), agentDir, "run-2")
	if err != nil {
		t.Fatalf("stage run-2: %v", err)
	}

	cleanup1() // stale call from the first run

	wantDirNames(t, agentDir, byokLockName, byokAuthName, byokBackupStem+"run-2")
	if got := read(t, authPath); got != overrideAuthFixture+"-2" {
		t.Errorf("auth.json = %q, want run-2's override still staged", got)
	}

	cleanup2()
	wantDirNames(t, agentDir, byokAuthName)
	if got := read(t, authPath); got != originalAuthFixture {
		t.Errorf("auth.json after run-2 cleanup = %q, want the original", got)
	}
}

func TestStagePioliumCodexCred_NoExistingAuth(t *testing.T) {
	// The agent directory does not exist yet either: staging creates it.
	agentDir := filepath.Join(t.TempDir(), "agent")
	authPath := filepath.Join(agentDir, byokAuthName)

	cleanup, err := stagePioliumCodexCred(byokCredFile(t, overrideAuthFixture), agentDir, "run-1")
	if err != nil {
		t.Fatalf("stage: %v", err)
	}

	// No original, so there is nothing to set aside.
	wantDirNames(t, agentDir, byokLockName, byokAuthName)
	if got := read(t, authPath); got != overrideAuthFixture {
		t.Errorf("auth.json while staged = %q, want the override", got)
	}
	wantPerm(t, authPath, 0o600)

	cleanup()

	wantDirNames(t, agentDir)
	if exists(authPath) {
		t.Error("auth.json must not survive cleanup when there was none before")
	}
}

func TestStagePioliumCodexCred_Contention(t *testing.T) {
	agentDir := t.TempDir()
	authPath := filepath.Join(agentDir, byokAuthName)
	writeFile(t, authPath, originalAuthFixture, 0o600)

	cleanup1, err := stagePioliumCodexCred(byokCredFile(t, overrideAuthFixture), agentDir, "run-1")
	if err != nil {
		t.Fatalf("stage run-1: %v", err)
	}

	cleanup2, err := stagePioliumCodexCred(byokCredFile(t, overrideAuthFixture+"-2"), agentDir, "run-2")
	if err == nil {
		t.Fatal("staging a second run on a held directory must fail")
	}
	if !strings.Contains(err.Error(), "run-1") {
		t.Errorf("error = %q, want it to name the holder run-1", err)
	}
	if cleanup2 != nil {
		t.Error("a refused stage must not hand back a cleanup")
	}

	// The refused run left the first run's state exactly as it was.
	wantDirNames(t, agentDir, byokLockName, byokAuthName, byokBackupStem+"run-1")
	if got := read(t, authPath); got != overrideAuthFixture {
		t.Errorf("auth.json = %q, want run-1's override still staged", got)
	}
	if got := read(t, filepath.Join(agentDir, byokBackupStem+"run-1")); got != originalAuthFixture {
		t.Errorf("backup = %q, want the original", got)
	}

	cleanup1()

	cleanup3, err := stagePioliumCodexCred(byokCredFile(t, overrideAuthFixture+"-3"), agentDir, "run-3")
	if err != nil {
		t.Fatalf("stage run-3 after the first cleanup: %v", err)
	}
	if got := read(t, authPath); got != overrideAuthFixture+"-3" {
		t.Errorf("auth.json = %q, want run-3's override", got)
	}
	cleanup3()

	wantDirNames(t, agentDir, byokAuthName)
	if got := read(t, authPath); got != originalAuthFixture {
		t.Errorf("auth.json at the end = %q, want the original", got)
	}
}

func TestStagePioliumCodexCred_MissingCredFile(t *testing.T) {
	agentDir := t.TempDir()
	authPath := filepath.Join(agentDir, byokAuthName)
	writeFile(t, authPath, originalAuthFixture, 0o600)

	cleanup, err := stagePioliumCodexCred(filepath.Join(t.TempDir(), "absent.json"), agentDir, "run-1")
	if err == nil {
		t.Fatal("a missing credential file must be an error")
	}
	if !errors.Is(err, os.ErrNotExist) {
		t.Errorf("error = %v, want it to wrap os.ErrNotExist", err)
	}
	if cleanup != nil {
		t.Error("a failed stage must not hand back a cleanup")
	}
	wantDirNames(t, agentDir, byokAuthName) // no lock, no backup
	if got := read(t, authPath); got != originalAuthFixture {
		t.Errorf("auth.json = %q, want the original untouched", got)
	}
}

func TestStagePioliumCodexCred_CredIsDirectory(t *testing.T) {
	agentDir := t.TempDir()
	authPath := filepath.Join(agentDir, byokAuthName)
	writeFile(t, authPath, originalAuthFixture, 0o600)

	cleanup, err := stagePioliumCodexCred(t.TempDir(), agentDir, "run-1")
	if err == nil {
		t.Fatal("a directory as the credential file must be an error")
	}
	if !strings.Contains(err.Error(), "is a directory") {
		t.Errorf("error = %q, want it to say the path is a directory", err)
	}
	if cleanup != nil {
		t.Error("a failed stage must not hand back a cleanup")
	}
	wantDirNames(t, agentDir, byokAuthName) // no lock, no backup
	if got := read(t, authPath); got != originalAuthFixture {
		t.Errorf("auth.json = %q, want the original untouched", got)
	}
}

func TestStagePioliumCodexCred_EmptyArguments(t *testing.T) {
	// A relative path would land in the working directory: make that an empty
	// temp directory so a stray write is caught.
	cwd := t.TempDir()
	t.Chdir(cwd)

	agentDir := t.TempDir()
	authPath := filepath.Join(agentDir, byokAuthName)
	writeFile(t, authPath, originalAuthFixture, 0o600)
	credPath := byokCredFile(t, overrideAuthFixture)

	cases := []struct {
		name     string
		credSrc  string
		agentDir string
	}{
		{"empty agent dir", credPath, ""},
		{"blank agent dir", credPath, "   "},
		{"empty cred path", "", agentDir},
		{"blank cred path", "  ", agentDir},
		{"both empty", "", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cleanup, err := stagePioliumCodexCred(tc.credSrc, tc.agentDir, "run-1")
			if err != nil {
				t.Fatalf("want a nil error, got %v", err)
			}
			if cleanup == nil {
				t.Fatal("want a non-nil no-op cleanup, got nil")
			}
			cleanup() // must be safe to call

			wantDirNames(t, agentDir, byokAuthName)
			if got := read(t, authPath); got != originalAuthFixture {
				t.Errorf("auth.json = %q, want the original untouched", got)
			}
			wantDirNames(t, cwd)
		})
	}
}

func TestStagePioliumCodexCred_CopyFailureRestoresOriginal(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("mode 000 does not make a file unreadable on Windows")
	}
	if os.Geteuid() == 0 {
		t.Skip("root can read a mode-000 file")
	}
	agentDir := t.TempDir()
	authPath := filepath.Join(agentDir, byokAuthName)
	writeFile(t, authPath, originalAuthFixture, 0o600)
	// The credential file exists (so the stat passes) but cannot be opened,
	// which fails the copy after the original was already moved aside.
	credPath := byokCredFile(t, overrideAuthFixture)
	if err := os.Chmod(credPath, 0o000); err != nil {
		t.Fatalf("chmod: %v", err)
	}

	cleanup, err := stagePioliumCodexCred(credPath, agentDir, "run-1")
	if err == nil {
		t.Fatal("an unreadable credential file must be an error")
	}
	if !errors.Is(err, os.ErrPermission) {
		t.Errorf("error = %v, want it to wrap os.ErrPermission", err)
	}
	if cleanup != nil {
		t.Error("a failed stage must not hand back a cleanup")
	}
	wantDirNames(t, agentDir, byokAuthName) // no backup, no lock
	if got := read(t, authPath); got != originalAuthFixture {
		t.Errorf("auth.json = %q, want the original put back", got)
	}
	wantPerm(t, authPath, 0o600)
}

// ---------- SweepStalePioliumAuth ----------

func TestSweepStalePioliumAuth_NoLockReportsOrphans(t *testing.T) {
	dir := t.TempDir()
	authPath := filepath.Join(dir, byokAuthName)
	backupA := filepath.Join(dir, byokBackupStem+"run-a")
	backupB := filepath.Join(dir, byokBackupStem+"run-b")
	writeFile(t, authPath, overrideAuthFixture, 0o600)
	writeFile(t, backupA, originalAuthFixture+"-A", 0o600)
	writeFile(t, backupB, originalAuthFixture+"-B", 0o600)

	res := SweepStalePioliumAuth([]string{dir})

	if want := []string{backupA, backupB}; !slices.Equal(res.Orphaned, want) {
		t.Errorf("Orphaned = %q, want %q", res.Orphaned, want)
	}
	if len(res.Swept) != 0 || len(res.Held) != 0 {
		t.Errorf("Swept = %v, Held = %v, want both empty", res.Swept, res.Held)
	}
	// Nothing is restored or removed: the operator has to choose.
	wantDirNames(t, dir, byokAuthName, byokBackupStem+"run-a", byokBackupStem+"run-b")
	if got := read(t, authPath); got != overrideAuthFixture {
		t.Errorf("auth.json = %q, want it untouched", got)
	}
	if read(t, backupA) != originalAuthFixture+"-A" || read(t, backupB) != originalAuthFixture+"-B" {
		t.Error("backup contents changed")
	}
}

func TestSweepStalePioliumAuth_LiveHolderIsLeftAlone(t *testing.T) {
	dir := t.TempDir()
	authPath := filepath.Join(dir, byokAuthName)
	backupPath := filepath.Join(dir, byokBackupStem+"run-live")
	lockPath := filepath.Join(dir, byokLockName)
	writeFile(t, authPath, overrideAuthFixture, 0o600)
	writeFile(t, backupPath, originalAuthFixture, 0o600)
	holder := writeAuthLock(t, dir, "run-live", os.Getpid())
	lockBefore := read(t, lockPath)

	res := SweepStalePioliumAuth([]string{dir})

	// A held entry carries the lock and the holder, not the backup path.
	want := PioliumSweepEntry{Dir: dir, LockPath: lockPath, Holder: holder}
	if len(res.Held) != 1 || res.Held[0] != want {
		t.Errorf("Held = %+v, want exactly %+v", res.Held, want)
	}
	if len(res.Swept) != 0 || len(res.Orphaned) != 0 {
		t.Errorf("Swept = %v, Orphaned = %v, want both empty", res.Swept, res.Orphaned)
	}
	wantDirNames(t, dir, byokLockName, byokAuthName, byokBackupStem+"run-live")
	if got := read(t, authPath); got != overrideAuthFixture {
		t.Errorf("auth.json = %q, want the live run's override untouched", got)
	}
	if got := read(t, backupPath); got != originalAuthFixture {
		t.Errorf("backup = %q, want it untouched", got)
	}
	if got := read(t, lockPath); got != lockBefore {
		t.Errorf("lock = %q, want it untouched", got)
	}
}

func TestSweepStalePioliumAuth_DeadHolderRestoresMatchingBackup(t *testing.T) {
	dir := t.TempDir()
	authPath := filepath.Join(dir, byokAuthName)
	backupPath := filepath.Join(dir, byokBackupStem+"run-9")
	lockPath := filepath.Join(dir, byokLockName)
	writeFile(t, authPath, overrideAuthFixture, 0o600)
	writeFile(t, backupPath, originalAuthFixture, 0o600)
	holder := writeAuthLock(t, dir, "run-9", deadPID(t))

	res := SweepStalePioliumAuth([]string{dir})

	want := PioliumSweepEntry{Dir: dir, LockPath: lockPath, BackupPath: backupPath, Holder: holder}
	if len(res.Swept) != 1 || res.Swept[0] != want {
		t.Errorf("Swept = %+v, want exactly %+v", res.Swept, want)
	}
	if len(res.Held) != 0 || len(res.Orphaned) != 0 {
		t.Errorf("Held = %v, Orphaned = %v, want both empty", res.Held, res.Orphaned)
	}
	wantDirNames(t, dir, byokAuthName) // lock removed, backup moved back
	if got := read(t, authPath); got != originalAuthFixture {
		t.Errorf("auth.json = %q, want the original restored", got)
	}
}

func TestSweepStalePioliumAuth_DeadHolderTwoBackups(t *testing.T) {
	dir := t.TempDir()
	authPath := filepath.Join(dir, byokAuthName)
	backup9 := filepath.Join(dir, byokBackupStem+"run-9")
	backup8 := filepath.Join(dir, byokBackupStem+"run-8")
	writeFile(t, authPath, overrideAuthFixture, 0o600)
	writeFile(t, backup9, originalAuthFixture, 0o600)
	writeFile(t, backup8, originalAuthFixture+"-OLDER", 0o600)
	writeAuthLock(t, dir, "run-9", deadPID(t))

	res := SweepStalePioliumAuth([]string{dir})

	if len(res.Swept) != 1 || res.Swept[0].BackupPath != backup9 {
		t.Errorf("Swept = %+v, want one entry restoring %q", res.Swept, backup9)
	}
	if want := []string{backup8}; !slices.Equal(res.Orphaned, want) {
		t.Errorf("Orphaned = %q, want %q", res.Orphaned, want)
	}
	if len(res.Held) != 0 {
		t.Errorf("Held = %v, want empty", res.Held)
	}
	// The holder's own backup wins; the other one stays for the operator.
	wantDirNames(t, dir, byokAuthName, byokBackupStem+"run-8")
	if got := read(t, authPath); got != originalAuthFixture {
		t.Errorf("auth.json = %q, want run-9's backup restored", got)
	}
	if got := read(t, backup8); got != originalAuthFixture+"-OLDER" {
		t.Errorf("run-8 backup = %q, want it untouched", got)
	}
}

// CHARACTERIZATION: the "only one backup, restore it" fallback is meant for a
// lock with no run id, but it also fires when the lock names a different run.
// Here the dead holder is run-9 and the only backup belongs to run-7: that
// backup is moved over auth.json and reported as swept, although nothing ties
// it to the run that crashed.
func TestSweepStalePioliumAuth_DeadHolderSingleUnmatchedBackup(t *testing.T) {
	dir := t.TempDir()
	authPath := filepath.Join(dir, byokAuthName)
	backup7 := filepath.Join(dir, byokBackupStem+"run-7")
	lockPath := filepath.Join(dir, byokLockName)
	writeFile(t, authPath, overrideAuthFixture, 0o600)
	writeFile(t, backup7, originalAuthFixture+"-RUN-7", 0o600)
	holder := writeAuthLock(t, dir, "run-9", deadPID(t))

	res := SweepStalePioliumAuth([]string{dir})

	want := PioliumSweepEntry{Dir: dir, LockPath: lockPath, BackupPath: backup7, Holder: holder}
	if len(res.Swept) != 1 || res.Swept[0] != want {
		t.Errorf("Swept = %+v, want exactly %+v", res.Swept, want)
	}
	if len(res.Held) != 0 || len(res.Orphaned) != 0 {
		t.Errorf("Held = %v, Orphaned = %v, want both empty", res.Held, res.Orphaned)
	}
	wantDirNames(t, dir, byokAuthName)
	if got := read(t, authPath); got != originalAuthFixture+"-RUN-7" {
		t.Errorf("auth.json = %q, want run-7's backup (current behaviour)", got)
	}
}

// CHARACTERIZATION: when the run that crashed had no auth.json to set aside,
// there is no backup, so the sweep only removes the lock. The crashed run's
// per-run credential stays in place as the live auth.json, and the result is
// empty, so the caller has nothing to log.
func TestSweepStalePioliumAuth_DeadHolderNoBackupLeavesStagedCredential(t *testing.T) {
	dir := t.TempDir()
	authPath := filepath.Join(dir, byokAuthName)
	writeFile(t, authPath, overrideAuthFixture, 0o600)
	writeAuthLock(t, dir, "run-9", deadPID(t))

	res := SweepStalePioliumAuth([]string{dir})

	if len(res.Swept) != 0 || len(res.Held) != 0 || len(res.Orphaned) != 0 {
		t.Errorf("result = %+v, want it empty (current behaviour)", res)
	}
	wantDirNames(t, dir, byokAuthName) // lock removed
	if got := read(t, authPath); got != overrideAuthFixture {
		t.Errorf("auth.json = %q, want the crashed run's override still there (current behaviour)", got)
	}
}

// A lock that is not JSON reads as an unknown holder with PID 0, which counts
// as dead.
func TestSweepStalePioliumAuth_GarbageLock(t *testing.T) {
	t.Run("single backup is restored", func(t *testing.T) {
		dir := t.TempDir()
		authPath := filepath.Join(dir, byokAuthName)
		backupPath := filepath.Join(dir, byokBackupStem+"run-5")
		lockPath := filepath.Join(dir, byokLockName)
		writeFile(t, authPath, overrideAuthFixture, 0o600)
		writeFile(t, backupPath, originalAuthFixture, 0o600)
		writeFile(t, lockPath, "not json", 0o600)

		res := SweepStalePioliumAuth([]string{dir})

		// The holder is the zero breadcrumb: no run id, PID 0.
		want := PioliumSweepEntry{Dir: dir, LockPath: lockPath, BackupPath: backupPath}
		if len(res.Swept) != 1 || res.Swept[0] != want {
			t.Errorf("Swept = %+v, want exactly %+v", res.Swept, want)
		}
		if len(res.Held) != 0 || len(res.Orphaned) != 0 {
			t.Errorf("Held = %v, Orphaned = %v, want both empty", res.Held, res.Orphaned)
		}
		wantDirNames(t, dir, byokAuthName)
		if got := read(t, authPath); got != originalAuthFixture {
			t.Errorf("auth.json = %q, want the only backup restored", got)
		}
	})

	t.Run("two backups are left for the operator", func(t *testing.T) {
		dir := t.TempDir()
		authPath := filepath.Join(dir, byokAuthName)
		backup5 := filepath.Join(dir, byokBackupStem+"run-5")
		backup6 := filepath.Join(dir, byokBackupStem+"run-6")
		writeFile(t, authPath, overrideAuthFixture, 0o600)
		writeFile(t, backup5, originalAuthFixture+"-5", 0o600)
		writeFile(t, backup6, originalAuthFixture+"-6", 0o600)
		writeFile(t, filepath.Join(dir, byokLockName), "not json", 0o600)

		res := SweepStalePioliumAuth([]string{dir})

		if want := []string{backup5, backup6}; !slices.Equal(res.Orphaned, want) {
			t.Errorf("Orphaned = %q, want %q", res.Orphaned, want)
		}
		if len(res.Swept) != 0 || len(res.Held) != 0 {
			t.Errorf("Swept = %v, Held = %v, want both empty", res.Swept, res.Held)
		}
		// Nothing is restored, but the lock is removed all the same.
		wantDirNames(t, dir, byokAuthName, byokBackupStem+"run-5", byokBackupStem+"run-6")
		if got := read(t, authPath); got != overrideAuthFixture {
			t.Errorf("auth.json = %q, want it untouched", got)
		}
	})
}

func TestSweepStalePioliumAuth_SkipsEmptyAndMissingDirs(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "nonexistent", "x")

	res := SweepStalePioliumAuth([]string{"", "  ", missing})

	if len(res.Swept) != 0 || len(res.Held) != 0 || len(res.Orphaned) != 0 {
		t.Errorf("result = %+v, want it empty", res)
	}
	if exists(missing) {
		t.Error("a missing directory must not be created by the sweep")
	}

	if res := SweepStalePioliumAuth(nil); len(res.Swept) != 0 || len(res.Held) != 0 || len(res.Orphaned) != 0 {
		t.Errorf("result for no directories = %+v, want it empty", res)
	}
}

// ---------- copyFileMode ----------

func TestCopyFileMode(t *testing.T) {
	t.Run("copies the content with the requested mode", func(t *testing.T) {
		dir := t.TempDir()
		src := filepath.Join(dir, "src.json")
		dst := filepath.Join(dir, "dst.json")
		writeFile(t, src, overrideAuthFixture, 0o644)

		if err := copyFileMode(src, dst, 0o600); err != nil {
			t.Fatalf("copyFileMode: %v", err)
		}
		if got := read(t, dst); got != overrideAuthFixture {
			t.Errorf("destination = %q, want the source content", got)
		}
		wantPerm(t, dst, 0o600)
		wantPerm(t, src, 0o644)
	})

	t.Run("missing source", func(t *testing.T) {
		dir := t.TempDir()
		dst := filepath.Join(dir, "dst.json")

		err := copyFileMode(filepath.Join(dir, "absent.json"), dst, 0o600)
		if err == nil {
			t.Fatal("a missing source must be an error")
		}
		if !errors.Is(err, os.ErrNotExist) {
			t.Errorf("error = %v, want os.ErrNotExist", err)
		}
		if exists(dst) {
			t.Error("no destination file may be created when the source is missing")
		}
	})
}

// CHARACTERIZATION: the mode is applied only when copyFileMode creates the
// destination. An existing destination is truncated and rewritten but keeps
// the mode it had, so the "always 0600" promise in the function's comment
// holds only for a new file. stagePioliumCodexCred moves any existing
// auth.json aside before it copies, so it does not reach this case today.
func TestCopyFileMode_ExistingDestinationKeepsItsMode(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("permission bits are not meaningful on Windows")
	}
	dir := t.TempDir()
	src := filepath.Join(dir, "src.json")
	dst := filepath.Join(dir, "dst.json")
	writeFile(t, src, overrideAuthFixture, 0o600)
	writeFile(t, dst, "an older and longer destination body", 0o644)

	if err := copyFileMode(src, dst, 0o600); err != nil {
		t.Fatalf("copyFileMode: %v", err)
	}
	if got := read(t, dst); got != overrideAuthFixture {
		t.Errorf("destination = %q, want exactly the source content", got)
	}
	wantPerm(t, dst, 0o644)
}
