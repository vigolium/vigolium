package gitutil

import (
	"context"
	"encoding/base64"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/vigolium/vigolium/internal/paths"
	"github.com/vigolium/vigolium/pkg/procutil"
	"go.uber.org/zap"
)

// CloneOptions configures a git clone operation.
type CloneOptions struct {
	StoragePath string // base directory for cloned repos
	CloneDepth  int    // git clone --depth value (default: 1)
	Branch      string // branch to clone (empty = default branch)
	AuthToken   string // if set, passed to git through the environment (never the URL or argv) for private HTTP(S) repos
}

// LooksLikeGitURL returns true if the value looks like a git URL rather than a local path.
func LooksLikeGitURL(s string) bool {
	return strings.HasPrefix(s, "http://") || strings.HasPrefix(s, "https://") || strings.HasPrefix(s, "git@")
}

// CloneRepo clones a git URL into the configured storage directory.
// Returns the absolute path to the cloned directory.
func CloneRepo(gitURL string, opts CloneOptions) (string, error) {
	if opts.CloneDepth <= 0 {
		opts.CloneDepth = 1
	}

	storagePath := opts.StoragePath
	if storagePath == "" {
		storagePath = paths.VigoliumPath("source-repos")
	}

	// Derive directory name from git URL
	dirName, err := GitURLToDirName(gitURL)
	if err != nil {
		return "", fmt.Errorf("invalid git URL: %w", err)
	}

	destPath := filepath.Join(storagePath, dirName)

	// Ensure storage directory exists
	if err := os.MkdirAll(storagePath, 0755); err != nil {
		return "", fmt.Errorf("failed to create storage directory %s: %w", storagePath, err)
	}

	// Idempotent: skip clone if directory already exists
	if info, statErr := os.Stat(destPath); statErr == nil && info.IsDir() {
		zap.L().Info("Repository already exists, skipping clone", zap.String("path", destPath))
		return destPath, nil
	}

	// Run git clone with timeout
	zap.L().Info("Cloning repository", zap.String("url", gitURL))

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()

	cmd, err := cloneCommand(ctx, gitURL, destPath, opts)
	if err != nil {
		return "", err
	}

	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("git clone failed: %w", err)
	}

	zap.L().Info("Cloned repository", zap.String("path", destPath))
	return destPath, nil
}

// cloneCommand builds the `git clone` invocation for gitURL into destPath.
func cloneCommand(ctx context.Context, gitURL, destPath string, opts CloneOptions) (*exec.Cmd, error) {
	args := []string{"clone", fmt.Sprintf("--depth=%d", opts.CloneDepth)}
	if opts.Branch != "" {
		args = append(args, "--branch", opts.Branch)
	}
	args = append(args, gitURL, destPath)
	cmd := exec.CommandContext(ctx, "git", args...)
	cmd.Stdout = os.Stderr
	cmd.Stderr = os.Stderr
	base := os.Environ()
	authEnv, err := cloneAuthEnv(gitURL, opts.AuthToken, base)
	if err != nil {
		return nil, fmt.Errorf("failed to prepare clone auth: %w", err)
	}
	if len(authEnv) > 0 {
		cmd.Env = procutil.EnvWith(base, authEnv...)
	}
	return cmd, nil
}

// cloneAuthEnv returns environment entries that make git authenticate to
// gitURL's origin with token, or nil when token is empty or gitURL is not
// http(s). The token travels in the environment, never in the argument list
// (readable by every local user) and never in the URL git records as the
// remote in .git/config. base is the environment the entries are added to; an
// existing GIT_CONFIG_COUNT in it is extended, not replaced.
func cloneAuthEnv(gitURL, token string, base []string) ([]string, error) {
	if token == "" {
		return nil, nil
	}
	u, err := url.Parse(gitURL)
	if err != nil {
		return nil, err
	}
	if u.Scheme != "https" && u.Scheme != "http" {
		return nil, nil // only HTTP(S) remotes take a token
	}
	n := 0
	for _, kv := range base {
		if v, ok := strings.CutPrefix(kv, "GIT_CONFIG_COUNT="); ok {
			if parsed, perr := strconv.Atoi(v); perr == nil && parsed > 0 {
				n = parsed
			}
		}
	}
	cred := base64.StdEncoding.EncodeToString([]byte("x-access-token:" + token))
	return []string{
		fmt.Sprintf("GIT_CONFIG_COUNT=%d", n+1),
		fmt.Sprintf("GIT_CONFIG_KEY_%d=http.%s://%s/.extraheader", n, u.Scheme, u.Host),
		fmt.Sprintf("GIT_CONFIG_VALUE_%d=Authorization: Basic %s", n, cred),
		// A rejected token must fail the clone, not wait on a terminal prompt.
		"GIT_TERMINAL_PROMPT=0",
	}, nil
}

// GitURLToDirName derives a filesystem-safe directory name from a git URL.
// e.g. "https://github.com/juice-shop/juice-shop" -> "github.com_juice-shop_juice-shop"
func GitURLToDirName(rawURL string) (string, error) {
	// Handle git@ SSH URLs by converting to parseable form
	normalized := rawURL
	if strings.HasPrefix(rawURL, "git@") {
		// git@github.com:org/repo.git -> https://github.com/org/repo.git
		normalized = strings.Replace(rawURL, ":", "/", 1)
		normalized = strings.Replace(normalized, "git@", "https://", 1)
	}

	u, err := url.Parse(normalized)
	if err != nil {
		return "", err
	}

	host := u.Hostname()
	if host == "" {
		return "", fmt.Errorf("no hostname in URL: %s", rawURL)
	}

	// Clean up path: remove leading slash and .git suffix
	path := strings.TrimPrefix(u.Path, "/")
	path = strings.TrimSuffix(path, ".git")
	if path == "" {
		return "", fmt.Errorf("no repository path in URL: %s", rawURL)
	}

	// Strip any userinfo that might have been left from token injection
	// Replace / with _ for filesystem safety
	safePath := strings.ReplaceAll(path, "/", "_")

	return host + "_" + safePath, nil
}
