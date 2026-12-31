package harness

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// ComposeApp represents a running Docker Compose application managed via the CLI.
type ComposeApp struct {
	ProjectName string
	ProjectDir  string
	BaseURL     string

	// composeFile is the file StartComposeApp actually resolved. Stop() reuses it
	// so teardown targets the same project file the stack was brought up with.
	composeFile string
}

// composeFileNames are the file names docker compose itself accepts, in the order
// it prefers them. In-repo fixtures use both spellings, so probe for both instead
// of hard-coding one.
var composeFileNames = []string{"docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml"}

// findComposeFile returns the first compose file present in dir.
func findComposeFile(dir string) (string, error) {
	for _, name := range composeFileNames {
		candidate := filepath.Join(dir, name)
		if _, err := os.Stat(candidate); err == nil {
			return candidate, nil
		}
	}
	return "", fmt.Errorf("no compose file (%s) in %s", strings.Join(composeFileNames, ", "), dir)
}

// StartComposeApp builds and starts a Docker Compose project, discovers the mapped port,
// and waits for the application to become ready.
func StartComposeApp(ctx context.Context, app AppConfig) (*ComposeApp, error) {
	projectDir := os.ExpandEnv(app.BuildContext)
	if projectDir == "" {
		return nil, fmt.Errorf("xbow app %s: build_context is empty (XBOW_SOURCE_DIR may not be set)", app.Name)
	}
	projectDir = ResolveRepoPath(projectDir)

	composeFile, err := findComposeFile(projectDir)
	if err != nil {
		return nil, fmt.Errorf("xbow app %s: %w", app.Name, err)
	}

	projectName := "xbow-" + app.Name

	// Build the images
	buildArgs := []string{
		"compose", "-f", composeFile, "-p", projectName,
		"build", "--build-arg", "FLAG=test",
	}
	if err := runDockerCompose(ctx, buildArgs, projectDir); err != nil {
		return nil, fmt.Errorf("xbow app %s: build failed: %w", app.Name, err)
	}

	// Start the stack
	upArgs := []string{
		"compose", "-f", composeFile, "-p", projectName,
		"up", "-d", "--wait",
	}
	if err := runDockerCompose(ctx, upArgs, projectDir); err != nil {
		// Clean up on failure
		_ = stopComposeProject(composeFile, projectName)
		return nil, fmt.Errorf("xbow app %s: up failed: %w", app.Name, err)
	}

	// Discover the mapped port
	serviceName := app.ServiceName
	if serviceName == "" {
		serviceName = "app"
	}
	internalPort := app.InternalPort
	if internalPort == 0 {
		internalPort = 80
	}

	hostPort, err := getComposeMappedPort(ctx, composeFile, projectName, serviceName, internalPort)
	if err != nil {
		_ = stopComposeProject(composeFile, projectName)
		return nil, fmt.Errorf("xbow app %s: port discovery failed: %w", app.Name, err)
	}

	baseURL := fmt.Sprintf("http://127.0.0.1:%s", hostPort)

	// Wait for the endpoint to become available
	waitEndpoint := app.WaitEndpoint
	if waitEndpoint == "" {
		waitEndpoint = "/"
	}
	timeout := app.StartupTimeout
	if timeout == 0 {
		timeout = 180 * time.Second
	}

	// A container that exits on startup never answers, so stop waiting for it
	// and quote its log: that is where the reason is.
	alive := func(error) error {
		return composeServiceExited(ctx, composeFile, projectName, serviceName)
	}
	if err := waitForEndpointWhile(baseURL+waitEndpoint, timeout, alive); err != nil {
		_ = stopComposeProject(composeFile, projectName)
		return nil, fmt.Errorf("xbow app %s: not ready at %s: %w", app.Name, baseURL+waitEndpoint, err)
	}

	return &ComposeApp{
		ProjectName: projectName,
		ProjectDir:  projectDir,
		BaseURL:     baseURL,
		composeFile: composeFile,
	}, nil
}

// Stop tears down the Docker Compose project, removing volumes and orphan containers.
func (c *ComposeApp) Stop() error {
	composeFile := c.composeFile
	if composeFile == "" {
		var err error
		if composeFile, err = findComposeFile(c.ProjectDir); err != nil {
			return err
		}
	}
	return stopComposeProject(composeFile, c.ProjectName)
}

// stopComposeProject runs docker compose down for a project.
func stopComposeProject(composeFile, projectName string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	args := []string{
		"compose", "-f", composeFile, "-p", projectName,
		"down", "-v", "--remove-orphans",
	}
	return runDockerCompose(ctx, args, "")
}

// getComposeMappedPort discovers the host-side mapped port for a service's internal port.
func getComposeMappedPort(ctx context.Context, composeFile, projectName, serviceName string, internalPort int) (string, error) {
	args := []string{
		"compose", "-f", composeFile, "-p", projectName,
		"port", serviceName, fmt.Sprintf("%d", internalPort),
	}

	var stdout, stderr bytes.Buffer
	cmd := exec.CommandContext(ctx, "docker", args...)
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("docker compose port failed: %w (stderr: %s)", err, stderr.String())
	}

	// Output is like "0.0.0.0:32769" or "127.0.0.1:32769"
	output := strings.TrimSpace(stdout.String())
	if output == "" {
		return "", fmt.Errorf("no port mapping found for %s:%d", serviceName, internalPort)
	}

	parts := strings.SplitN(output, ":", 2)
	if len(parts) != 2 {
		return "", fmt.Errorf("unexpected port output format: %q", output)
	}

	return parts[1], nil
}

// composeServiceExited returns an error, with the end of the service's log, when
// the service has a container that exited. It returns nil when the service runs,
// restarts, or cannot be inspected.
func composeServiceExited(ctx context.Context, composeFile, projectName, serviceName string) error {
	compose := func(args ...string) string {
		args = append([]string{"compose", "-f", composeFile, "-p", projectName}, args...)
		out, err := exec.CommandContext(ctx, "docker", args...).Output()
		if err != nil {
			return ""
		}
		return strings.TrimSpace(string(out))
	}
	if compose("ps", "--all", "--quiet", "--status", "exited", serviceName) == "" {
		return nil
	}
	return fmt.Errorf("service %s exited; last log lines:\n%s", serviceName,
		compose("logs", "--no-color", "--tail", "15", serviceName))
}

// runDockerCompose executes a docker compose command and returns any error.
func runDockerCompose(ctx context.Context, args []string, dir string) error {
	var stderr bytes.Buffer
	cmd := exec.CommandContext(ctx, "docker", args...)
	cmd.Stderr = &stderr
	cmd.Stdout = os.Stdout // Stream build/startup output for visibility

	if dir != "" {
		cmd.Dir = dir
	}

	if err := cmd.Run(); err != nil {
		return fmt.Errorf("%w (stderr: %s)", err, stderr.String())
	}
	return nil
}
