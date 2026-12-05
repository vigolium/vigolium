package diagnostics

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"testing"

	"github.com/vigolium/vigolium/internal/config"
)

// An endpoint provider is unverified in the plain report and probed by
// --for agent.
func TestEndpointProviderIsUnverified(t *testing.T) {
	s := config.DefaultSettings()
	s.Agent.Olium.Provider = "openai-compatible"
	s.Agent.Olium.CustomProvider.BaseURL = "http://127.0.0.1:11434/v1"
	s.Agent.Olium.Model = "llama3"
	a := checkAgent(s)
	if a.Status != StatusOK || !a.Unverified || a.Endpoint == "" {
		t.Fatalf("checkAgent = %+v, want ok+unverified with the endpoint", a)
	}
	r := &Report{Agent: a}
	var got string
	for _, c := range r.Checks() {
		if c.ID == "agent" {
			got = c.Status
		}
	}
	if got != CheckStatusUnverified {
		t.Fatalf("flat agent status = %q, want unverified", got)
	}
	if caps := r.Capabilities(); caps.Agent != CapabilityUnverified {
		t.Fatalf("capabilities.agent = %q", caps.Agent)
	}

	prev := scopedDial
	t.Cleanup(func() { scopedDial = prev })
	scopedDial = func(context.Context, string, string) (net.Conn, error) { return nil, errors.New("connection refused") }
	if sc := agentCheck(a); sc.Status != ScopedNotReady {
		t.Fatalf("--for agent with a refused endpoint = %+v, want not_ready", sc)
	}
}

func TestCheckIDForToken(t *testing.T) {
	checks := []Check{{ID: "chromium"}, {ID: "nuclei_templates"}, {ID: "oast"}, {ID: "agent-browser"}}
	for tok, want := range map[string]string{
		"chrome": "chromium", "nuclei": "nuclei_templates", "nuclei-templates": "nuclei_templates",
		"oast": "oast", "agent-browser": "agent-browser", "nope": "",
	} {
		if got := CheckIDForToken(tok, checks); got != want {
			t.Errorf("CheckIDForToken(%q) = %q, want %q", tok, got, want)
		}
	}
}

// The Claude SDK bridge is a provider the runtime accepts, so doctor must not
// call it unknown: it reports the vigolium-audit helper it would run, or that
// the helper is missing.
func TestBridgeProviderIsKnown(t *testing.T) {
	s := config.DefaultSettings()
	s.Agent.Olium.Provider = "anthropic-claude-sdk-bridge"

	s.Agent.Olium.BridgeBinary = "/nonexistent/vigolium-audit"
	a := checkAgent(s)
	if a.Status != StatusError || a.Message != "vigolium-audit bridge binary not found" {
		t.Fatalf("missing bridge binary = %+v", a)
	}

	bin := filepath.Join(t.TempDir(), "vigolium-audit")
	if err := os.WriteFile(bin, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	s.Agent.Olium.BridgeBinary = bin
	a = checkAgent(s)
	if a.Status != StatusOK || a.Binary != bin {
		t.Fatalf("bridge with binary = %+v, want OK with binary %s", a, bin)
	}
}

// A provider alias is checked as the provider it selects.
func TestProviderAliasResolves(t *testing.T) {
	s := config.DefaultSettings()
	s.Agent.Olium.Provider = "anthropic-claude-cli"
	if a := checkAgent(s); a.Protocol != "anthropic-cli" {
		t.Fatalf("alias protocol = %q, want anthropic-cli", a.Protocol)
	}
}
