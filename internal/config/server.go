package config

import (
	"crypto/rand"
	"fmt"
)

// DefaultBurpBridgeURL is the loopback address the Vigolium Burp extension
// listens on. Kept as a literal rather than referencing burpbridge.DefaultURL
// because pkg/burpbridge imports pkg/database, which imports this package —
// TestDefaultBurpBridgeURLMatchesBridge in pkg/cli guards the two staying equal.
const DefaultBurpBridgeURL = "http://127.0.0.1:9009"

// ServerConfig holds API server configuration
type ServerConfig struct {
	AuthAPIKey      string `yaml:"auth_api_key"`
	UsersFile       string `yaml:"users_file"`
	ServicePort     int    `yaml:"service_port"`
	IngestProxyPort int    `yaml:"ingest_proxy_port"`
	// IngestProxyHost is the ingest proxy's bind address; empty means
	// 127.0.0.1. --ingest-proxy-host wins. Binding anything but loopback needs
	// IngestProxyToken or IngestProxyAllow, or the server refuses to start.
	IngestProxyHost string `yaml:"ingest_proxy_host"`
	// IngestProxyToken, when set, is required on every proxied request as
	// Proxy-Authorization (Basic with the token as password, or Bearer).
	// --proxy-token wins.
	IngestProxyToken string `yaml:"ingest_proxy_token"`
	// IngestProxyAllow lists client CIDRs (or bare IPs) the ingest proxy
	// accepts; empty allows every client. --proxy-allow replaces it.
	IngestProxyAllow   []string `yaml:"ingest_proxy_allow"`
	CORSAllowedOrigins string   `yaml:"cors_allowed_origins"`
	// AllowedHosts lists extra hostnames (no scheme, no port) the REST API
	// answers to when it listens on a loopback address. Loopback names and the
	// hosts of explicit cors_allowed_origins entries are always accepted; any
	// other Host header gets 403 (DNS-rebinding defence). Ignored on a
	// non-loopback bind.
	AllowedHosts      []string `yaml:"allowed_hosts"`
	EnableMetrics     bool     `yaml:"enable_metrics"`
	DisableSwagger    bool     `yaml:"disable_swagger"`
	AgentHeavyMax     int      `yaml:"agent_heavy_max"`     // max concurrent heavy agent runs (autopilot/swarm); 0 = default 5
	AgentLightMax     int      `yaml:"agent_light_max"`     // max concurrent light agent runs (query/chat); 0 = default 10
	AgentQueueTimeout string   `yaml:"agent_queue_timeout"` // max wait when all agent slots busy; 0/empty = default 30s
	License           string   `yaml:"license"`             // license identifier surfaced in /server-info for UI display
	MirrorFSPath      string   `yaml:"mirror_fs_path"`      // when set, mirror ingested traffic + findings to this dir as a live filesystem tree (see --mirror-fs)
	EnableBurpBridge  bool     `yaml:"enable_burp_bridge"`  // opt in to merging live Burp Proxy history into /api/http-records using BurpBridgeURL (see -B/--burp-bridge-url)
	BurpBridgeURL     string   `yaml:"burp_bridge_url"`     // loopback Burp bridge address used when EnableBurpBridge is set; -B/--burp-bridge-url and $VIGOLIUM_BURP_BRIDGE_URL take precedence
	// APIVersionDefault is the REST response version for requests that do not
	// negotiate one (Accept: application/vnd.vigolium.v2+json,
	// Vigolium-Api-Version: 2 or ?api_version=2). 0/1 = v1 (this release's
	// default), 2 = v2 envelope.
	APIVersionDefault int `yaml:"api_version_default"`
	// AutoCreateProjects creates the project an unknown X-Project-UUID names
	// on first use instead of answering 404 project_not_found. Off by default;
	// a client can opt in per request with X-Project-Create: 1 or ?create=1.
	AutoCreateProjects bool `yaml:"auto_create_projects"`
}

// DefaultServerConfig returns default server configuration
// with an auto-generated random API key
func DefaultServerConfig() *ServerConfig {
	return &ServerConfig{
		AuthAPIKey:         GenerateRandomHex(20),
		UsersFile:          "~/.vigolium/users.json",
		ServicePort:        9002,
		CORSAllowedOrigins: "reflect-origin",
		EnableMetrics:      true,
		BurpBridgeURL:      DefaultBurpBridgeURL,
	}
}

// GenerateRandomHex returns a random hex string of the specified length.
// length must be even; the result is length/2 random bytes encoded as hex.
func GenerateRandomHex(length int) string {
	b := make([]byte, length/2)
	_, _ = rand.Read(b)
	return fmt.Sprintf("%x", b)
}
