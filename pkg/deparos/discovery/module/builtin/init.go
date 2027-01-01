// Package builtin provides built-in discovery modules.
package builtin

import (
	"github.com/vigolium/vigolium/pkg/deparos/config"
	"github.com/vigolium/vigolium/pkg/deparos/discovery/module"
)

// BuiltInModules maps module names to their constructors.
// Only wildcard is built-in. Other modules (backup, js, static) are now
// configured via YAML in examples/main-modules.yaml.
var BuiltInModules = map[string]func() module.Module{
	"wildcard": func() module.Module { return NewWildcardModule() },
}

// RegisterBuiltins registers enabled built-in modules to the registry.
func RegisterBuiltins(registry *module.Registry, cfg *config.ModuleConfig) {
	if cfg == nil || !cfg.Enabled {
		return
	}

	for name, constructor := range BuiltInModules {
		if cfg.IsBuiltInEnabled(name) {
			m := constructor()
			registry.Register(m)
		}
	}
}

// NewRegistry creates a new registry with built-in modules based on config.
func NewRegistry(cfg *config.ModuleConfig) *module.Registry {
	registry := module.NewRegistry()

	if cfg != nil && cfg.Enabled {
		// Register built-in modules
		RegisterBuiltins(registry, cfg)

		// Register custom modules from config
		for _, customCfg := range cfg.Custom {
			if m, err := module.NewConfiguredModule(customCfg); err == nil {
				registry.Register(m)
			}
		}
	}

	return registry
}
