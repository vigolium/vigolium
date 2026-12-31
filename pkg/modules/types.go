package modules

import "github.com/vigolium/vigolium/pkg/modules/modkit"

// Re-export types from modkit package for convenience.
// Modules should import modkit directly to avoid import cycles.

type ScanScope = modkit.ScanScope

const (
	ScanScopeInsertionPoint = modkit.ScanScopeInsertionPoint
	ScanScopeRequest        = modkit.ScanScopeRequest
	ScanScopeHost           = modkit.ScanScopeHost
)

type InsertionPointTypeSet = modkit.InsertionPointTypeSet

const AllInsertionPointTypes = modkit.AllInsertionPointTypes

type PassiveScanScope = modkit.PassiveScanScope

const (
	PassiveScanScopeRequest  = modkit.PassiveScanScopeRequest
	PassiveScanScopeResponse = modkit.PassiveScanScopeResponse
	PassiveScanScopeBoth     = modkit.PassiveScanScopeBoth
)

// Re-export ScanContext
type ScanContext = modkit.ScanContext
