// Package module defines the plugin contract. Every feature (key finder,
// later: SG audit, IAM user report, ...) is a Module. The TUI renders any
// Module generically from this contract, so adding features never touches TUI code.
package module

import (
	"context"

	"github.com/sgcooper78/asearch/internal/awsx"
)

// Param describes one user input for a module.
type Param struct {
	Key      string
	Label    string
	Help     string
	Required bool
	Default  string
}

// Row is one result line. Cells align with Module.Columns().
type Row struct {
	Account awsx.Account
	Cells   []string
	Err     error  // per-account failure; shown, doesn't abort the run
	Detail  string // optional multi-line text shown on drill-down (enter on a row)
	// Summary marks a run-summary line (e.g. "searched 70 accounts: 2 matches").
	// It is shown in the table but is not data: reports keep it out of the CSV rows.
	Summary bool
}

// NOTE: this tool is SEARCH-ONLY. There is deliberately no action/mutation
// hook in the Module contract; internal/readonly enforces this in tests.

// Module is a unit of functionality.
type Module interface {
	ID() string
	Category() string // groups modules in the TUI menu, e.g. "Security", "Inventory"
	Name() string
	Description() string
	Params() []Param
	Columns() []string

	// Run executes the module and streams rows. It must close the channel
	// when done or when ctx is cancelled. Implementations should use
	// internal/fanout for per-account work.
	Run(ctx context.Context, env awsx.Env, params map[string]string) (<-chan Row, error)
}

// Registry of all modules; modules register themselves in their package init
// via Register, and cmd/asearch blank-imports them.
var registry []Module

func Register(m Module) { registry = append(registry, m) }
func All() []Module     { return registry }
