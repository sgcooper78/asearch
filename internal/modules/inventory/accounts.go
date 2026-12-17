package inventory

import (
	"context"
	"fmt"

	"github.com/sgcooper78/asearch/internal/awsx"
	"github.com/sgcooper78/asearch/internal/module"
)

type accountsModule struct{}

func init() {
	module.Register(accountsModule{})
	module.Register(newIAMUsers(realIAMFactory))
}

func (accountsModule) ID() string       { return "accounts" }
func (accountsModule) Category() string { return "Inventory" }
func (accountsModule) Name() string     { return "Selected accounts" }
func (accountsModule) Description() string {
	return "List the currently selected accounts (no AWS calls)."
}
func (accountsModule) Params() []module.Param { return nil }
func (accountsModule) Columns() []string      { return []string{"Account", "ID", "Email", "Profile"} }

func (accountsModule) Run(ctx context.Context, env awsx.Env, _ map[string]string) (<-chan module.Row, error) {
	out := make(chan module.Row)
	go func() {
		defer close(out)
		for _, a := range env.Accounts {
			r := module.Row{
				Account: a,
				Cells:   []string{a.Name, a.ID, a.Email, a.Profile},
				Detail:  fmt.Sprintf("Name:    %s\nID:      %s\nEmail:   %s\nProfile: %s", a.Name, a.ID, a.Email, a.Profile),
			}
			select {
			case out <- r:
			case <-ctx.Done():
				return
			}
		}
	}()
	return out, nil
}
