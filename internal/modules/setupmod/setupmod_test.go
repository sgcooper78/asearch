package setupmod

import (
	"context"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"

	"github.com/sgcooper78/asearch/internal/awsx"
	"github.com/sgcooper78/asearch/internal/module"
	"github.com/sgcooper78/asearch/internal/setupapi"
)

type fakeSvc struct{ applied int }

func (f *fakeSvc) Plan(context.Context, setupapi.Request) (setupapi.Preview, error) {
	return setupapi.Preview{Text: "plan line\n", Phrase: "2", Writes: true}, nil
}
func (f *fakeSvc) Coverage(context.Context, setupapi.Request) ([]setupapi.CoverRow, error) {
	return []setupapi.CoverRow{{ID: "1", Name: "a", State: "DEPLOYED"}, {ID: "2", Name: "b", State: "MISSING"}}, nil
}
func (f *fakeSvc) Status(context.Context, setupapi.Request) (string, error) { return "s", nil }
func (f *fakeSvc) Apply(_ context.Context, _ setupapi.Preview, _ string, p func(setupapi.Progress)) error {
	f.applied++
	p(setupapi.Progress{Op: "create", Accounts: []setupapi.AcctStatus{{ID: "1", Status: "SUCCEEDED"}}})
	return nil
}

func run(t *testing.T, params map[string]string) string {
	t.Helper()
	ch, err := mod{}.Run(context.Background(), awsx.Env{Accounts: []awsx.Account{{ID: "222222222222"}}}, params)
	if err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	for r := range ch {
		b.WriteString(strings.Join(r.Cells, "|") + "\n")
	}
	return b.String()
}

func TestSetupModuleGates(t *testing.T) {
	f := &fakeSvc{}
	setupapi.Factory = func(aws.Config) setupapi.Service { return f }
	t.Cleanup(func() { setupapi.Factory = nil; setupapi.Session.Relock() })
	setupapi.Session.Relock()

	if out := run(t, map[string]string{"action": "plan"}); f.applied != 0 || !strings.Contains(out, "DRY RUN") {
		t.Fatalf("plan applied: %s", out)
	}
	if out := run(t, map[string]string{"action": "apply", "confirm": "2"}); f.applied != 0 || !strings.Contains(out, "LOCKED") {
		t.Fatalf("locked apply: %s", out)
	}
	setupapi.Session.Unlock()
	if out := run(t, map[string]string{"action": "apply", "confirm": "7"}); f.applied != 0 || !strings.Contains(out, "NEEDS CONFIRM") {
		t.Fatalf("unconfirmed apply: %s", out)
	}
	if out := run(t, map[string]string{"action": "apply"}); f.applied != 0 || !strings.Contains(out, "NEEDS CONFIRM") {
		t.Fatalf("empty confirm: %s", out)
	}
	if out := run(t, map[string]string{"action": "apply", "confirm": "2"}); f.applied != 1 || !strings.Contains(out, "SUCCEEDED") {
		t.Fatalf("confirmed apply: %s", out)
	}
	if setupapi.Session.Unlocked() {
		t.Fatal("the write unlock must be single-use: relock after an apply")
	}
}

func TestSetupModuleCoverage(t *testing.T) {
	f := &fakeSvc{}
	setupapi.Factory = func(aws.Config) setupapi.Service { return f }
	t.Cleanup(func() { setupapi.Factory = nil })
	out := run(t, map[string]string{"action": "coverage"})
	if !strings.Contains(out, "MISSING") || !strings.Contains(out, "1 of 2 accounts deployed") || f.applied != 0 {
		t.Fatalf("coverage: %s", out)
	}
	if out := run(t, map[string]string{}); !strings.Contains(out, "COVERAGE") {
		t.Fatalf("default action should be coverage: %s", out)
	}
}

func TestSetupModuleCategory(t *testing.T) {
	var m module.Module = mod{}
	if m.Category() != "Setup" || m.ID() != "setup" {
		t.Fatal("unexpected identity")
	}
}
