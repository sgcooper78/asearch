package scan

import (
	"context"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"

	"github.com/sgcooper78/asearch/internal/awsx"
	"github.com/sgcooper78/asearch/internal/module"
)

func TestScanFillsAccountAndRegionCells(t *testing.T) {
	env := awsx.Env{Accounts: accts[:1], Regions: []string{"eu-west-1"}, Configs: okFactory{}}
	ch, err := Run(context.Background(), env, Options{Columns: 3}, func(ctx context.Context, cfg aws.Config, a awsx.Account, region string) ([]module.Row, error) {
		return []module.Row{{Cells: []string{"", "", "x"}}}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	rows := collect(ch)
	if rows[0].Cells[0] != "a" || rows[0].Cells[1] != "eu-west-1" || rows[0].Cells[2] != "x" {
		t.Fatalf("cells not filled: %v", rows[0].Cells)
	}
}
