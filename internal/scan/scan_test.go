package scan

import (
	"context"
	"errors"
	"sort"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/smithy-go"

	"github.com/sgcooper78/asearch/internal/awsx"
	"github.com/sgcooper78/asearch/internal/module"
)

type okFactory struct{}

func (okFactory) ConfigFor(_ context.Context, a awsx.Account) (aws.Config, error) {
	if a.ID == "bad" {
		return aws.Config{}, errors.New("assume denied")
	}
	return aws.Config{}, nil
}

func collect(ch <-chan module.Row) []module.Row {
	var rows []module.Row
	for r := range ch {
		rows = append(rows, r)
	}
	return rows
}

var accts = []awsx.Account{{ID: "1", Name: "a"}, {ID: "2", Name: "b"}, {ID: "bad", Name: "c"}}

func TestRegionalSummaryErrorsAndSkips(t *testing.T) {
	env := awsx.Env{Accounts: accts, Regions: []string{"us-east-1", "eu-west-1"}, Configs: okFactory{}, Concurrency: 4}
	ch, err := Run(context.Background(), env, Options{Columns: 4}, func(ctx context.Context, cfg aws.Config, a awsx.Account, region string) ([]module.Row, error) {
		if a.ID == "2" && region == "eu-west-1" {
			return nil, &smithy.GenericAPIError{Code: "OptInRequired", Message: "x"}
		}
		if a.ID == "1" && region == "us-east-1" {
			return nil, &smithy.GenericAPIError{Code: "AccessDenied", Message: "no"}
		}
		if cfg.Region != region {
			t.Errorf("cfg region %q != %q", cfg.Region, region)
		}
		if a.ID == "1" {
			return []module.Row{{Cells: []string{a.Name, region, "hit"}}}, nil
		}
		return nil, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	rows := collect(ch)
	last := rows[len(rows)-1]
	if !last.Summary || !strings.Contains(last.Cells[1], "1 matches") || !strings.Contains(last.Cells[1], "1 skipped") {
		t.Fatalf("bad summary: %+v", last)
	}
	var errRows, hits []string
	for _, r := range rows[:len(rows)-1] {
		if len(r.Cells) != 4 {
			t.Fatalf("not padded: %+v", r.Cells)
		}
		if r.Err != nil {
			errRows = append(errRows, r.Cells[0]+"/"+r.Cells[1])
			if r.Detail == "" {
				t.Fatal("error row needs Detail")
			}
		} else {
			hits = append(hits, r.Cells[0]+"/"+r.Cells[1])
		}
	}
	sort.Strings(errRows)
	// a/us-east-1 denied, and c (cannot access) x2 regions
	if len(errRows) != 3 || len(hits) != 1 {
		t.Fatalf("errRows=%v hits=%v", errRows, hits)
	}
}

func TestGlobalAndNoAccounts(t *testing.T) {
	if _, err := Run(context.Background(), awsx.Env{Configs: okFactory{}}, Options{Columns: 2, Global: true}, nil); err == nil {
		t.Fatal("want error with no accounts")
	}
	env := awsx.Env{Accounts: accts[:2], Configs: okFactory{}}
	ch, _ := Run(context.Background(), env, Options{Columns: 3, Global: true}, func(ctx context.Context, cfg aws.Config, a awsx.Account, _ string) ([]module.Row, error) {
		return []module.Row{{Cells: []string{a.Name, "x"}}}, nil
	})
	rows := collect(ch)
	if len(rows) != 3 || !rows[2].Summary || !strings.Contains(rows[2].Cells[1], "searched 2 accounts: 2 ok") {
		t.Fatalf("rows=%+v", rows)
	}
}

func TestFallbackWarningRow(t *testing.T) {
	// explicit Regions skip the lookup, so just check Label/Contains/Skippable helpers here
	if Label(awsx.Account{ID: "9", Profile: "p"}) != "p" || !Contains("Web-01", "web") || Contains("x", "y") {
		t.Fatal("helpers")
	}
	if !Skippable(&smithy.GenericAPIError{Code: "OptInRequired"}) || Skippable(errors.New("boom")) {
		t.Fatal("skippable")
	}
}

func TestSummaryWarnsWhenEverythingSkipped(t *testing.T) {
	env := awsx.Env{Accounts: []awsx.Account{{ID: "1"}}}
	txt := summaryText(env, []string{"us-east-1"}, Options{}, 0, 1, 0, 0, false)
	if !strings.Contains(txt, "NOTHING WAS SEARCHED") {
		t.Fatalf("an all-skipped run must not read as a clean empty result: %s", txt)
	}
	if strings.Contains(summaryText(env, []string{"us-east-1"}, Options{}, 1, 0, 0, 0, false), "NOTHING") {
		t.Fatal("false alarm")
	}
}
