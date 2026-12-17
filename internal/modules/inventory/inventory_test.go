package inventory

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	iamtypes "github.com/aws/aws-sdk-go-v2/service/iam/types"

	"github.com/sgcooper78/asearch/internal/awsx"
	"github.com/sgcooper78/asearch/internal/module"
)

type fakeIAM struct {
	page2 bool
}

func (f *fakeIAM) ListUsers(_ context.Context, in *iam.ListUsersInput, _ ...func(*iam.Options)) (*iam.ListUsersOutput, error) {
	if in.Marker == nil {
		return &iam.ListUsersOutput{Users: []iamtypes.User{{UserName: aws.String("alice")}}, IsTruncated: true, Marker: aws.String("m")}, nil
	}
	return &iam.ListUsersOutput{Users: []iamtypes.User{{UserName: aws.String("bob")}}}, nil
}
func (f *fakeIAM) ListMFADevices(_ context.Context, in *iam.ListMFADevicesInput, _ ...func(*iam.Options)) (*iam.ListMFADevicesOutput, error) {
	if *in.UserName == "alice" {
		return &iam.ListMFADevicesOutput{MFADevices: []iamtypes.MFADevice{{}}}, nil
	}
	return &iam.ListMFADevicesOutput{}, nil
}
func (f *fakeIAM) ListAccessKeys(_ context.Context, in *iam.ListAccessKeysInput, _ ...func(*iam.Options)) (*iam.ListAccessKeysOutput, error) {
	if *in.UserName == "bob" {
		return &iam.ListAccessKeysOutput{}, nil
	}
	t1 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	t2 := time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC)
	return &iam.ListAccessKeysOutput{AccessKeyMetadata: []iamtypes.AccessKeyMetadata{
		{AccessKeyId: aws.String("AKIA2"), CreateDate: &t2, Status: iamtypes.StatusTypeActive},
		{AccessKeyId: aws.String("AKIA1"), CreateDate: &t1, Status: iamtypes.StatusTypeActive},
	}}, nil
}

func collect(t *testing.T, ch <-chan module.Row) []module.Row {
	var rows []module.Row
	for r := range ch {
		rows = append(rows, r)
	}
	return rows
}

func TestIAMUsers(t *testing.T) {
	m := newIAMUsers(func(_ context.Context, _ awsx.Env, a awsx.Account) (iamAPI, error) {
		if a.ID == "bad" {
			return nil, errors.New("assume role denied")
		}
		return &fakeIAM{}, nil
	})
	m.now = func() time.Time { return time.Date(2026, 1, 11, 0, 0, 0, 0, time.UTC) }
	env := awsx.Env{Accounts: []awsx.Account{{ID: "1", Name: "prod"}, {ID: "bad", Name: "x"}}}
	ch, err := m.Run(context.Background(), env, nil)
	if err != nil {
		t.Fatal(err)
	}
	rows := collect(t, ch)
	sum := rows[len(rows)-1]
	if sum.Cells[0] != "SUMMARY" || sum.Cells[1] != "searched 2 accounts: 2 matches, 1 errors" {
		t.Fatalf("summary: %+v", sum)
	}
	rows = rows[:len(rows)-1]
	var good, bad int
	byUser := map[string]module.Row{}
	for _, r := range rows {
		if r.Err != nil {
			bad++
			if len(r.Cells) != len(m.Columns()) || r.Detail == "" {
				t.Fatalf("error row not padded: %+v", r)
			}
			continue
		}
		good++
		if len(r.Cells) != len(m.Columns()) {
			t.Fatalf("cells %v vs columns", r.Cells)
		}
		byUser[r.Cells[1]] = r
	}
	if good != 2 || bad != 1 {
		t.Fatalf("good=%d bad=%d", good, bad)
	}
	a := byUser["alice"]
	if a.Cells[2] != "yes" || a.Cells[3] != "2" || a.Cells[4] != "10d" || a.Detail == "" {
		t.Fatalf("alice: %v", a.Cells)
	}
	if a.Cells[0] != "prod" {
		t.Fatalf("label: %v", a.Cells)
	}
	b := byUser["bob"]
	if b.Cells[2] != "no" || b.Cells[3] != "0" || b.Cells[4] != "-" {
		t.Fatalf("bob: %v", b.Cells)
	}
}

func TestAccounts(t *testing.T) {
	m := accountsModule{}
	env := awsx.Env{Accounts: []awsx.Account{{ID: "1", Name: "a"}, {ID: "2", Name: "b"}}}
	ch, _ := m.Run(context.Background(), env, nil)
	rows := collect(t, ch)
	if len(rows) != 2 || len(rows[0].Cells) != len(m.Columns()) || rows[1].Cells[1] != "2" {
		t.Fatalf("rows: %+v", rows)
	}
}

func TestRegistered(t *testing.T) {
	seen := map[string]bool{}
	for _, m := range module.All() {
		seen[m.ID()] = true
	}
	if !seen["iam-users"] || !seen["accounts"] {
		t.Fatal("not registered")
	}
}
