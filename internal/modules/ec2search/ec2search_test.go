package ec2search

import (
	"context"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	ec2types "github.com/aws/aws-sdk-go-v2/service/ec2/types"
	"github.com/aws/smithy-go"

	"github.com/sgcooper78/asearch/internal/awsx"
	"github.com/sgcooper78/asearch/internal/module"
)

type fakeEC2 struct {
	region string
	pages  bool
}

func (f fakeEC2) DescribeInstances(_ context.Context, in *ec2.DescribeInstancesInput, _ ...func(*ec2.Options)) (*ec2.DescribeInstancesOutput, error) {
	switch f.region {
	case "bad-1":
		return nil, &smithy.GenericAPIError{Code: "AuthFailure", Message: "no"}
	case "optin-1":
		return nil, &smithy.GenericAPIError{Code: "OptInRequired", Message: "not enabled"}
	}
	mk := func(id, name, priv, pub string) ec2types.Instance {
		return ec2types.Instance{InstanceId: aws.String(id), PrivateIpAddress: aws.String(priv), PublicIpAddress: aws.String(pub),
			InstanceType: "t3.micro", State: &ec2types.InstanceState{Name: "running"},
			Tags: []ec2types.Tag{{Key: aws.String("Name"), Value: aws.String(name)}}}
	}
	fname := aws.ToString(in.Filters[0].Name)
	switch fname {
	case "instance-id":
		if in.Filters[0].Values[0] != "i-1" {
			return &ec2.DescribeInstancesOutput{}, nil
		}
		return &ec2.DescribeInstancesOutput{Reservations: []ec2types.Reservation{{Instances: []ec2types.Instance{mk("i-1", "web", "10.0.0.1", "")}}}}, nil
	case "private-ip-address":
		return &ec2.DescribeInstancesOutput{Reservations: []ec2types.Reservation{{Instances: []ec2types.Instance{mk("i-1", "web", "10.0.0.1", "")}}}}, nil
	case "network-interface.ipv6-addresses.ipv6-address":
		return &ec2.DescribeInstancesOutput{Reservations: []ec2types.Reservation{{Instances: []ec2types.Instance{mk("i-v6", "v6", "10.0.0.7", "")}}}}, nil
	case "tag-key":
		if in.NextToken == nil {
			return &ec2.DescribeInstancesOutput{NextToken: aws.String("t"), Reservations: []ec2types.Reservation{{Instances: []ec2types.Instance{mk("i-a", "Prod-WEB", "10.0.0.2", "")}}}}, nil
		}
		return &ec2.DescribeInstancesOutput{Reservations: []ec2types.Reservation{{Instances: []ec2types.Instance{mk("i-b", "db", "10.0.0.3", ""), mk("i-c", "myweb2", "10.0.0.4", "")}}}}, nil
	}
	return &ec2.DescribeInstancesOutput{}, nil
}

func (f fakeEC2) DescribeAddresses(_ context.Context, in *ec2.DescribeAddressesInput, _ ...func(*ec2.Options)) (*ec2.DescribeAddressesOutput, error) {
	if f.region == "deny-addr" {
		return nil, &smithy.GenericAPIError{Code: "UnauthorizedOperation", Message: "nope"}
	}
	if aws.ToString(in.Filters[0].Name) == "public-ip" {
		return &ec2.DescribeAddressesOutput{Addresses: []ec2types.Address{{AllocationId: aws.String("eipalloc-1"), PublicIp: aws.String("1.2.3.4"), NetworkInterfaceId: aws.String("eni-nat")}}}, nil
	}
	return &ec2.DescribeAddressesOutput{}, nil
}

func (f fakeEC2) DescribeNetworkInterfaces(_ context.Context, in *ec2.DescribeNetworkInterfacesInput, _ ...func(*ec2.Options)) (*ec2.DescribeNetworkInterfacesOutput, error) {
	if aws.ToString(in.Filters[0].Name) == "ipv6-addresses.ipv6-address" {
		return &ec2.DescribeNetworkInterfacesOutput{}, nil
	}
	return &ec2.DescribeNetworkInterfacesOutput{NetworkInterfaces: []ec2types.NetworkInterface{
		{NetworkInterfaceId: aws.String("eni-nat"), Description: aws.String("Interface for NAT Gateway"), PrivateIpAddress: aws.String("10.0.9.9"),
			Association: &ec2types.NetworkInterfaceAssociation{PublicIp: aws.String("1.2.3.4")}, Status: "in-use"},
		{NetworkInterfaceId: aws.String("eni-inst"), PrivateIpAddress: aws.String("10.0.0.1"),
			Attachment: &ec2types.NetworkInterfaceAttachment{InstanceId: aws.String("i-1")}},
	}}, nil
}

type cf struct{}

func (cf) ConfigFor(context.Context, awsx.Account) (aws.Config, error) { return aws.Config{}, nil }

func runAll(t *testing.T, q string, regions ...string) []module.Row {
	t.Helper()
	s := &searcher{newEC2: func(c aws.Config) ec2API { return fakeEC2{region: c.Region} }}
	env := awsx.Env{Accounts: []awsx.Account{{ID: "111", Name: "a"}}, Regions: regions, Configs: cf{}}
	ch, err := s.Run(context.Background(), env, map[string]string{"query": q})
	if err != nil {
		t.Fatal(err)
	}
	var out []module.Row
	for r := range ch {
		out = append(out, r)
	}
	if len(out) == 0 || out[len(out)-1].Cells[0] != "SUMMARY" {
		t.Fatalf("summary row must be last: %v", out)
	}
	return out
}

// run returns data rows only (no summary); error rows fail the test.
func run(t *testing.T, q string, regions ...string) [][]string {
	t.Helper()
	var out [][]string
	rows := runAll(t, q, regions...)
	for _, r := range rows[:len(rows)-1] {
		if r.Err != nil {
			t.Fatalf("unexpected err row: %v", r.Err)
		}
		out = append(out, r.Cells)
	}
	return out
}

func TestDetect(t *testing.T) {
	for q, want := range map[string]kind{"i-0abc": kindID, "10.1.2.3": kindIP, "10.1.2": kindName, "web": kindName, "999.1.1.1": kindInvalid,
		"10.1.": kindPrefix, "10.0.0.0/16": kindPrefix, "10.0.0.0/33": kindInvalid, "2001:db8::1": kindIPv6, "::ffff:10.1.2.3": kindIP,
		"eni-0abc": kindENI, "eipalloc-0a": kindEIP, "sg-0a1": kindSG, "i-tools": kindID} {
		if detect(q) != want {
			t.Errorf("%s", q)
		}
	}
}

func TestInstanceID(t *testing.T) {
	rows := run(t, "i-1", "us-east-1")
	if len(rows) != 1 || rows[0][2] != "instance" || rows[0][3] != "i-1" {
		t.Fatalf("%v", rows)
	}
}

func TestNameCaseInsensitivePaginated(t *testing.T) {
	rows := run(t, "WeB", "us-east-1", "us-west-2")
	if len(rows) != 4 { // i-a and i-c in 2 regions
		t.Fatalf("%v", rows)
	}
}

func TestIPIncludesEIPAndENIDedupesInstanceENI(t *testing.T) {
	rows := run(t, "1.2.3.4", "us-east-1")
	types := map[string]bool{}
	for _, r := range rows {
		types[r[2]+":"+r[3]] = true
	}
	// EIP + NAT ENI reported; no instance matched so eni-inst (attached to i-1) is reported too.
	if !types["eip:eipalloc-1"] || !types["eni:eni-nat"] {
		t.Fatalf("%v", rows)
	}
	rows = run(t, "10.0.0.1", "us-east-1")
	for _, r := range rows {
		if r[3] == "eni-inst" {
			t.Fatalf("attached ENI not deduped: %v", rows)
		}
	}
}

func TestAuthFailureVisibleOptInQuiet(t *testing.T) {
	rows := runAll(t, "i-1", "bad-1", "optin-1", "us-east-1")
	var errs, data int
	for _, r := range rows[:len(rows)-1] {
		if r.Err != nil {
			errs++
			if r.Cells[1] != "bad-1" || r.Detail == "" || strings.Contains(r.Err.Error(), "bad-1") {
				t.Fatalf("bad err row: %+v", r)
			}
			continue
		}
		data++
	}
	if errs != 1 || data != 1 {
		t.Fatalf("errs=%d data=%d %v", errs, data, rows)
	}
	sum := rows[len(rows)-1].Cells[1]
	if !strings.Contains(sum, "1 targets ok, 1 skipped (region not enabled), 1 errors; 1 matches") {
		t.Fatal(sum)
	}
}

func TestPartialDeniedNamesCall(t *testing.T) {
	rows := runAll(t, "10.0.0.1", "deny-addr")
	var e *module.Row
	for i := range rows {
		if rows[i].Err != nil {
			e = &rows[i]
		}
	}
	if e == nil || !strings.Contains(e.Err.Error(), "DescribeAddresses denied") {
		t.Fatalf("%v", rows)
	}
	found := false
	for _, r := range rows {
		if r.Err == nil && len(r.Cells) > 3 && r.Cells[3] == "i-1" {
			found = true
		}
	}
	if !found {
		t.Fatal("working calls' rows should still be returned")
	}
}

func TestInvalidQueryErrRow(t *testing.T) {
	rows := runAll(t, "10.0.0.0/33", "us-east-1")
	if len(rows) != 2 || rows[0].Err == nil || !strings.Contains(rows[0].Err.Error(), "not a valid IP") {
		t.Fatalf("%v", rows)
	}
}

func TestIDFallsBackToName(t *testing.T) {
	// fake returns nothing for instance-id "i-zzz" lookups only via default;
	// tag-key search yields Prod-WEB etc, none contains "i-zzz".
	rows := run(t, "i-web", "us-east-1")
	if len(rows) != 0 {
		t.Fatalf("%v", rows)
	}
	rows = run(t, "i-1", "us-east-1")
	if len(rows) != 1 {
		t.Fatalf("%v", rows)
	}
}

func TestIPv6AndPrefix(t *testing.T) {
	if rows := run(t, "2001:db8::1", "us-east-1"); len(rows) != 1 || rows[0][3] != "i-v6" {
		t.Fatalf("%v", rows)
	}
	rows := run(t, "10.0.0.0/30", "us-east-1")
	ids := map[string]bool{}
	for _, r := range rows {
		ids[r[3]] = true
	}
	if !ids["i-1"] || ids["eni-nat"] { // 10.0.9.9 is outside /30
		t.Fatalf("%v", rows)
	}
}

func TestSummaryEmptyAndMatches(t *testing.T) {
	rows := runAll(t, "nomatchhh", "us-east-1")
	if len(rows) != 1 || !strings.Contains(rows[0].Cells[1], "0 matches") {
		t.Fatalf("%v", rows)
	}
}
