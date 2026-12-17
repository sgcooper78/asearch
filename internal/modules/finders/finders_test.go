package finders

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	awshttp "github.com/aws/aws-sdk-go-v2/aws/transport/http"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	ec2types "github.com/aws/aws-sdk-go-v2/service/ec2/types"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	iamtypes "github.com/aws/aws-sdk-go-v2/service/iam/types"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	s3types "github.com/aws/aws-sdk-go-v2/service/s3/types"
	smithyhttp "github.com/aws/smithy-go/transport/http"

	"github.com/sgcooper78/asearch/internal/awsx"
)

// cfgFactory encodes the account ID in Region so fakes can key off it.
type cfgFactory struct{}

func (cfgFactory) ConfigFor(_ context.Context, a awsx.Account) (aws.Config, error) {
	if a.ID == "bad" {
		return aws.Config{}, errors.New("no access")
	}
	return aws.Config{Region: a.ID}, nil
}

func env(regions ...string) awsx.Env {
	return awsx.Env{
		Accounts: []awsx.Account{{ID: "111", Name: "one"}, {ID: "bad", Name: "bad"}},
		Regions:  regions, Configs: cfgFactory{}, Concurrency: 2,
	}
}

func collect(t *testing.T, ch <-chan Row, err error) (ok []Row, bad []Row) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
	var all []Row
	for r := range ch {
		all = append(all, r)
	}
	if len(all) == 0 || all[len(all)-1].Cells[0] != "SUMMARY" {
		t.Fatalf("summary row must be last: %+v", all)
	}
	for _, r := range all[:len(all)-1] {
		if r.Detail == "" {
			t.Errorf("row without detail: %+v", r)
		}
		if r.Err != nil {
			bad = append(bad, r)
		} else {
			ok = append(ok, r)
		}
	}
	return
}

type fakeS3 struct{}

func (fakeS3) ListBuckets(context.Context, *s3.ListBucketsInput, ...func(*s3.Options)) (*s3.ListBucketsOutput, error) {
	return &s3.ListBucketsOutput{Buckets: []s3types.Bucket{
		{Name: aws.String("Prod-Logs"), CreationDate: aws.Time(time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC))},
		{Name: aws.String("other")},
	}}, nil
}
func (fakeS3) GetBucketLocation(context.Context, *s3.GetBucketLocationInput, ...func(*s3.Options)) (*s3.GetBucketLocationOutput, error) {
	return &s3.GetBucketLocationOutput{}, nil
}

func TestS3(t *testing.T) {
	f := &s3Finder{newS3: func(aws.Config) s3API { return fakeS3{} }}
	ch, err := f.Run(context.Background(), env(), map[string]string{"query": "LOGS"})
	ok, bad := collect(t, ch, err)
	if len(ok) != 1 || len(bad) != 1 || ok[0].Cells[1] != "Prod-Logs" || ok[0].Cells[2] != "us-east-1" {
		t.Fatalf("ok=%v bad=%v", ok, bad)
	}
	if _, err := f.Run(context.Background(), env(), nil); err == nil {
		t.Fatal("want error on empty query")
	}
}

type fakeIAM struct{}

func (fakeIAM) ListUsers(_ context.Context, in *iam.ListUsersInput, _ ...func(*iam.Options)) (*iam.ListUsersOutput, error) {
	if in.Marker == nil {
		return &iam.ListUsersOutput{IsTruncated: true, Marker: aws.String("m"), Users: []iamtypes.User{{UserName: aws.String("x")}}}, nil
	}
	return &iam.ListUsersOutput{Users: []iamtypes.User{{UserName: aws.String("Deploy-Bob"), Arn: aws.String("arn:u")}}}, nil
}
func (fakeIAM) GetRole(_ context.Context, in *iam.GetRoleInput, _ ...func(*iam.Options)) (*iam.GetRoleOutput, error) {
	return &iam.GetRoleOutput{Role: &iamtypes.Role{RoleName: in.RoleName,
		RoleLastUsed: &iamtypes.RoleLastUsed{LastUsedDate: aws.Time(time.Date(2025, 5, 5, 0, 0, 0, 0, time.UTC))}}}, nil
}
func (fakeIAM) ListRoles(context.Context, *iam.ListRolesInput, ...func(*iam.Options)) (*iam.ListRolesOutput, error) {
	return &iam.ListRolesOutput{Roles: []iamtypes.Role{{RoleName: aws.String("deploy-role"), Arn: aws.String("arn:r"),
		RoleLastUsed: &iamtypes.RoleLastUsed{LastUsedDate: aws.Time(time.Unix(0, 0))}}}}, nil
}

func TestIAM(t *testing.T) {
	f := &iamFinder{newIAM: func(aws.Config) iamAPI { return fakeIAM{} }}
	ch, err := f.Run(context.Background(), env(), map[string]string{"query": "deploy"})
	ok, bad := collect(t, ch, err)
	if len(ok) != 2 || len(bad) != 1 {
		t.Fatalf("ok=%v bad=%v", ok, bad)
	}
	for _, r := range ok {
		switch r.Cells[1] {
		case "role":
			if r.Cells[5] != "n/a" {
				t.Errorf("role lastused without detail: %v", r.Cells)
			}
		case "user":
			if r.Cells[5] != "console: never" {
				t.Errorf("user lastused: %v", r.Cells)
			}
		}
	}
	ch, err = f.Run(context.Background(), env(), map[string]string{"query": "deploy", "detail": "true"})
	ok, _ = collect(t, ch, err)
	for _, r := range ok {
		if r.Cells[1] == "role" && r.Cells[5] != "2025-05-05T00:00:00Z" {
			t.Errorf("role detail: %v", r.Cells)
		}
	}
}

func TestRegionlessConfigDefaulted(t *testing.T) {
	var got string
	f := &s3Finder{newS3: func(c aws.Config) s3API { got = c.Region; return fakeS3{} }}
	e := awsx.Env{Accounts: []awsx.Account{{ID: ""}}, Configs: noRegion{}}
	ch, err := f.Run(context.Background(), e, map[string]string{"query": "x"})
	collect(t, ch, err)
	if got != "us-east-1" {
		t.Fatalf("region %q", got)
	}
}

type noRegion struct{}

func (noRegion) ConfigFor(context.Context, awsx.Account) (aws.Config, error) {
	return aws.Config{}, nil
}

type fakeS3b struct{}

func (fakeS3b) ListBuckets(context.Context, *s3.ListBucketsInput, ...func(*s3.Options)) (*s3.ListBucketsOutput, error) {
	return &s3.ListBucketsOutput{Buckets: []s3types.Bucket{
		{Name: aws.String("a-known"), BucketRegion: aws.String("eu-west-2")},
		{Name: aws.String("a-redirect")},
	}}, nil
}
func (fakeS3b) GetBucketLocation(_ context.Context, in *s3.GetBucketLocationInput, _ ...func(*s3.Options)) (*s3.GetBucketLocationOutput, error) {
	if aws.ToString(in.Bucket) == "a-known" {
		panic("GetBucketLocation must not be called when BucketRegion is set")
	}
	h := http.Header{}
	h.Set("X-Amz-Bucket-Region", "ap-south-1")
	return nil, &awshttp.ResponseError{ResponseError: &smithyhttp.ResponseError{
		Response: &smithyhttp.Response{Response: &http.Response{StatusCode: 301, Header: h}}, Err: errors.New("PermanentRedirect")}}
}

func TestS3RegionSources(t *testing.T) {
	f := &s3Finder{newS3: func(aws.Config) s3API { return fakeS3b{} }}
	e := awsx.Env{Accounts: []awsx.Account{{ID: "1", Name: "gov"}}, Configs: govFactory{}}
	ch, err := f.Run(context.Background(), e, map[string]string{"query": "a-"})
	ok, bad := collect(t, ch, err)
	if len(ok) != 2 || len(bad) != 0 {
		t.Fatalf("%v %v", ok, bad)
	}
	if ok[0].Cells[2] != "eu-west-2" || ok[1].Cells[2] != "ap-south-1" {
		t.Fatalf("%v", ok)
	}
	if !strings.Contains(ok[0].Detail, "arn:aws-us-gov:s3:::a-known") || strings.Contains(ok[0].Detail, "Region: \n") {
		t.Fatalf("%s", ok[0].Detail)
	}
}

type govFactory struct{}

func (govFactory) ConfigFor(context.Context, awsx.Account) (aws.Config, error) {
	return aws.Config{Region: "us-gov-west-1"}, nil
}

type fakeEC2 struct{ region string }

func (f fakeEC2) DescribeSecurityGroups(context.Context, *ec2.DescribeSecurityGroupsInput, ...func(*ec2.Options)) (*ec2.DescribeSecurityGroupsOutput, error) {
	if f.region == "r2" {
		return nil, errors.New("denied")
	}
	return &ec2.DescribeSecurityGroupsOutput{SecurityGroups: []ec2types.SecurityGroup{{
		GroupId: aws.String("sg-123"), GroupName: aws.String("Web"), VpcId: aws.String("vpc-1"),
		IpPermissions: []ec2types.IpPermission{{IpProtocol: aws.String("tcp"), FromPort: aws.Int32(22), ToPort: aws.Int32(22),
			IpRanges: []ec2types.IpRange{{CidrIp: aws.String("10.0.0.0/16")}}}},
	}}}, nil
}

func TestSG(t *testing.T) {
	f := &sgFinder{newEC2: func(c aws.Config) ec2API { return fakeEC2{c.Region} }}
	for q, want := range map[string]int{"sg-123": 1, "web": 1, "10.0.1.5": 1, "10.0.0.0/8": 1, "192.168.0.1": 0, "nomatch": 0} {
		ch, err := f.Run(context.Background(), env("r1"), map[string]string{"query": q})
		ok, bad := collect(t, ch, err)
		if len(ok) != want || len(bad) != 1 { // "bad" account errors
			t.Errorf("%s: ok=%d bad=%d", q, len(ok), len(bad))
		}
	}
	for _, q := range []string{"10.0.0.0/33", "999.1.1.1"} {
		ch, err := f.Run(context.Background(), env("r1"), map[string]string{"query": q})
		ok, bad := collect(t, ch, err)
		if len(ok) != 0 || len(bad) != 1 || !strings.Contains(bad[0].Err.Error(), "not a valid IP/CIDR") {
			t.Errorf("%s: ok=%v bad=%v", q, ok, bad)
		}
	}
	ch, err := f.Run(context.Background(), env("r1", "r2"), map[string]string{"query": "sg-"})
	ok, bad := collect(t, ch, err)
	if len(ok) != 1 || len(bad) != 3 {
		t.Fatalf("ok=%d bad=%d", len(ok), len(bad))
	}
	if ok[0].Cells[5] == "" {
		t.Fatal("matched rule empty")
	}
}

func TestSGMatchGroup(t *testing.T) {
	g := ec2types.SecurityGroup{GroupId: aws.String("sg-0a"), GroupName: aws.String("sg-web"), IpPermissions: []ec2types.IpPermission{
		{IpProtocol: aws.String("tcp"), FromPort: aws.Int32(443), ToPort: aws.Int32(443),
			IpRanges:         []ec2types.IpRange{{CidrIp: aws.String("0.0.0.0/0")}},
			UserIdGroupPairs: []ec2types.UserIdGroupPair{{GroupId: aws.String("sg-0b")}},
			PrefixListIds:    []ec2types.PrefixListId{{PrefixListId: aws.String("pl-1a2b")}}},
	}}
	get := func(qs string) []sgHit {
		q, err := parseSGQuery(qs)
		if err != nil {
			t.Fatal(err)
		}
		return matchGroup(q, g)
	}
	if h := get("sg-0b"); len(h) != 1 || !strings.Contains(h[0].rule, "references sg-0b") {
		t.Errorf("%v", h)
	}
	if h := get("pl-1a2b"); len(h) != 1 || !strings.Contains(h[0].rule, "prefix list") {
		t.Errorf("%v", h)
	}
	if h := get("::ffff:10.1.1.1"); len(h) != 1 || !strings.Contains(h[0].rule, "OPEN TO WORLD") {
		t.Errorf("%v", h)
	}
	if h := get("sg-web"); len(h) != 1 || h[0].rule != "group name" { // not a hex ID: name search
		t.Errorf("%v", h)
	}
}
