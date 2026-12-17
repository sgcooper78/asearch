package awsx

import (
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
)

func TestPartitionAndRoleARN(t *testing.T) {
	cases := map[string]string{"us-east-1": "aws", "": "aws", "us-gov-east-1": "aws-us-gov", "cn-north-1": "aws-cn", "us-iso-east-1": "aws-iso", "us-isob-east-1": "aws-iso-b"}
	for r, want := range cases {
		if got := PartitionForRegion(r); got != want {
			t.Errorf("%q: got %q want %q", r, got, want)
		}
	}
	if got := RoleARN("us-gov-west-1", "123456789012", "Admin"); got != "arn:aws-us-gov:iam::123456789012:role/Admin" {
		t.Fatal(got)
	}
}

func TestPartitionFromARN(t *testing.T) {
	cases := map[string]string{
		"arn:aws:iam::123456789012:user/x":                  "aws",
		"arn:aws-us-gov:sts::123456789012:assumed-role/a/b": "aws-us-gov",
		"arn:aws-cn:iam::1:root":                            "aws-cn",
		"":                                                  "",
		"not-an-arn":                                        "",
	}
	for in, want := range cases {
		if got := PartitionFromARN(in); got != want {
			t.Errorf("%q: got %q want %q", in, got, want)
		}
	}
}

func TestFactoryPartitionOverride(t *testing.T) {
	f := NewRoleConfigFactory(aws.Config{Region: "us-east-1"}, "R")
	if f.Partition() != "aws" {
		t.Fatal(f.Partition())
	}
	f.WithPartition("aws-us-gov")
	if f.Partition() != "aws-us-gov" {
		t.Fatal("override ignored")
	}
}
