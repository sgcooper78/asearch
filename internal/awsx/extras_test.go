package awsx

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/service/ec2"
	ec2types "github.com/aws/aws-sdk-go-v2/service/ec2/types"
	"github.com/aws/aws-sdk-go-v2/service/sts"
)

type fakeEC2 struct {
	names []string
	err   error
	calls int
	all   *bool
}

func (f *fakeEC2) DescribeRegions(ctx context.Context, in *ec2.DescribeRegionsInput, _ ...func(*ec2.Options)) (*ec2.DescribeRegionsOutput, error) {
	f.calls++
	f.all = in.AllRegions
	if f.err != nil {
		return nil, f.err
	}
	var o ec2.DescribeRegionsOutput
	for _, n := range f.names {
		n := n
		o.Regions = append(o.Regions, ec2types.Region{RegionName: &n})
	}
	return &o, nil
}

func TestRegionCache(t *testing.T) {
	f := &fakeEC2{names: []string{"b", "a"}}
	now := time.Unix(0, 0)
	c := &regionCache{ttl: time.Hour, now: func() time.Time { return now }}
	fetch := func(ctx context.Context) ([]string, error) { return describeRegions(ctx, f) }
	for i := 0; i < 3; i++ {
		rs, err := c.resolve(context.Background(), "us-east-1", fetch)
		if err != nil || !reflect.DeepEqual(rs, []string{"a", "b"}) {
			t.Fatalf("got %v %v", rs, err)
		}
	}
	if f.calls != 1 || f.all == nil || *f.all {
		t.Fatalf("calls=%d all=%v", f.calls, f.all)
	}
	// A different base region/partition is a different key.
	c.resolve(context.Background(), "us-gov-west-1", fetch)
	if f.calls != 2 {
		t.Fatalf("expected separate key, calls=%d", f.calls)
	}
	c.reset()
	c.resolve(context.Background(), "us-east-1", fetch)
	if f.calls != 3 {
		t.Fatalf("expected refetch after reset, calls=%d", f.calls)
	}
	now = now.Add(2 * time.Hour)
	c.resolve(context.Background(), "us-east-1", fetch)
	if f.calls != 4 {
		t.Fatalf("expected refetch after ttl, calls=%d", f.calls)
	}
}

func TestRegionFallbackPartitionAware(t *testing.T) {
	cause := errors.New("denied")
	f := &fakeEC2{err: cause}
	c := &regionCache{ttl: time.Hour, now: time.Now}
	fetch := func(ctx context.Context) ([]string, error) { return describeRegions(ctx, f) }
	cases := map[string][]string{
		"us-east-1":     fallbackRegions,
		"us-gov-west-1": {"us-gov-east-1", "us-gov-west-1"},
		"cn-north-1":    {"cn-north-1", "cn-northwest-1"},
	}
	for key, want := range cases {
		rs, err := c.resolve(context.Background(), key, fetch)
		if !reflect.DeepEqual(rs, want) {
			t.Fatalf("%s: got %v", key, rs)
		}
		if !errors.Is(err, ErrRegionsFallback) || !errors.Is(err, cause) {
			t.Fatalf("%s: err %v", key, err)
		}
	}
	before := f.calls
	c.resolve(context.Background(), "us-east-1", fetch)
	if f.calls != before+1 {
		t.Fatal("fallback must not be cached")
	}
}

func TestRegionFetchNotUnderLock(t *testing.T) {
	c := &regionCache{ttl: time.Hour, now: time.Now}
	started := make(chan struct{})
	release := make(chan struct{})
	go c.resolve(context.Background(), "a", func(context.Context) ([]string, error) {
		close(started)
		<-release
		return []string{"x"}, nil
	})
	<-started
	done := make(chan struct{})
	go func() {
		c.resolve(context.Background(), "b", func(context.Context) ([]string, error) { return []string{"y"}, nil })
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("resolve for another key blocked behind in-flight fetch")
	}
	close(release)
}

func TestResolveRegionsExplicit(t *testing.T) {
	rs, err := ResolveRegions(context.Background(), Env{Regions: []string{"x"}})
	if err != nil || !reflect.DeepEqual(rs, []string{"x"}) {
		t.Fatal(rs, err)
	}
}

func TestListProfiles(t *testing.T) {
	p := filepath.Join(t.TempDir(), "config")
	os.WriteFile(p, []byte("[default]\n[profile zed]\n[profile alpha]\n[sso-session s]\n"), 0o600)
	got, err := ListProfiles(p)
	if err != nil || !reflect.DeepEqual(got, []string{"alpha", "default", "zed"}) {
		t.Fatal(got, err)
	}
	if _, err := ListProfiles(filepath.Join(t.TempDir(), "none")); err == nil {
		t.Fatal("want error")
	}
}

type fakeSTS struct{ err error }

func (f fakeSTS) GetCallerIdentity(context.Context, *sts.GetCallerIdentityInput, ...func(*sts.Options)) (*sts.GetCallerIdentityOutput, error) {
	if f.err != nil {
		return nil, f.err
	}
	a, r, u := "123456789012", "arn:aws:iam::123456789012:user/x", "AID"
	return &sts.GetCallerIdentityOutput{Account: &a, Arn: &r, UserId: &u}, nil
}

func TestCallerIdentity(t *testing.T) {
	id, err := callerIdentity(context.Background(), fakeSTS{})
	if err != nil || id != (Identity{"123456789012", "arn:aws:iam::123456789012:user/x", "AID"}) {
		t.Fatal(id, err)
	}
	if _, err := callerIdentity(context.Background(), fakeSTS{err: errors.New("x")}); err == nil {
		t.Fatal("want error")
	}
}

type countSource struct {
	n   int
	err error
}

func (s *countSource) Accounts(context.Context) ([]Account, error) {
	s.n++
	if s.err != nil {
		return nil, s.err
	}
	return []Account{{ID: "1"}}, nil
}

func TestCachedSource(t *testing.T) {
	src := &countSource{}
	cs := NewCachedSource(src, time.Hour).(*cachedSource)
	now := time.Unix(0, 0)
	cs.now = func() time.Time { return now }
	cs.Accounts(context.Background())
	cs.Accounts(context.Background())
	if src.n != 1 {
		t.Fatal(src.n)
	}
	cs.Refresh()
	cs.Accounts(context.Background())
	if src.n != 2 {
		t.Fatal(src.n)
	}
	now = now.Add(2 * time.Hour)
	cs.Accounts(context.Background())
	if src.n != 3 {
		t.Fatal(src.n)
	}
	src.err = errors.New("boom")
	cs.Refresh()
	if _, err := cs.Accounts(context.Background()); err == nil {
		t.Fatal("want err")
	}
}
