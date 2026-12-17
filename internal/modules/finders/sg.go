package finders

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	ec2types "github.com/aws/aws-sdk-go-v2/service/ec2/types"

	"github.com/sgcooper78/asearch/internal/awsx"
	"github.com/sgcooper78/asearch/internal/fanout"
	"github.com/sgcooper78/asearch/internal/module"
)

type ec2API interface {
	DescribeSecurityGroups(ctx context.Context, in *ec2.DescribeSecurityGroupsInput, optFns ...func(*ec2.Options)) (*ec2.DescribeSecurityGroupsOutput, error)
}

type sgFinder struct {
	newEC2 func(aws.Config) ec2API
}

func newSG() *sgFinder {
	return &sgFinder{newEC2: func(c aws.Config) ec2API { return ec2.NewFromConfig(c) }}
}

func (f *sgFinder) ID() string       { return "sg-find" }
func (f *sgFinder) Category() string { return category }
func (f *sgFinder) Name() string     { return "Security group finder" }
func (f *sgFinder) Description() string {
	return "Find security groups by ID (also lists groups referencing it), pl- prefix list, name substring, or rules containing an IP/CIDR (flags rules open to the world), across accounts and regions."
}
func (f *sgFinder) Columns() []string {
	return []string{"Account", "Region", "GroupID", "Name", "VPC", "Matched rule"}
}
func (f *sgFinder) Params() []module.Param {
	return []module.Param{{Key: "query", Label: "SG ID, IP/CIDR or name", Help: "sg-xxxx, 10.0.0.5, 10.0.0.0/16, or name substring", Required: true}}
}

type sgHit struct {
	id, name, vpc, desc, rule string
}

type queryKind int

const (
	qName   queryKind = iota
	qID               // sg-<hex>: the group itself, plus rules referencing it
	qPL               // pl-<hex>: rules referencing a prefix list
	qPrefix           // IP or CIDR
)

type sgQuery struct {
	kind  queryKind
	text  string // lowercased raw text
	where netip.Prefix
}

var (
	sgIDRe     = regexp.MustCompile(`^sg-[0-9a-f]*$`)
	plIDRe     = regexp.MustCompile(`^pl-[0-9a-f]+$`)
	dottedQuad = regexp.MustCompile(`^\d+(\.\d+){3}$`)
	v6Like     = regexp.MustCompile(`^[0-9a-fA-F:.]+$`)
)

var errBadCIDR = errors.New("not a valid IP/CIDR")

// parseSGQuery classifies the query. Anything that looks like an IP/CIDR but
// does not parse is an error rather than a silent name search.
func parseSGQuery(s string) (sgQuery, error) {
	s = strings.TrimSpace(s)
	q := sgQuery{kind: qName, text: strings.ToLower(s)}
	switch {
	case sgIDRe.MatchString(q.text):
		q.kind = qID
		return q, nil
	case plIDRe.MatchString(q.text):
		q.kind = qPL
		return q, nil
	}
	if p, err := netip.ParsePrefix(s); err == nil {
		p = netip.PrefixFrom(p.Addr().Unmap(), unmapBits(p)).Masked()
		q.kind, q.where = qPrefix, p
		return q, nil
	}
	if a, err := netip.ParseAddr(s); err == nil {
		a = a.Unmap()
		q.kind, q.where = qPrefix, netip.PrefixFrom(a, a.BitLen())
		return q, nil
	}
	if strings.Contains(s, "/") || dottedQuad.MatchString(s) || (strings.Count(s, ":") >= 2 && v6Like.MatchString(s)) {
		return q, fmt.Errorf("%q: %w", s, errBadCIDR)
	}
	return q, nil
}

// unmapBits adjusts the prefix length of an IPv4-mapped IPv6 prefix.
func unmapBits(p netip.Prefix) int {
	if p.Addr().Is4In6() && p.Bits() >= 96 {
		return p.Bits() - 96
	}
	return p.Bits()
}

// related reports whether the rule CIDR contains or is contained by the query.
func (q sgQuery) related(cidr string) bool {
	p, err := netip.ParsePrefix(cidr)
	if err != nil {
		return false
	}
	p = netip.PrefixFrom(p.Addr().Unmap(), unmapBits(p)).Masked()
	if p.Addr().Is4() != q.where.Addr().Is4() {
		return false
	}
	return p.Contains(q.where.Addr()) || q.where.Contains(p.Addr())
}

func (f *sgFinder) Run(ctx context.Context, env awsx.Env, params map[string]string) (<-chan module.Row, error) {
	raw := strings.TrimSpace(params["query"])
	if raw == "" {
		return nil, errors.New("query is required")
	}
	q, qerr := parseSGQuery(raw)
	if qerr != nil {
		return errStream(6, qerr), nil
	}
	regions, err := awsx.ResolveRegions(ctx, env)
	var pre []Row
	if err != nil {
		if !errors.Is(err, awsx.ErrRegionsFallback) {
			return nil, fmt.Errorf("resolve regions: %w", err)
		}
		pre = append(pre, regionWarning(err, len(regions), 6))
	}
	res := fanout.RunRegional(ctx, env.Accounts, regions, env.Concurrency, func(ctx context.Context, a awsx.Account, region string) ([]sgHit, error) {
		cfg, err := configFor(ctx, env, a)
		if err != nil {
			return nil, fmt.Errorf("config: %w", err)
		}
		c := f.newEC2(awsx.WithRegion(cfg, region))
		var hits []sgHit
		var token *string
		for {
			out, err := c.DescribeSecurityGroups(ctx, &ec2.DescribeSecurityGroupsInput{NextToken: token})
			if err != nil {
				return hits, fmt.Errorf("ec2:DescribeSecurityGroups: %w", err)
			}
			for _, g := range out.SecurityGroups {
				hits = append(hits, matchGroup(q, g)...)
			}
			if out.NextToken == nil || *out.NextToken == "" {
				return hits, nil
			}
			token = out.NextToken
		}
	})
	return stream(ctx, 6, summary{accounts: len(env.Accounts), regions: len(regions)}, pre, res, func(r fanout.Result[sgHit]) Row {
		h := r.Value
		detail := fmt.Sprintf("Account: %s (%s)\nRegion: %s\nGroup: %s (%s)\nVPC: %s\nDescription: %s\nMatched: %s",
			label(r.Account), r.Account.ID, r.Region, h.id, h.name, h.vpc, h.desc, h.rule)
		return Row{Account: r.Account, Cells: []string{label(r.Account), r.Region, h.id, h.name, h.vpc, h.rule}, Detail: detail}
	}), nil
}

func isWorld(cidr string) bool { return cidr == "0.0.0.0/0" || cidr == "::/0" }

func matchGroup(q sgQuery, g ec2types.SecurityGroup) []sgHit {
	base := sgHit{id: aws.ToString(g.GroupId), name: aws.ToString(g.GroupName), vpc: aws.ToString(g.VpcId), desc: aws.ToString(g.Description)}
	var hits []sgHit
	switch q.kind {
	case qID:
		if strings.Contains(strings.ToLower(base.id), q.text) {
			h := base
			h.rule = "group ID"
			hits = append(hits, h)
		}
	case qName:
		if strings.Contains(strings.ToLower(base.name), q.text) {
			h := base
			h.rule = "group name"
			return []sgHit{h}
		}
		return nil
	}
	for _, set := range []struct {
		dir   string
		perms []ec2types.IpPermission
	}{{"ingress", g.IpPermissions}, {"egress", g.IpPermissionsEgress}} {
		for _, p := range set.perms {
			desc := func(what string) sgHit {
				h := base
				h.rule = fmt.Sprintf("%s %s %s %s", set.dir, aws.ToString(p.IpProtocol), portRange(p), what)
				return h
			}
			switch q.kind {
			case qPrefix:
				var cidrs []string
				for _, r := range p.IpRanges {
					cidrs = append(cidrs, aws.ToString(r.CidrIp))
				}
				for _, r := range p.Ipv6Ranges {
					cidrs = append(cidrs, aws.ToString(r.CidrIpv6))
				}
				for _, c := range cidrs {
					if q.related(c) {
						h := desc(c)
						if isWorld(c) {
							h.rule += " OPEN TO WORLD"
						}
						hits = append(hits, h)
					}
				}
			case qID:
				for _, pair := range p.UserIdGroupPairs {
					if strings.EqualFold(aws.ToString(pair.GroupId), q.text) {
						hits = append(hits, desc("references "+aws.ToString(pair.GroupId)))
					}
				}
			case qPL:
				for _, pl := range p.PrefixListIds {
					if strings.EqualFold(aws.ToString(pl.PrefixListId), q.text) {
						hits = append(hits, desc("prefix list "+aws.ToString(pl.PrefixListId)))
					}
				}
			}
		}
	}
	return hits
}

func portRange(p ec2types.IpPermission) string {
	if p.FromPort == nil || p.ToPort == nil {
		return "all"
	}
	if *p.FromPort == *p.ToPort {
		return fmt.Sprint(*p.FromPort)
	}
	return fmt.Sprintf("%d-%d", *p.FromPort, *p.ToPort)
}
