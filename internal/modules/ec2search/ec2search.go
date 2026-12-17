// Package ec2search finds EC2 instances, ENIs and Elastic IPs by instance ID,
// ENI/EIP/security-group ID, Name tag substring, IPv4/IPv6 address, or IP
// prefix/CIDR, across all selected accounts and regions.
package ec2search

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"sort"
	"strings"
	"sync/atomic"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	ec2types "github.com/aws/aws-sdk-go-v2/service/ec2/types"
	"github.com/aws/smithy-go"

	"github.com/sgcooper78/asearch/internal/awsx"
	"github.com/sgcooper78/asearch/internal/fanout"
	"github.com/sgcooper78/asearch/internal/module"
)

// ec2API is the read-only subset of the EC2 client used here.
type ec2API interface {
	DescribeInstances(ctx context.Context, in *ec2.DescribeInstancesInput, optFns ...func(*ec2.Options)) (*ec2.DescribeInstancesOutput, error)
	DescribeAddresses(ctx context.Context, in *ec2.DescribeAddressesInput, optFns ...func(*ec2.Options)) (*ec2.DescribeAddressesOutput, error)
	DescribeNetworkInterfaces(ctx context.Context, in *ec2.DescribeNetworkInterfacesInput, optFns ...func(*ec2.Options)) (*ec2.DescribeNetworkInterfacesOutput, error)
}

type searcher struct {
	newEC2 func(aws.Config) ec2API
}

func init() {
	module.Register(&searcher{newEC2: func(c aws.Config) ec2API { return ec2.NewFromConfig(c) }})
}

func (s *searcher) ID() string       { return "ec2search" }
func (s *searcher) Category() string { return "Search" }
func (s *searcher) Name() string     { return "EC2 / IP search" }
func (s *searcher) Description() string {
	return "Find instances, ENIs and Elastic IPs by instance/ENI/EIP/SG ID, IPv4/IPv6 address, IP prefix or CIDR, or Name tag substring across accounts and regions."
}
func (s *searcher) Columns() []string {
	return []string{"Account", "Region", "Type", "ID", "Name", "State", "PrivateIP", "PublicIP"}
}
func (s *searcher) Params() []module.Param {
	return []module.Param{{
		Key: "query", Label: "Query", Required: true,
		Help: "i-0abc.. instance ID; eni-/eipalloc-/sg- IDs; 10.1.2.3 or IPv6 address; 10.1. or 10.0.0.0/16 prefix; anything else = Name tag substring",
	}}
}

type kind int

const (
	kindID kind = iota
	kindIP
	kindName
	kindIPv6
	kindPrefix
	kindENI
	kindEIP
	kindSG
	kindInvalid
)

var (
	partialIPRe = regexp.MustCompile(`^\d{1,3}(\.\d{1,3}){0,2}\.$`)
	dottedRe    = regexp.MustCompile(`^\d+(\.\d+){3}$`)
	ipv6LikeRe  = regexp.MustCompile(`^[0-9a-fA-F:.]+$`)
)

// query is a parsed user query.
type query struct {
	kind     kind
	text     string            // normalised query text
	wildcard string            // prefix kinds: EC2 filter wildcard, e.g. 10.1.*
	match    func(string) bool // prefix kinds: client-side IP matcher
	err      error             // kindInvalid
}

func parseQuery(raw string) query {
	q := strings.TrimSpace(raw)
	lq := strings.ToLower(q)
	for _, p := range []struct {
		pre string
		k   kind
	}{{"i-", kindID}, {"eni-", kindENI}, {"eipalloc-", kindEIP}, {"sg-", kindSG}} {
		if len(lq) > len(p.pre) && strings.HasPrefix(lq, p.pre) {
			return query{kind: p.k, text: lq}
		}
	}
	bad := func() query {
		return query{kind: kindInvalid, text: q, err: fmt.Errorf("unrecognised query %q: not a valid IP address or CIDR", q)}
	}
	if strings.Contains(q, "/") {
		p, err := netip.ParsePrefix(q)
		if err != nil {
			return bad()
		}
		p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()).Masked()
		if !p.Addr().Is4() {
			return query{kind: kindInvalid, text: q, err: fmt.Errorf("unrecognised query %q: IPv6 CIDR search is not supported, use a full IPv6 address", q)}
		}
		w := "*"
		if oct := p.Bits() / 8; oct > 0 {
			parts := strings.Split(p.Addr().String(), ".")[:oct]
			w = strings.Join(parts, ".") + ".*"
		}
		return query{kind: kindPrefix, text: p.String(), wildcard: w, match: func(ip string) bool {
			a, err := netip.ParseAddr(ip)
			return err == nil && p.Contains(a.Unmap())
		}}
	}
	if a, err := netip.ParseAddr(q); err == nil {
		a = a.Unmap()
		switch {
		case a.Is4():
			return query{kind: kindIP, text: a.String()}
		case a.Zone() == "":
			return query{kind: kindIPv6, text: a.String()}
		}
		return bad()
	}
	if partialIPRe.MatchString(q) {
		return query{kind: kindPrefix, text: q, wildcard: q + "*", match: func(ip string) bool { return strings.HasPrefix(ip, q) }}
	}
	if dottedRe.MatchString(q) || (strings.Count(q, ":") >= 2 && ipv6LikeRe.MatchString(q)) {
		return bad()
	}
	return query{kind: kindName, text: q}
}

func detect(q string) kind { return parseQuery(q).kind }

// stats accumulates target outcomes across the fan-out.
type stats struct{ ok, skipped atomic.Int64 }

func (s *searcher) Run(ctx context.Context, env awsx.Env, params map[string]string) (<-chan module.Row, error) {
	raw := strings.TrimSpace(params["query"])
	if raw == "" {
		return nil, errors.New("query is required")
	}
	q := parseQuery(raw)
	out := make(chan module.Row, 32)
	send := func(r module.Row) bool {
		select {
		case out <- r:
			return true
		case <-ctx.Done():
			return false
		}
	}
	if q.kind == kindInvalid {
		go func() {
			defer close(out)
			if send(errRow(awsx.Account{}, "", q.err)) {
				send(summaryRow(len(env.Accounts), 0, 0, 0, 1, 0))
			}
		}()
		return out, nil
	}
	regions, rerr := awsx.ResolveRegions(ctx, env)
	var warn *module.Row
	if rerr != nil {
		if !errors.Is(rerr, awsx.ErrRegionsFallback) {
			return nil, fmt.Errorf("resolve regions: %w", rerr)
		}
		cause := strings.TrimPrefix(rerr.Error(), awsx.ErrRegionsFallback.Error()+": ")
		w := errRow(awsx.Account{}, "", fmt.Errorf("could not list enabled regions (%s); searched fallback list of %d regions - results may be incomplete", cause, len(regions)))
		w.Cells[0] = "WARNING"
		warn = &w
	}
	go func() {
		defer close(out)
		var st stats
		matches, errCount := 0, 0
		if warn != nil {
			errCount++
			if !send(*warn) {
				return
			}
		}
		results := fanout.RunRegional(ctx, env.Accounts, regions, env.Concurrency,
			func(ctx context.Context, a awsx.Account, region string) ([]module.Row, error) {
				cfg, err := env.Configs.ConfigFor(ctx, a)
				if err != nil {
					return nil, fmt.Errorf("config: %w", err)
				}
				res := s.searchRegion(ctx, s.newEC2(awsx.WithRegion(cfg, region)), a, region, q)
				switch {
				case len(res.errs) > 0:
					return res.rows, multiErr(res.errs)
				case res.skipped:
					st.skipped.Add(1)
				default:
					st.ok.Add(1)
				}
				return res.rows, nil
			})
		for r := range results {
			row := r.Value
			if r.Err != nil {
				row = errRow(r.Account, r.Region, r.Err)
				errCount++
			} else {
				matches++
			}
			if !send(row) {
				for range results {
				}
				return
			}
		}
		send(summaryRow(len(env.Accounts), len(regions), int(st.ok.Load()), int(st.skipped.Load()), errCount, matches))
	}()
	return out, nil
}

// summaryRow is always the last row so an empty result is never ambiguous.
func summaryRow(accounts, regions, ok, skipped, errs, matches int) module.Row {
	txt := fmt.Sprintf("searched %d accounts x %d regions: %d targets ok, %d skipped (region not enabled), %d errors; %d matches",
		accounts, regions, ok, skipped, errs, matches)
	cells := make([]string, 8)
	cells[0], cells[1] = "SUMMARY", txt
	return module.Row{Cells: cells, Detail: txt, Summary: true}
}

func errRow(a awsx.Account, region string, err error) module.Row {
	cells := make([]string, 8)
	cells[0], cells[1] = label(a), region
	detail := "Error: " + err.Error()
	if region != "" {
		detail = fmt.Sprintf("Account: %s (%s)\nRegion: %s\n%s", label(a), a.ID, region, strings.ReplaceAll(detail, "; ", "\n       "))
	}
	return module.Row{Account: a, Err: err, Cells: cells, Detail: detail}
}

// multiErr joins every per-call error of a target (not just the first).
type multiErrT []error

func multiErr(errs []error) error { return multiErrT(errs) }
func (m multiErrT) Error() string {
	ss := make([]string, len(m))
	for i, e := range m {
		ss[i] = e.Error()
	}
	return strings.Join(ss, "; ")
}
func (m multiErrT) Unwrap() []error { return m }

// notEnabled reports errors that mean the region is simply not usable for
// this account (opt-in region disabled / token not valid there): counted but
// not shown as errors. Access problems (UnauthorizedOperation, AuthFailure)
// are NOT in this set: they must be surfaced.
func notEnabled(err error) bool {
	var ae smithy.APIError
	if !errors.As(err, &ae) {
		return false
	}
	switch ae.ErrorCode() {
	case "OptInRequired", "InvalidClientTokenId", "UnrecognizedClientException":
		return true
	}
	return false
}

// callErr formats a failed Describe call, naming the call.
func callErr(call string, err error) error {
	var ae smithy.APIError
	if errors.As(err, &ae) {
		switch ae.ErrorCode() {
		case "UnauthorizedOperation", "AuthFailure":
			return fmt.Errorf("ec2:%s denied (%s): %s", call, ae.ErrorCode(), ae.ErrorMessage())
		}
	}
	return fmt.Errorf("ec2:%s: %w", call, err)
}

func label(a awsx.Account) string {
	switch {
	case a.Name != "":
		return a.Name
	case a.Profile != "":
		return a.Profile
	}
	return a.ID
}

func filter(name string, vals ...string) ec2types.Filter {
	return ec2types.Filter{Name: aws.String(name), Values: vals}
}

// plan is the set of Describe calls (and client-side checks) for one query.
type plan struct {
	inst, eip, eni [][]ec2types.Filter
	nameSub        string            // case-insensitive Name tag substring (kindName)
	ipMatch        func(string) bool // client-side IP check for prefix queries
}

func makePlan(q query) plan {
	switch q.kind {
	case kindID:
		return plan{inst: [][]ec2types.Filter{{filter("instance-id", q.text)}}}
	case kindIP:
		return plan{
			inst: [][]ec2types.Filter{{filter("private-ip-address", q.text)}, {filter("ip-address", q.text)}},
			eip:  [][]ec2types.Filter{{filter("public-ip", q.text)}, {filter("private-ip-address", q.text)}},
			eni:  [][]ec2types.Filter{{filter("addresses.private-ip-address", q.text)}, {filter("addresses.association.public-ip", q.text)}},
		}
	case kindIPv6:
		return plan{
			inst: [][]ec2types.Filter{{filter("network-interface.ipv6-addresses.ipv6-address", q.text)}},
			eni:  [][]ec2types.Filter{{filter("ipv6-addresses.ipv6-address", q.text)}},
		}
	case kindPrefix:
		return plan{
			inst:    [][]ec2types.Filter{{filter("private-ip-address", q.wildcard)}, {filter("ip-address", q.wildcard)}},
			eip:     [][]ec2types.Filter{{filter("public-ip", q.wildcard)}, {filter("private-ip-address", q.wildcard)}},
			eni:     [][]ec2types.Filter{{filter("addresses.private-ip-address", q.wildcard)}, {filter("addresses.association.public-ip", q.wildcard)}},
			ipMatch: q.match,
		}
	case kindENI:
		return plan{eni: [][]ec2types.Filter{{filter("network-interface-id", q.text)}}}
	case kindEIP:
		return plan{eip: [][]ec2types.Filter{{filter("allocation-id", q.text)}}}
	case kindSG:
		return plan{
			inst: [][]ec2types.Filter{{filter("instance.group-id", q.text)}},
			eni:  [][]ec2types.Filter{{filter("group-id", q.text)}},
		}
	}
	// EC2 wildcard matching is case-sensitive, so fetch every resource that
	// has a Name tag and match case-insensitively client-side.
	nf := [][]ec2types.Filter{{filter("tag-key", "Name")}}
	return plan{inst: nf, eip: nf, eni: nf, nameSub: strings.ToLower(q.text)}
}

func nameMatch(sub string, tags []ec2types.Tag) bool {
	return strings.Contains(strings.ToLower(tagValue(tags, "Name")), sub)
}

type regionResult struct {
	rows    []module.Row
	errs    []error
	skipped bool
}

func (s *searcher) searchRegion(ctx context.Context, c ec2API, a awsx.Account, region string, q query) regionResult {
	var res regionResult
	found := map[string]bool{} // instance IDs already reported
	seenErr := map[string]bool{}
	try := func(call string, err error) (stop bool) {
		if err == nil {
			return false
		}
		if notEnabled(err) {
			res.skipped = true
			return true
		}
		e := callErr(call, err)
		if !seenErr[e.Error()] {
			seenErr[e.Error()] = true
			res.errs = append(res.errs, e)
		}
		return false
	}
	exec := func(p plan) (stop bool) {
		for _, fl := range p.inst {
			insts, err := describeInstances(ctx, c, fl)
			for _, in := range insts {
				id := aws.ToString(in.InstanceId)
				if found[id] {
					continue
				}
				if p.nameSub != "" && !nameMatch(p.nameSub, in.Tags) {
					continue
				}
				if p.ipMatch != nil && !p.ipMatch(aws.ToString(in.PrivateIpAddress)) && !p.ipMatch(aws.ToString(in.PublicIpAddress)) {
					continue
				}
				found[id] = true
				res.rows = append(res.rows, instanceRow(a, region, in))
			}
			if try("DescribeInstances", err) {
				return true
			}
		}
		for _, fl := range p.eip {
			out, err := c.DescribeAddresses(ctx, &ec2.DescribeAddressesInput{Filters: fl})
			if try("DescribeAddresses", err) {
				return true
			}
			if err != nil {
				continue
			}
			for _, ad := range out.Addresses {
				if ad.InstanceId != nil && found[*ad.InstanceId] {
					continue
				}
				if p.nameSub != "" && !nameMatch(p.nameSub, ad.Tags) {
					continue
				}
				if p.ipMatch != nil && !p.ipMatch(aws.ToString(ad.PublicIp)) && !p.ipMatch(aws.ToString(ad.PrivateIpAddress)) {
					continue
				}
				eipID := aws.ToString(ad.AllocationId)
				if eipID == "" {
					eipID = aws.ToString(ad.PublicIp)
				}
				if rowsHave(res.rows, "eip", eipID) {
					continue
				}
				res.rows = append(res.rows, eipRow(a, region, ad))
			}
		}
		for _, fl := range p.eni {
			enis, err := describeENIs(ctx, c, fl)
			for _, ni := range enis {
				if ni.Attachment != nil && ni.Attachment.InstanceId != nil && found[*ni.Attachment.InstanceId] {
					continue
				}
				if p.nameSub != "" && !nameMatch(p.nameSub, ni.TagSet) {
					continue
				}
				if p.ipMatch != nil && !eniIPMatch(p.ipMatch, ni) {
					continue
				}
				if rowsHave(res.rows, "eni", aws.ToString(ni.NetworkInterfaceId)) {
					continue
				}
				res.rows = append(res.rows, eniRow(a, region, ni, q.text))
			}
			if try("DescribeNetworkInterfaces", err) {
				return true
			}
		}
		return false
	}
	if exec(makePlan(q)) {
		return res
	}
	// i-xxxx is an instance ID, but names like "i-tools" exist: fall back to
	// a Name substring search when the ID lookup finds nothing.
	if q.kind == kindID && len(res.rows) == 0 {
		exec(makePlan(query{kind: kindName, text: q.text}))
	}
	return res
}

func eniIPMatch(m func(string) bool, ni ec2types.NetworkInterface) bool {
	if m(aws.ToString(ni.PrivateIpAddress)) || (ni.Association != nil && m(aws.ToString(ni.Association.PublicIp))) {
		return true
	}
	for _, p := range ni.PrivateIpAddresses {
		if m(aws.ToString(p.PrivateIpAddress)) || (p.Association != nil && m(aws.ToString(p.Association.PublicIp))) {
			return true
		}
	}
	return false
}

// rowsHave dedupes by the visible Type (cell 2) and ID (cell 3) columns.
func rowsHave(rows []module.Row, typ, id string) bool {
	for _, r := range rows {
		if len(r.Cells) > 3 && r.Cells[2] == typ && r.Cells[3] == id {
			return true
		}
	}
	return false
}

func describeInstances(ctx context.Context, c ec2API, fl []ec2types.Filter) ([]ec2types.Instance, error) {
	var res []ec2types.Instance
	var tok *string
	for {
		out, err := c.DescribeInstances(ctx, &ec2.DescribeInstancesInput{Filters: fl, NextToken: tok})
		if err != nil {
			return res, err
		}
		for _, r := range out.Reservations {
			res = append(res, r.Instances...)
		}
		if out.NextToken == nil || *out.NextToken == "" {
			return res, nil
		}
		tok = out.NextToken
	}
}

func describeENIs(ctx context.Context, c ec2API, fl []ec2types.Filter) ([]ec2types.NetworkInterface, error) {
	var res []ec2types.NetworkInterface
	var tok *string
	for {
		out, err := c.DescribeNetworkInterfaces(ctx, &ec2.DescribeNetworkInterfacesInput{Filters: fl, NextToken: tok})
		if err != nil {
			return res, err
		}
		res = append(res, out.NetworkInterfaces...)
		if out.NextToken == nil || *out.NextToken == "" {
			return res, nil
		}
		tok = out.NextToken
	}
}

func tagValue(tags []ec2types.Tag, key string) string {
	for _, t := range tags {
		if aws.ToString(t.Key) == key {
			return aws.ToString(t.Value)
		}
	}
	return ""
}

func tagLines(tags []ec2types.Tag) string {
	if len(tags) == 0 {
		return "  (none)"
	}
	ls := make([]string, 0, len(tags))
	for _, t := range tags {
		ls = append(ls, fmt.Sprintf("  %s = %s", aws.ToString(t.Key), aws.ToString(t.Value)))
	}
	sort.Strings(ls)
	return strings.Join(ls, "\n")
}

func dash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

func instanceRow(a awsx.Account, region string, in ec2types.Instance) module.Row {
	id := aws.ToString(in.InstanceId)
	state := ""
	if in.State != nil {
		state = string(in.State.Name)
	}
	var sgs []string
	for _, g := range in.SecurityGroups {
		sgs = append(sgs, aws.ToString(g.GroupId))
	}
	profile := ""
	if in.IamInstanceProfile != nil {
		profile = aws.ToString(in.IamInstanceProfile.Arn)
	}
	launch := ""
	if in.LaunchTime != nil {
		launch = in.LaunchTime.UTC().Format("2006-01-02 15:04:05 UTC")
	}
	detail := fmt.Sprintf("Instance %s\nType: %s\nVPC: %s\nSubnet: %s\nSecurity groups: %s\nLaunched: %s\nIAM instance profile: %s\nTags:\n%s",
		id, string(in.InstanceType), dash(aws.ToString(in.VpcId)), dash(aws.ToString(in.SubnetId)),
		dash(strings.Join(sgs, ", ")), dash(launch), dash(profile), tagLines(in.Tags))
	name := tagValue(in.Tags, "Name")
	priv, pub := aws.ToString(in.PrivateIpAddress), aws.ToString(in.PublicIpAddress)
	return module.Row{
		Account: a,
		Cells:   []string{label(a), region, "instance", id, name, state, priv, pub},
		Detail:  detail,
	}
}

func eipRow(a awsx.Account, region string, ad ec2types.Address) module.Row {
	id := aws.ToString(ad.AllocationId)
	if id == "" {
		id = aws.ToString(ad.PublicIp)
	}
	assoc := "unassociated"
	if ad.AssociationId != nil {
		assoc = "associated"
	}
	detail := fmt.Sprintf("Elastic IP %s\nPublic IP: %s\nPrivate IP: %s\nStatus: %s\nInstance: %s\nNetwork interface: %s\nNIC owner: %s\nDomain: %s\nTags:\n%s",
		id, aws.ToString(ad.PublicIp), dash(aws.ToString(ad.PrivateIpAddress)), assoc,
		dash(aws.ToString(ad.InstanceId)), dash(aws.ToString(ad.NetworkInterfaceId)),
		dash(aws.ToString(ad.NetworkInterfaceOwnerId)), string(ad.Domain), tagLines(ad.Tags))
	state := assoc
	if ad.InstanceId != nil {
		state += " -> " + *ad.InstanceId
	} else if ad.NetworkInterfaceId != nil {
		state += " -> " + *ad.NetworkInterfaceId
	}
	return module.Row{
		Account: a,
		Cells:   []string{label(a), region, "eip", id, tagValue(ad.Tags, "Name"), state, aws.ToString(ad.PrivateIpAddress), aws.ToString(ad.PublicIp)},
		Detail:  detail,
	}
}

func eniRow(a awsx.Account, region string, ni ec2types.NetworkInterface, q string) module.Row {
	id := aws.ToString(ni.NetworkInterfaceId)
	priv := aws.ToString(ni.PrivateIpAddress)
	pub := ""
	if ni.Association != nil {
		pub = aws.ToString(ni.Association.PublicIp)
	}
	// Prefer the address pair that matched the query (may be a secondary IP).
	for _, p := range ni.PrivateIpAddresses {
		pp := aws.ToString(p.PrivateIpAddress)
		ap := ""
		if p.Association != nil {
			ap = aws.ToString(p.Association.PublicIp)
		}
		if pp == q || ap == q {
			priv, pub = pp, ap
			break
		}
	}
	attach := "unattached"
	if at := ni.Attachment; at != nil {
		attach = "attached"
		if at.InstanceId != nil {
			attach += " to instance " + *at.InstanceId
		}
		if at.InstanceOwnerId != nil {
			attach += " (owner " + *at.InstanceOwnerId + ")"
		}
	}
	var sgs []string
	for _, g := range ni.Groups {
		sgs = append(sgs, aws.ToString(g.GroupId))
	}
	requester := ""
	if ni.RequesterManaged != nil && *ni.RequesterManaged {
		requester = " (requester-managed)"
	}
	detail := fmt.Sprintf("Network interface %s\nDescription: %s\nInterface type: %s\nAttachment: %s\nRequester: %s%s\nVPC: %s\nSubnet: %s\nSecurity groups: %s\nTags:\n%s",
		id, dash(aws.ToString(ni.Description)), string(ni.InterfaceType), attach,
		dash(aws.ToString(ni.RequesterId)), requester,
		dash(aws.ToString(ni.VpcId)), dash(aws.ToString(ni.SubnetId)), dash(strings.Join(sgs, ", ")), tagLines(ni.TagSet))
	name := tagValue(ni.TagSet, "Name")
	if name == "" {
		name = aws.ToString(ni.Description)
	}
	return module.Row{
		Account: a,
		Cells:   []string{label(a), region, "eni", id, name, string(ni.Status), priv, pub},
		Detail:  detail,
	}
}
