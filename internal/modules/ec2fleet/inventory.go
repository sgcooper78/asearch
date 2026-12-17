package ec2fleet

import (
	"context"
	"fmt"
	"path"
	"sort"
	"strconv"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	ec2types "github.com/aws/aws-sdk-go-v2/service/ec2/types"

	"github.com/sgcooper78/asearch/internal/awsx"
	"github.com/sgcooper78/asearch/internal/module"
	"github.com/sgcooper78/asearch/internal/scan"
)

type instancesAPI interface {
	DescribeInstances(ctx context.Context, in *ec2.DescribeInstancesInput, optFns ...func(*ec2.Options)) (*ec2.DescribeInstancesOutput, error)
}

type inventory struct {
	list   bool // false: ec2-inventory (counts); true: ec2-instances (one row per instance)
	newEC2 func(aws.Config) instancesAPI
}

func init() {
	mk := func(c aws.Config) instancesAPI { return ec2.NewFromConfig(c) }
	module.Register(&inventory{newEC2: mk})
	module.Register(&inventory{list: true, newEC2: mk})
}

var validStates = map[string]bool{"pending": true, "running": true, "shutting-down": true, "terminated": true, "stopping": true, "stopped": true}

func (m *inventory) ID() string {
	if m.list {
		return "ec2-instances"
	}
	return "ec2-inventory"
}
func (m *inventory) Category() string { return "Compute" }
func (m *inventory) Name() string {
	if m.list {
		return "EC2 instances (full list)"
	}
	return "EC2 inventory (types, state, fleet)"
}
func (m *inventory) Description() string {
	if m.list {
		return "List every EC2 instance (ID, Name, type, state, AZ, IPs, launch time) across accounts and regions."
	}
	return "Count EC2 instances by account, region, instance type and state, with fleet-wide totals per type."
}
func (m *inventory) Columns() []string {
	if m.list {
		return []string{"Account", "Region", "InstanceID", "Name", "Type", "State", "AZ", "PrivateIP", "PublicIP", "Launched", "Platform", "Age(days)"}
	}
	return []string{"Account", "Region", "InstanceType", "State", "Count", "Names"}
}
func (m *inventory) Params() []module.Param {
	return []module.Param{
		{Key: "type", Label: "Instance type", Help: "e.g. m5.large, m5.* or comma list m5.*,c6i.large"},
		{Key: "state", Label: "State", Default: "running,stopped", Help: "comma list (running,stopped,pending,stopping,...) or all"},
		{Key: "query", Label: "Name/ID contains", Help: "substring of Name tag or instance ID"},
		{Key: "tag", Label: "Tag", Help: "key=value"},
	}
}

type invOpts struct {
	list    bool
	types   []string
	states  []string // nil = all
	query   string
	tagKey  string
	tagVal  string
	hasTag  bool
	filters []ec2types.Filter
}

func parseInv(params map[string]string, list bool) (invOpts, error) {
	var o invOpts
	o.list = list
	o.types = splitList(params["type"])
	st := params["state"]
	if strings.TrimSpace(st) == "" {
		st = "running,stopped"
	}
	for _, s := range splitList(strings.ToLower(st)) {
		if s == "all" {
			o.states = nil
			break
		}
		if !validStates[s] {
			return o, fmt.Errorf("unknown state %q (use pending, running, shutting-down, terminated, stopping, stopped or all)", s)
		}
		o.states = append(o.states, s)
	}
	o.query = strings.TrimSpace(params["query"])
	if t := strings.TrimSpace(params["tag"]); t != "" {
		k, v, ok := strings.Cut(t, "=")
		if !ok || strings.TrimSpace(k) == "" {
			return o, fmt.Errorf("tag must be key=value, got %q", t)
		}
		o.tagKey, o.tagVal, o.hasTag = strings.TrimSpace(k), strings.TrimSpace(v), true
	}
	if o.states != nil {
		o.filters = append(o.filters, ec2types.Filter{Name: aws.String("instance-state-name"), Values: o.states})
	}
	if len(o.types) > 0 {
		o.filters = append(o.filters, ec2types.Filter{Name: aws.String("instance-type"), Values: o.types})
	}
	if o.hasTag {
		o.filters = append(o.filters, ec2types.Filter{Name: aws.String("tag:" + o.tagKey), Values: []string{o.tagVal}})
	}
	return o, nil
}

func (o invOpts) match(in ec2types.Instance) bool {
	typ := string(in.InstanceType)
	if len(o.types) > 0 {
		ok := false
		for _, pat := range o.types {
			if m, _ := path.Match(pat, typ); m {
				ok = true
				break
			}
		}
		if !ok {
			return false
		}
	}
	if o.states != nil {
		st := ""
		if in.State != nil {
			st = string(in.State.Name)
		}
		ok := false
		for _, s := range o.states {
			if s == st {
				ok = true
			}
		}
		if !ok {
			return false
		}
	}
	if o.hasTag {
		ok := false
		for _, t := range in.Tags {
			if p(t.Key) == o.tagKey && p(t.Value) == o.tagVal {
				ok = true
			}
		}
		if !ok {
			return false
		}
	}
	return scan.Contains(nameTag(in.Tags), o.query) || (o.query != "" && scan.Contains(p(in.InstanceId), o.query))
}

func (m *inventory) Run(ctx context.Context, env awsx.Env, params map[string]string) (<-chan module.Row, error) {
	o, err := parseInv(params, m.list)
	if err != nil {
		return nil, err
	}
	opt := scan.Options{Columns: len(m.Columns())}
	inner, err := scan.Run(ctx, env, opt, func(ctx context.Context, cfg aws.Config, _ awsx.Account, region string) ([]module.Row, error) {
		api := m.newEC2(cfg)
		var insts []ec2types.Instance
		in := &ec2.DescribeInstancesInput{Filters: o.filters}
		for {
			out, err := api.DescribeInstances(ctx, in)
			if err != nil {
				return nil, err
			}
			for _, r := range out.Reservations {
				for _, i := range r.Instances {
					if o.match(i) {
						insts = append(insts, i)
					}
				}
			}
			if out.NextToken == nil || *out.NextToken == "" {
				break
			}
			in.NextToken = out.NextToken
		}
		if o.list {
			return listRows(insts, region), nil
		}
		return summaryRows(insts, region), nil
	})
	if err != nil {
		return nil, err
	}
	if o.list {
		return inner, nil
	}
	out := make(chan module.Row, 32)
	go func() {
		defer close(out)
		totals := map[string]int{}
		var last *module.Row
		send := func(r module.Row) bool {
			select {
			case out <- r:
				return true
			case <-ctx.Done():
				return false
			}
		}
		for r := range inner {
			if r.Summary {
				rr := r
				last = &rr
				continue
			}
			if r.Err == nil && len(r.Cells) > 4 {
				if n, err := strconv.Atoi(r.Cells[4]); err == nil {
					totals[r.Cells[2]] += n
				}
			}
			if !send(r) {
				for range inner {
				}
				return
			}
		}
		types := make([]string, 0, len(totals))
		for t := range totals {
			types = append(types, t)
		}
		sort.Strings(types)
		grand := 0
		for _, t := range types {
			grand += totals[t]
		}
		for _, t := range types {
			cells := make([]string, opt.Columns)
			cells[0], cells[1], cells[2], cells[3] = "ALL", "ALL", t, "(selected states)"
			cells[4] = strconv.Itoa(totals[t])
			d := fmt.Sprintf("Fleet total for %s across all accounts and regions: %d\nAll types combined: %d instances across %d types", t, totals[t], grand, len(types))
			if !send(module.Row{Cells: cells, Detail: d}) {
				return
			}
		}
		if last != nil {
			send(*last)
		}
	}()
	return out, nil
}

type sumKey struct{ typ, state string }

func summaryRows(insts []ec2types.Instance, region string) []module.Row {
	groups := map[sumKey][]ec2types.Instance{}
	for _, i := range insts {
		st := ""
		if i.State != nil {
			st = string(i.State.Name)
		}
		k := sumKey{string(i.InstanceType), st}
		groups[k] = append(groups[k], i)
	}
	keys := make([]sumKey, 0, len(groups))
	for k := range groups {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(a, b int) bool {
		if keys[a].typ != keys[b].typ {
			return keys[a].typ < keys[b].typ
		}
		return keys[a].state < keys[b].state
	})
	var rows []module.Row
	for _, k := range keys {
		g := groups[k]
		var names []string
		var lines []string
		for _, i := range g {
			n := nameTag(i.Tags)
			if n != "" && len(names) < 5 {
				names = append(names, n)
			}
			l := "  " + p(i.InstanceId)
			if n != "" {
				l += "  " + n
			}
			lines = append(lines, l)
		}
		sort.Strings(lines)
		nm := strings.Join(names, ", ")
		if len(g) > len(names) && nm != "" {
			nm += ", …"
		}
		detail := fmt.Sprintf("Region: %s\nInstance type: %s\nState: %s\nCount: %d\nInstances:\n%s", region, k.typ, k.state, len(g), strings.Join(lines, "\n"))
		rows = append(rows, module.Row{Cells: []string{"", region, k.typ, k.state, strconv.Itoa(len(g)), nm}, Detail: detail})
	}
	return rows
}

func listRows(insts []ec2types.Instance, region string) []module.Row {
	sort.Slice(insts, func(a, b int) bool { return p(insts[a].InstanceId) < p(insts[b].InstanceId) })
	var rows []module.Row
	for _, i := range insts {
		st, az := "", ""
		if i.State != nil {
			st = string(i.State.Name)
		}
		if i.Placement != nil {
			az = p(i.Placement.AvailabilityZone)
		}
		plat := p(i.PlatformDetails)
		if plat == "" {
			plat = string(i.Platform)
		}
		name := nameTag(i.Tags)
		// Cells follow the shared column set: ID, Name, Type, State, AZ, ...
		cells := []string{"", region, p(i.InstanceId), name, string(i.InstanceType), st, az, p(i.PrivateIpAddress), p(i.PublicIpAddress), fmtTime(i.LaunchTime), plat, ageDays(i.LaunchTime)}
		detail := fmt.Sprintf("Instance: %s\nName: %s\nType: %s\nState: %s\nRegion/AZ: %s / %s\nPrivate IP: %s\nPublic IP: %s\nVPC: %s\nSubnet: %s\nImage: %s\nKey pair: %s\nPlatform: %s\nLaunched: %s (%s days ago)\nTags:\n%s",
			p(i.InstanceId), name, i.InstanceType, st, region, az, p(i.PrivateIpAddress), p(i.PublicIpAddress), p(i.VpcId), p(i.SubnetId), p(i.ImageId), p(i.KeyName), plat, fmtTime(i.LaunchTime), ageDays(i.LaunchTime), tagLines(i.Tags))
		rows = append(rows, module.Row{Cells: cells, Detail: detail})
	}
	return rows
}
