package securityfind

import (
	"context"
	"fmt"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/accessanalyzer"
	"github.com/aws/aws-sdk-go-v2/service/cloudtrail"
	"github.com/aws/aws-sdk-go-v2/service/configservice"
	"github.com/aws/aws-sdk-go-v2/service/guardduty"
	"github.com/aws/aws-sdk-go-v2/service/securityhub"

	"github.com/sgcooper78/asearch/internal/awsx"
	"github.com/sgcooper78/asearch/internal/module"
	"github.com/sgcooper78/asearch/internal/scan"
)

type gdAPI interface {
	ListDetectors(ctx context.Context, in *guardduty.ListDetectorsInput, optFns ...func(*guardduty.Options)) (*guardduty.ListDetectorsOutput, error)
	GetDetector(ctx context.Context, in *guardduty.GetDetectorInput, optFns ...func(*guardduty.Options)) (*guardduty.GetDetectorOutput, error)
}
type shAPI interface {
	DescribeHub(ctx context.Context, in *securityhub.DescribeHubInput, optFns ...func(*securityhub.Options)) (*securityhub.DescribeHubOutput, error)
}
type ctAPI interface {
	DescribeTrails(ctx context.Context, in *cloudtrail.DescribeTrailsInput, optFns ...func(*cloudtrail.Options)) (*cloudtrail.DescribeTrailsOutput, error)
	GetTrailStatus(ctx context.Context, in *cloudtrail.GetTrailStatusInput, optFns ...func(*cloudtrail.Options)) (*cloudtrail.GetTrailStatusOutput, error)
}
type cfgAPI interface {
	DescribeConfigurationRecorders(ctx context.Context, in *configservice.DescribeConfigurationRecordersInput, optFns ...func(*configservice.Options)) (*configservice.DescribeConfigurationRecordersOutput, error)
	DescribeConfigurationRecorderStatus(ctx context.Context, in *configservice.DescribeConfigurationRecorderStatusInput, optFns ...func(*configservice.Options)) (*configservice.DescribeConfigurationRecorderStatusOutput, error)
}
type aaAPI interface {
	ListAnalyzers(ctx context.Context, in *accessanalyzer.ListAnalyzersInput, optFns ...func(*accessanalyzer.Options)) (*accessanalyzer.ListAnalyzersOutput, error)
}

// secClients bundles the per-region clients the posture check needs.
type secClients struct {
	gd  gdAPI
	sh  shAPI
	ct  ctAPI
	cfg cfgAPI
	aa  aaAPI
}

type securityServices struct {
	newClients func(aws.Config) secClients
}

func init() {
	module.Register(&securityServices{newClients: func(c aws.Config) secClients {
		return secClients{
			gd: guardduty.NewFromConfig(c), sh: securityhub.NewFromConfig(c), ct: cloudtrail.NewFromConfig(c),
			cfg: configservice.NewFromConfig(c), aa: accessanalyzer.NewFromConfig(c),
		}
	}})
}

func (m *securityServices) ID() string       { return "security-services" }
func (m *securityServices) Category() string { return catSecurity }
func (m *securityServices) Name() string {
	return "Security services status (GuardDuty, Security Hub, CloudTrail, Config, Access Analyzer)"
}
func (m *securityServices) Description() string {
	return "Per account and region: is GuardDuty, Security Hub, CloudTrail (home-region trails), AWS Config and IAM Access Analyzer on? Use only_gaps to list just the regions with something off."
}
func (m *securityServices) Columns() []string {
	return []string{"Account", "Region", "GuardDuty", "SecurityHub", "CloudTrail", "Config", "AccessAnalyzer", "Notes"}
}
func (m *securityServices) Params() []module.Param {
	return []module.Param{{Key: "only_gaps", Label: "Only gaps", Default: "false", Help: "true = only rows where at least one service is off"}}
}

func (m *securityServices) Run(ctx context.Context, env awsx.Env, params map[string]string) (<-chan module.Row, error) {
	gaps, err := parseBool(params, "only_gaps", false)
	if err != nil {
		return nil, err
	}
	return scan.Run(ctx, env, scan.Options{Columns: len(m.Columns())},
		func(ctx context.Context, cfg aws.Config, a awsx.Account, region string) ([]module.Row, error) {
			return m.scanTarget(ctx, m.newClients(cfg), a, region, gaps)
		})
}

// svcResult is one service's state plus an optional note.
type svcResult struct {
	state string
	note  string
}

// classify turns an error into a cell state. fatal errors (disabled region)
// are returned so scan can skip the whole target.
func classify(err error) (state string, fatal error) {
	switch {
	case isDenied(err):
		return "n/a (denied)", nil
	case isNoEndpoint(err):
		return "n/a", nil
	case scan.Skippable(err):
		return "", err
	}
	return "n/a (error)", nil
}

func (m *securityServices) scanTarget(ctx context.Context, c secClients, a awsx.Account, region string, onlyGaps bool) ([]module.Row, error) {
	checks := []func(context.Context, secClients, string) (svcResult, error){checkGuardDuty, checkSecurityHub, checkCloudTrail, checkConfig, checkAnalyzer}
	names := []string{"GuardDuty", "SecurityHub", "CloudTrail", "Config", "AccessAnalyzer"}
	res := make([]svcResult, len(checks))
	var notes []string
	gap := false
	for i, f := range checks {
		r, err := f(ctx, c, region)
		if err != nil {
			st, fatal := classify(err)
			if fatal != nil {
				return nil, fatal
			}
			r = svcResult{state: st}
			if st == "n/a (error)" {
				r.note = names[i] + ": " + err.Error()
			}
		}
		res[i] = r
		if r.state == "off" {
			gap = true
		}
		if r.note != "" {
			notes = append(notes, r.note)
		}
	}
	if onlyGaps && !gap {
		return nil, nil
	}
	cells := []string{scan.Label(a), region}
	detail := []string{"Account: " + scan.Label(a) + " (" + a.ID + ")", "Region: " + region}
	for i, r := range res {
		cells = append(cells, r.state)
		detail = append(detail, names[i]+": "+r.state)
	}
	note := strings.Join(notes, "; ")
	cells = append(cells, note)
	detail = append(detail, "Notes: "+note)
	return []module.Row{{Account: a, Cells: cells, Detail: lines(detail...)}}, nil
}

func checkGuardDuty(ctx context.Context, c secClients, _ string) (svcResult, error) {
	var ids []string
	in := &guardduty.ListDetectorsInput{}
	for {
		out, err := c.gd.ListDetectors(ctx, in)
		if err != nil {
			return svcResult{}, err
		}
		ids = append(ids, out.DetectorIds...)
		if out.NextToken == nil || *out.NextToken == "" {
			break
		}
		in.NextToken = out.NextToken
	}
	if len(ids) == 0 {
		return svcResult{state: "off", note: "no GuardDuty detector"}, nil
	}
	for _, id := range ids {
		d, err := c.gd.GetDetector(ctx, &guardduty.GetDetectorInput{DetectorId: aws.String(id)})
		if err != nil {
			if isDenied(err) {
				return svcResult{state: "n/a (denied)"}, nil
			}
			return svcResult{}, err
		}
		if string(d.Status) == "ENABLED" {
			return svcResult{state: "on"}, nil
		}
	}
	return svcResult{state: "off", note: "GuardDuty detector disabled"}, nil
}

func checkSecurityHub(ctx context.Context, c secClients, _ string) (svcResult, error) {
	_, err := c.sh.DescribeHub(ctx, &securityhub.DescribeHubInput{})
	if err != nil {
		switch scan.Code(err) {
		case "ResourceNotFoundException", "InvalidAccessException":
			return svcResult{state: "off"}, nil
		}
		return svcResult{}, err
	}
	return svcResult{state: "on"}, nil
}

func checkCloudTrail(ctx context.Context, c secClients, region string) (svcResult, error) {
	out, err := c.ct.DescribeTrails(ctx, &cloudtrail.DescribeTrailsInput{IncludeShadowTrails: aws.Bool(true)})
	if err != nil {
		return svcResult{}, err
	}
	home, logging := 0, 0
	covered := ""
	for _, t := range out.TrailList {
		if aws.ToString(t.HomeRegion) != region {
			if aws.ToBool(t.IsMultiRegionTrail) && covered == "" {
				covered = aws.ToString(t.Name)
			}
			continue
		}
		home++
		id := t.TrailARN
		if id == nil {
			id = t.Name
		}
		st, err := c.ct.GetTrailStatus(ctx, &cloudtrail.GetTrailStatusInput{Name: id})
		if err != nil {
			if isDenied(err) {
				return svcResult{state: "n/a (denied)"}, nil
			}
			return svcResult{}, err
		}
		if aws.ToBool(st.IsLogging) {
			logging++
		}
	}
	note := ""
	if covered != "" {
		note = "multi-region trail " + covered + " also covers this region"
	}
	switch {
	case home == 0:
		return svcResult{state: "off", note: note}, nil
	case logging == 0:
		return svcResult{state: "off", note: fmt.Sprintf("%d trail(s), none logging", home)}, nil
	}
	return svcResult{state: "on", note: ""}, nil
}

func checkConfig(ctx context.Context, c secClients, _ string) (svcResult, error) {
	rec, err := c.cfg.DescribeConfigurationRecorders(ctx, &configservice.DescribeConfigurationRecordersInput{})
	if err != nil {
		return svcResult{}, err
	}
	if len(rec.ConfigurationRecorders) == 0 {
		return svcResult{state: "off", note: "no Config recorder"}, nil
	}
	st, err := c.cfg.DescribeConfigurationRecorderStatus(ctx, &configservice.DescribeConfigurationRecorderStatusInput{})
	if err != nil {
		return svcResult{}, err
	}
	for _, s := range st.ConfigurationRecordersStatus {
		if s.Recording {
			return svcResult{state: "on"}, nil
		}
	}
	return svcResult{state: "off", note: "Config recorder stopped"}, nil
}

func checkAnalyzer(ctx context.Context, c secClients, _ string) (svcResult, error) {
	in := &accessanalyzer.ListAnalyzersInput{}
	n := 0
	for {
		out, err := c.aa.ListAnalyzers(ctx, in)
		if err != nil {
			return svcResult{}, err
		}
		for _, an := range out.Analyzers {
			if string(an.Status) == "ACTIVE" {
				n++
			}
		}
		if out.NextToken == nil || *out.NextToken == "" {
			break
		}
		in.NextToken = out.NextToken
	}
	if n == 0 {
		return svcResult{state: "off", note: "no active analyzer"}, nil
	}
	return svcResult{state: "on"}, nil
}
