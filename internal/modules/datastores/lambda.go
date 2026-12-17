package datastores

import (
	"context"
	"fmt"
	"sort"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/lambda"
	lambdatypes "github.com/aws/aws-sdk-go-v2/service/lambda/types"

	"github.com/sgcooper78/asearch/internal/awsx"
	"github.com/sgcooper78/asearch/internal/module"
	"github.com/sgcooper78/asearch/internal/scan"
)

// deprecatedRuntimes is a POINT-IN-TIME list of Lambda runtime identifiers
// that AWS has deprecated (end of support reached, or announced such that new
// functions can no longer be created). It is maintained by hand and will go
// stale: check https://docs.aws.amazon.com/lambda/latest/dg/lambda-runtimes.html
// for the current schedule. "provided" is the Amazon Linux 1 custom runtime.
var deprecatedRuntimes = map[string]bool{
	"python2.7": true, "python3.6": true, "python3.7": true, "python3.8": true,
	"nodejs": true, "nodejs4.3": true, "nodejs4.3-edge": true, "nodejs6.10": true,
	"nodejs8.10": true, "nodejs10.x": true, "nodejs12.x": true, "nodejs14.x": true,
	"nodejs16.x":    true,
	"dotnetcore1.0": true, "dotnetcore2.0": true, "dotnetcore2.1": true,
	"dotnetcore3.1": true, "dotnet5.0": true, "dotnet6": true,
	"ruby2.5": true, "ruby2.7": true,
	"java8": true, "go1.x": true, "provided": true,
}

func isDeprecatedRuntime(r string) bool { return deprecatedRuntimes[strings.ToLower(r)] }

// lambdaAPI is the read-only subset of the Lambda client used here.
type lambdaAPI interface {
	ListFunctions(ctx context.Context, in *lambda.ListFunctionsInput, optFns ...func(*lambda.Options)) (*lambda.ListFunctionsOutput, error)
}

type lambdaFind struct {
	newClient func(aws.Config) lambdaAPI
}

func init() {
	module.Register(&lambdaFind{newClient: func(c aws.Config) lambdaAPI { return lambda.NewFromConfig(c) }})
}

func (m *lambdaFind) ID() string       { return "lambda-find" }
func (m *lambdaFind) Category() string { return "Data" }
func (m *lambdaFind) Name() string     { return "Lambda functions" }
func (m *lambdaFind) Description() string {
	return "List Lambda functions across accounts and regions; filter by name/ARN, runtime, or deprecated runtimes. Environment variable names are shown, never values."
}
func (m *lambdaFind) Columns() []string {
	return []string{"Account", "Region", "Function", "Runtime", "Memory", "Timeout", "CodeSizeMB", "LastModified", "Handler/PackageType", "Role"}
}
func (m *lambdaFind) Params() []module.Param {
	return []module.Param{
		{Key: "query", Label: "Query", Help: "optional substring of function name or ARN (empty = all)"},
		{Key: "runtime", Label: "Runtime", Help: "optional runtime substring, e.g. python3.8"},
		{Key: "deprecated", Label: "Deprecated only", Help: "true = only deprecated/EOL runtimes (point-in-time list)", Default: "false"},
	}
}

func (m *lambdaFind) Run(ctx context.Context, env awsx.Env, p map[string]string) (<-chan module.Row, error) {
	q := strings.TrimSpace(p["query"])
	rt := strings.TrimSpace(p["runtime"])
	dep := truthy(p["deprecated"])
	return scan.Run(ctx, env, scan.Options{Columns: len(m.Columns())},
		func(ctx context.Context, cfg aws.Config, a awsx.Account, region string) ([]module.Row, error) {
			fns, err := listFunctions(ctx, m.newClient(cfg))
			if err != nil {
				return nil, fmt.Errorf("lambda:ListFunctions: %w", err)
			}
			var rows []module.Row
			for _, f := range fns {
				name, arn, runtime := aws.ToString(f.FunctionName), aws.ToString(f.FunctionArn), string(f.Runtime)
				if !anyContains(q, name, arn) || !scan.Contains(runtime, rt) {
					continue
				}
				if dep && !isDeprecatedRuntime(runtime) {
					continue
				}
				rows = append(rows, lambdaRow(a, region, f))
			}
			return rows, nil
		})
}

func listFunctions(ctx context.Context, c lambdaAPI) ([]lambdatypes.FunctionConfiguration, error) {
	var res []lambdatypes.FunctionConfiguration
	var marker *string
	for {
		out, err := c.ListFunctions(ctx, &lambda.ListFunctionsInput{Marker: marker})
		if err != nil {
			return res, err
		}
		res = append(res, out.Functions...)
		if out.NextMarker == nil || *out.NextMarker == "" {
			return res, nil
		}
		marker = out.NextMarker
	}
}

func lambdaRow(a awsx.Account, region string, f lambdatypes.FunctionConfiguration) module.Row {
	runtime := string(f.Runtime)
	hp := string(f.PackageType)
	if h := aws.ToString(f.Handler); h != "" {
		hp = h + " / " + hp
	}
	rtNote := dash(runtime)
	if isDeprecatedRuntime(runtime) {
		rtNote += " (DEPRECATED)"
	}
	// Names only: values may hold secrets and are deliberately never read.
	var envNames []string
	if f.Environment != nil {
		for k := range f.Environment.Variables {
			envNames = append(envNames, k)
		}
		sort.Strings(envNames)
	}
	vpc := "none"
	if v := f.VpcConfig; v != nil && aws.ToString(v.VpcId) != "" {
		vpc = fmt.Sprintf("%s\n  Subnets: %s\n  Security groups: %s", aws.ToString(v.VpcId),
			joinOr(v.SubnetIds, ", "), joinOr(v.SecurityGroupIds, ", "))
	}
	var layers []string
	for _, l := range f.Layers {
		layers = append(layers, aws.ToString(l.Arn))
	}
	var archs []string
	for _, x := range f.Architectures {
		archs = append(archs, string(x))
	}
	detail := fmt.Sprintf("Function %s\nARN: %s\nRuntime: %s\nHandler: %s\nPackage type: %s\nMemory: %s MB\nTimeout: %s s\nCode size: %s MB\nLast modified: %s\nRole: %s\nArchitectures: %s\nEnvironment variable names (values not read): %s\nVPC: %s\nLayers: %s",
		aws.ToString(f.FunctionName), aws.ToString(f.FunctionArn), rtNote, dash(aws.ToString(f.Handler)),
		dash(string(f.PackageType)), num32(f.MemorySize), num32(f.Timeout), mb(f.CodeSize),
		dash(aws.ToString(f.LastModified)), dash(aws.ToString(f.Role)), joinOr(archs, ", "),
		joinOr(envNames, ", "), vpc, joinOr(layers, "\n  "))
	return module.Row{
		Account: a,
		Cells: []string{scan.Label(a), region, aws.ToString(f.FunctionName), runtime, num32(f.MemorySize), num32(f.Timeout),
			mb(f.CodeSize), aws.ToString(f.LastModified), hp, aws.ToString(f.Role)},
		Detail: detail,
	}
}
