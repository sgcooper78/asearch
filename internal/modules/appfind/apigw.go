package appfind

import (
	"context"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/apigateway"
	"github.com/aws/aws-sdk-go-v2/service/apigatewayv2"

	"github.com/sgcooper78/asearch/internal/awsx"
	"github.com/sgcooper78/asearch/internal/module"
	"github.com/sgcooper78/asearch/internal/scan"
)

type apigwV1API interface {
	GetRestApis(ctx context.Context, in *apigateway.GetRestApisInput, optFns ...func(*apigateway.Options)) (*apigateway.GetRestApisOutput, error)
	GetStages(ctx context.Context, in *apigateway.GetStagesInput, optFns ...func(*apigateway.Options)) (*apigateway.GetStagesOutput, error)
}

type apigwV2API interface {
	GetApis(ctx context.Context, in *apigatewayv2.GetApisInput, optFns ...func(*apigatewayv2.Options)) (*apigatewayv2.GetApisOutput, error)
}

type apigwFind struct {
	newV1 func(aws.Config) apigwV1API
	newV2 func(aws.Config) apigwV2API
}

func init() {
	module.Register(&apigwFind{
		newV1: func(c aws.Config) apigwV1API { return apigateway.NewFromConfig(c) },
		newV2: func(c aws.Config) apigwV2API { return apigatewayv2.NewFromConfig(c) },
	})
}

func (m *apigwFind) ID() string       { return "apigateway-find" }
func (m *apigwFind) Category() string { return category }
func (m *apigwFind) Name() string     { return "API Gateway APIs" }
func (m *apigwFind) Description() string {
	return "Finds API Gateway REST, HTTP and WebSocket APIs by name or ID, with endpoint type, stages (matches only) and invoke URL pattern. Metadata only."
}
func (m *apigwFind) Columns() []string {
	return []string{"Account", "Region", "Kind", "Name", "ID", "Endpoint type", "Stages", "Created", "Invoke URL pattern"}
}
func (m *apigwFind) Params() []module.Param {
	return []module.Param{{Key: "query", Label: "Name/ID contains", Help: "optional"}}
}

func (m *apigwFind) Run(ctx context.Context, env awsx.Env, params map[string]string) (<-chan module.Row, error) {
	q := strings.TrimSpace(params["query"])
	return scan.Run(ctx, env, scan.Options{Columns: len(m.Columns())},
		func(ctx context.Context, cfg aws.Config, a awsx.Account, region string) ([]module.Row, error) {
			return m.scanTarget(ctx, m.newV1(cfg), m.newV2(cfg), a, region, q)
		})
}

func (m *apigwFind) scanTarget(ctx context.Context, v1 apigwV1API, v2 apigwV2API, a awsx.Account, region, q string) ([]module.Row, error) {
	var rows []module.Row
	in := &apigateway.GetRestApisInput{}
	for {
		out, err := v1.GetRestApis(ctx, in)
		if err != nil {
			return rows, err
		}
		for _, api := range out.Items {
			id, name := aws.ToString(api.Id), aws.ToString(api.Name)
			if !scan.Contains(name, q) && !scan.Contains(id, q) {
				continue
			}
			var et []string
			if api.EndpointConfiguration != nil {
				for _, t := range api.EndpointConfiguration.Types {
					et = append(et, string(t))
				}
			}
			stages := m.stages(ctx, v1, id)
			rows = append(rows, m.row(a, region, "rest", name, id, orNA(strings.Join(et, ",")), stages, fmtTime(api.CreatedDate),
				"https://"+id+".execute-api."+region+".amazonaws.com/{stage}", aws.ToString(api.Description)))
		}
		if out.Position == nil {
			break
		}
		in.Position = out.Position
	}
	in2 := &apigatewayv2.GetApisInput{}
	for {
		out, err := v2.GetApis(ctx, in2)
		if err != nil {
			return rows, err
		}
		for _, api := range out.Items {
			id, name := aws.ToString(api.ApiId), aws.ToString(api.Name)
			if !scan.Contains(name, q) && !scan.Contains(id, q) {
				continue
			}
			kind := strings.ToLower(string(api.ProtocolType))
			if kind == "" {
				kind = "http"
			}
			rows = append(rows, m.row(a, region, kind, name, id, "n/a", "n/a", fmtTime(api.CreatedDate),
				aws.ToString(api.ApiEndpoint), aws.ToString(api.Description)))
		}
		if out.NextToken == nil {
			return rows, nil
		}
		in2.NextToken = out.NextToken
	}
}

// stages tolerates a denied GetStages: the row is kept with n/a.
func (m *apigwFind) stages(ctx context.Context, c apigwV1API, id string) string {
	out, err := c.GetStages(ctx, &apigateway.GetStagesInput{RestApiId: aws.String(id)})
	if err != nil {
		return na
	}
	var s []string
	for _, st := range out.Item {
		s = append(s, aws.ToString(st.StageName))
	}
	return strings.Join(s, ",")
}

func (m *apigwFind) row(a awsx.Account, region, kind, name, id, et, stages, created, url, desc string) module.Row {
	return module.Row{
		Account: a,
		Cells:   []string{scan.Label(a), region, kind, name, id, et, stages, created, url},
		Detail: lines(
			"Account: "+scan.Label(a)+" ("+a.ID+")",
			"Region: "+region,
			"Kind: "+kind,
			"Name: "+name,
			"ID: "+id,
			"Endpoint type: "+et,
			"Stages: "+stages,
			"Created: "+created,
			"Invoke URL pattern: "+url,
			"Description: "+desc,
		),
	}
}
