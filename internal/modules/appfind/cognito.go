package appfind

import (
	"context"
	"fmt"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/cognitoidentityprovider"

	"github.com/sgcooper78/asearch/internal/awsx"
	"github.com/sgcooper78/asearch/internal/module"
	"github.com/sgcooper78/asearch/internal/scan"
)

type cognitoAPI interface {
	ListUserPools(ctx context.Context, in *cognitoidentityprovider.ListUserPoolsInput, optFns ...func(*cognitoidentityprovider.Options)) (*cognitoidentityprovider.ListUserPoolsOutput, error)
	DescribeUserPool(ctx context.Context, in *cognitoidentityprovider.DescribeUserPoolInput, optFns ...func(*cognitoidentityprovider.Options)) (*cognitoidentityprovider.DescribeUserPoolOutput, error)
}

type cognitoFind struct{ newClient func(aws.Config) cognitoAPI }

func init() {
	module.Register(&cognitoFind{newClient: func(c aws.Config) cognitoAPI { return cognitoidentityprovider.NewFromConfig(c) }})
}

func (m *cognitoFind) ID() string       { return "cognito-find" }
func (m *cognitoFind) Category() string { return category }
func (m *cognitoFind) Name() string     { return "Cognito user pools" }
func (m *cognitoFind) Description() string {
	return "Finds Cognito user pools by name/ID with MFA configuration, deletion protection and estimated user count. Users are never listed."
}
func (m *cognitoFind) Columns() []string {
	return []string{"Account", "Region", "PoolName", "ID", "MFA", "DeletionProtection", "Users(est)", "Created"}
}
func (m *cognitoFind) Params() []module.Param {
	return []module.Param{{Key: "query", Label: "Name/ID contains", Help: "optional"}}
}

func (m *cognitoFind) Run(ctx context.Context, env awsx.Env, params map[string]string) (<-chan module.Row, error) {
	q := strings.TrimSpace(params["query"])
	return scan.Run(ctx, env, scan.Options{Columns: len(m.Columns())},
		func(ctx context.Context, cfg aws.Config, a awsx.Account, region string) ([]module.Row, error) {
			return m.scanTarget(ctx, m.newClient(cfg), a, region, q)
		})
}

func (m *cognitoFind) scanTarget(ctx context.Context, c cognitoAPI, a awsx.Account, region, q string) ([]module.Row, error) {
	var rows []module.Row
	in := &cognitoidentityprovider.ListUserPoolsInput{MaxResults: aws.Int32(60)}
	for {
		out, err := c.ListUserPools(ctx, in)
		if err != nil {
			return rows, err
		}
		for _, p := range out.UserPools {
			id, name := aws.ToString(p.Id), aws.ToString(p.Name)
			if !scan.Contains(name, q) && !scan.Contains(id, q) {
				continue
			}
			mfa, del, users, arn := na, na, na, ""
			if d, err := c.DescribeUserPool(ctx, &cognitoidentityprovider.DescribeUserPoolInput{UserPoolId: p.Id}); err == nil && d.UserPool != nil {
				mfa = orNA(string(d.UserPool.MfaConfiguration))
				del = orNA(string(d.UserPool.DeletionProtection))
				users = fmt.Sprint(d.UserPool.EstimatedNumberOfUsers)
				arn = aws.ToString(d.UserPool.Arn)
			}
			created := fmtTime(p.CreationDate)
			rows = append(rows, module.Row{
				Account: a,
				Cells:   []string{scan.Label(a), region, name, id, mfa, del, users, created},
				Detail: lines(
					"Account: "+scan.Label(a)+" ("+a.ID+")",
					"Region: "+region,
					"Pool: "+name,
					"ID: "+id,
					"ARN: "+arn,
					"MFA: "+mfa,
					"Deletion protection: "+del,
					"Estimated users: "+users,
					"Created: "+created,
				),
			})
		}
		if out.NextToken == nil {
			return rows, nil
		}
		in.NextToken = out.NextToken
	}
}
