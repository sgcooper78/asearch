package opsfind

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/codebuild"
	cbtypes "github.com/aws/aws-sdk-go-v2/service/codebuild/types"
	"github.com/aws/aws-sdk-go-v2/service/codepipeline"

	"github.com/sgcooper78/asearch/internal/awsx"
	"github.com/sgcooper78/asearch/internal/module"
	"github.com/sgcooper78/asearch/internal/scan"
)

type cbAPI interface {
	ListProjects(ctx context.Context, in *codebuild.ListProjectsInput, optFns ...func(*codebuild.Options)) (*codebuild.ListProjectsOutput, error)
	BatchGetProjects(ctx context.Context, in *codebuild.BatchGetProjectsInput, optFns ...func(*codebuild.Options)) (*codebuild.BatchGetProjectsOutput, error)
}

type cpAPI interface {
	ListPipelines(ctx context.Context, in *codepipeline.ListPipelinesInput, optFns ...func(*codepipeline.Options)) (*codepipeline.ListPipelinesOutput, error)
}

type cicdFind struct {
	newCB func(aws.Config) cbAPI
	newCP func(aws.Config) cpAPI
}

func init() {
	module.Register(&cicdFind{
		newCB: func(c aws.Config) cbAPI { return codebuild.NewFromConfig(c) },
		newCP: func(c aws.Config) cpAPI { return codepipeline.NewFromConfig(c) },
	})
}

func (m *cicdFind) ID() string       { return "cicd-find" }
func (m *cicdFind) Category() string { return "Operations" }
func (m *cicdFind) Name() string     { return "CodeBuild projects and CodePipeline pipelines" }
func (m *cicdFind) Description() string {
	return "List CodeBuild projects and CodePipeline pipelines (metadata only: source, environment, role, dates)."
}
func (m *cicdFind) Columns() []string {
	return []string{"Account", "Region", "Kind", "Name", "Source/Version", "Environment/Updated", "ServiceRole", "Created"}
}
func (m *cicdFind) Params() []module.Param {
	return []module.Param{
		{Key: "kind", Label: "Kind", Default: "all", Help: "codebuild, codepipeline or all"},
		{Key: "query", Label: "Name contains"},
	}
}

func (m *cicdFind) Run(ctx context.Context, env awsx.Env, params map[string]string) (<-chan module.Row, error) {
	kind, err := enumParam(params, "kind", "all", "codebuild", "codepipeline", "all")
	if err != nil {
		return nil, err
	}
	query := strings.TrimSpace(params["query"])
	return scan.Run(ctx, env, scan.Options{Columns: len(m.Columns())}, func(ctx context.Context, cfg aws.Config, _ awsx.Account, region string) ([]module.Row, error) {
		var rows []module.Row
		if kind != "codepipeline" {
			r, err := m.codeBuild(ctx, m.newCB(cfg), region, query)
			if err != nil {
				if !(denied(err) && kind == "all") {
					return nil, err
				}
				r = []module.Row{{Cells: []string{"", region, "codebuild", "n/a", "access denied", "", "", ""}, Detail: "CodeBuild list was denied: " + err.Error()}}
			}
			rows = append(rows, r...)
		}
		if kind != "codebuild" {
			r, err := m.codePipeline(ctx, m.newCP(cfg), region, query)
			if err != nil {
				if !(denied(err) && kind == "all") {
					return nil, err
				}
				r = []module.Row{{Cells: []string{"", region, "codepipeline", "n/a", "access denied", "", "", ""}, Detail: "CodePipeline list was denied: " + err.Error()}}
			}
			rows = append(rows, r...)
		}
		return rows, nil
	})
}

func (m *cicdFind) codeBuild(ctx context.Context, api cbAPI, region, query string) ([]module.Row, error) {
	in := &codebuild.ListProjectsInput{}
	var names []string
	for {
		out, err := api.ListProjects(ctx, in)
		if err != nil {
			return nil, err
		}
		for _, n := range out.Projects {
			if scan.Contains(n, query) {
				names = append(names, n)
			}
		}
		if out.NextToken == nil || *out.NextToken == "" {
			break
		}
		in.NextToken = out.NextToken
	}
	// Details come from BatchGetProjects (a pure read, allow-listed by exact name in
	// the read-only guard) in batches of 100. A denied batch keeps the rows with n/a.
	details := map[string]cbtypes.Project{}
	var batchErr error
	for i := 0; i < len(names); i += 100 {
		end := i + 100
		if end > len(names) {
			end = len(names)
		}
		out, err := api.BatchGetProjects(ctx, &codebuild.BatchGetProjectsInput{Names: names[i:end]})
		if err != nil {
			batchErr = err
			continue
		}
		for _, pr := range out.Projects {
			details[p(pr.Name)] = pr
		}
	}
	var rows []module.Row
	for _, n := range names {
		pr, ok := details[n]
		if !ok {
			note := "project details unavailable"
			if batchErr != nil {
				note += ": " + batchErr.Error()
			}
			rows = append(rows, module.Row{Cells: []string{"", region, "codebuild", n, "n/a", "n/a", "n/a", "n/a"},
				Detail: fmt.Sprintf("CodeBuild project: %s\nRegion: %s\n%s", n, region, note)})
			continue
		}
		src, envs := "n/a", "n/a"
		if pr.Source != nil {
			src = string(pr.Source.Type)
			if pr.Source.Location != nil {
				src += " " + *pr.Source.Location
			}
		}
		if pr.Environment != nil {
			envs = p(pr.Environment.Image) + " (" + string(pr.Environment.ComputeType) + ")"
		}
		created := "n/a"
		if pr.Created != nil {
			created = pr.Created.UTC().Format(time.RFC3339)
		}
		rows = append(rows, module.Row{
			Cells: []string{"", region, "codebuild", n, src, envs, p(pr.ServiceRole), created},
			Detail: fmt.Sprintf("CodeBuild project: %s\nRegion: %s\nSource: %s\nEnvironment: %s\nService role: %s\nCreated: %s\nLast modified: %s",
				n, region, src, envs, p(pr.ServiceRole), created, fmtTime(pr.LastModified)),
		})
	}
	return rows, nil
}

func (m *cicdFind) codePipeline(ctx context.Context, api cpAPI, region, query string) ([]module.Row, error) {
	in := &codepipeline.ListPipelinesInput{}
	var rows []module.Row
	for {
		out, err := api.ListPipelines(ctx, in)
		if err != nil {
			return nil, err
		}
		for _, pl := range out.Pipelines {
			name := p(pl.Name)
			if !scan.Contains(name, query) {
				continue
			}
			ver := fmt.Sprintf("v%d", aws.ToInt32(pl.Version))
			cells := []string{"", region, "codepipeline", name, ver, fmtTime(pl.Updated), "", fmtTime(pl.Created)}
			detail := fmt.Sprintf("Pipeline: %s\nRegion: %s\nVersion: %s\nType: %s\nExecution mode: %s\nCreated: %s\nUpdated: %s",
				name, region, ver, pl.PipelineType, pl.ExecutionMode, fmtTime(pl.Created), fmtTime(pl.Updated))
			rows = append(rows, module.Row{Cells: cells, Detail: detail})
		}
		if out.NextToken == nil || *out.NextToken == "" {
			break
		}
		in.NextToken = out.NextToken
	}
	return rows, nil
}
