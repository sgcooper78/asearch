package opsfind

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/aws/aws-sdk-go-v2/service/codebuild"
	cbtypes "github.com/aws/aws-sdk-go-v2/service/codebuild/types"
)

type batchFake struct {
	names  []string
	sizes  []int
	denied bool
}

func (f *batchFake) ListProjects(context.Context, *codebuild.ListProjectsInput, ...func(*codebuild.Options)) (*codebuild.ListProjectsOutput, error) {
	return &codebuild.ListProjectsOutput{Projects: f.names}, nil
}

func (f *batchFake) BatchGetProjects(_ context.Context, in *codebuild.BatchGetProjectsInput, _ ...func(*codebuild.Options)) (*codebuild.BatchGetProjectsOutput, error) {
	f.sizes = append(f.sizes, len(in.Names))
	if f.denied {
		return nil, errors.New("AccessDenied")
	}
	var ps []cbtypes.Project
	for _, n := range in.Names {
		n := n
		ps = append(ps, cbtypes.Project{Name: &n})
	}
	return &codebuild.BatchGetProjectsOutput{Projects: ps}, nil
}

func TestCodeBuildDetailsBatchesOf100(t *testing.T) {
	f := &batchFake{}
	for i := 0; i < 250; i++ {
		f.names = append(f.names, fmt.Sprintf("p%03d", i))
	}
	rows, err := (&cicdFind{}).codeBuild(context.Background(), f, "us-east-1", "")
	if err != nil || len(rows) != 250 {
		t.Fatalf("rows=%d err=%v", len(rows), err)
	}
	if len(f.sizes) != 3 || f.sizes[0] != 100 || f.sizes[1] != 100 || f.sizes[2] != 50 {
		t.Fatalf("batch sizes %v", f.sizes)
	}
}

func TestCodeBuildDetailsDeniedKeepsRows(t *testing.T) {
	f := &batchFake{names: []string{"a", "b"}, denied: true}
	rows, err := (&cicdFind{}).codeBuild(context.Background(), f, "us-east-1", "")
	if err != nil || len(rows) != 2 || rows[0].Cells[4] != "n/a" || rows[0].Detail == "" {
		t.Fatalf("rows=%+v err=%v", rows, err)
	}
}
