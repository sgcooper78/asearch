package securityfind

import (
	"context"
	"fmt"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	kmstypes "github.com/aws/aws-sdk-go-v2/service/kms/types"

	"github.com/sgcooper78/asearch/internal/awsx"
	"github.com/sgcooper78/asearch/internal/module"
	"github.com/sgcooper78/asearch/internal/scan"
)

type kmsAPI interface {
	ListKeys(ctx context.Context, in *kms.ListKeysInput, optFns ...func(*kms.Options)) (*kms.ListKeysOutput, error)
	DescribeKey(ctx context.Context, in *kms.DescribeKeyInput, optFns ...func(*kms.Options)) (*kms.DescribeKeyOutput, error)
	ListAliases(ctx context.Context, in *kms.ListAliasesInput, optFns ...func(*kms.Options)) (*kms.ListAliasesOutput, error)
	GetKeyRotationStatus(ctx context.Context, in *kms.GetKeyRotationStatusInput, optFns ...func(*kms.Options)) (*kms.GetKeyRotationStatusOutput, error)
}

type kmsKeys struct {
	newClient func(aws.Config) kmsAPI
}

func init() {
	module.Register(&kmsKeys{newClient: func(c aws.Config) kmsAPI { return kms.NewFromConfig(c) }})
}

func (m *kmsKeys) ID() string       { return "kms-keys" }
func (m *kmsKeys) Category() string { return catSecurity }
func (m *kmsKeys) Name() string     { return "KMS keys & rotation" }
func (m *kmsKeys) Description() string {
	return "List KMS keys in every account and region with alias, manager, state and rotation status. Use rotation=off to find customer symmetric keys without automatic rotation."
}
func (m *kmsKeys) Columns() []string {
	return []string{"Account", "Region", "KeyID", "Alias", "Manager", "State", "Rotation", "Spec", "Created"}
}
func (m *kmsKeys) Params() []module.Param {
	return []module.Param{
		{Key: "query", Label: "Alias / key id / description contains", Help: "optional; also shows AWS-managed keys"},
		{Key: "manager", Label: "Manager", Help: "CUSTOMER or AWS (optional; AWS-managed keys are hidden unless AWS or a query is given)"},
		{Key: "rotation", Label: "Rotation", Help: "off = customer symmetric keys without rotation (optional)"},
		{Key: "state", Label: "State contains", Help: "e.g. PendingDeletion, Disabled (optional)"},
	}
}

type kmsParams struct{ query, manager, rotation, state string }

func (m *kmsKeys) Run(ctx context.Context, env awsx.Env, params map[string]string) (<-chan module.Row, error) {
	p := kmsParams{
		query:    strings.TrimSpace(params["query"]),
		manager:  strings.ToUpper(strings.TrimSpace(params["manager"])),
		rotation: strings.ToLower(strings.TrimSpace(params["rotation"])),
		state:    strings.TrimSpace(params["state"]),
	}
	if p.manager != "" && p.manager != "CUSTOMER" && p.manager != "AWS" {
		return nil, fmt.Errorf("manager must be CUSTOMER or AWS, got %q", params["manager"])
	}
	if p.rotation != "" && p.rotation != "off" {
		return nil, fmt.Errorf("rotation must be empty or off, got %q", params["rotation"])
	}
	return scan.Run(ctx, env, scan.Options{Columns: len(m.Columns())},
		func(ctx context.Context, cfg aws.Config, a awsx.Account, region string) ([]module.Row, error) {
			return m.scanTarget(ctx, m.newClient(cfg), a, region, p)
		})
}

func (m *kmsKeys) scanTarget(ctx context.Context, c kmsAPI, a awsx.Account, region string, p kmsParams) ([]module.Row, error) {
	aliases := map[string][]string{}
	ain := &kms.ListAliasesInput{}
	for {
		out, err := c.ListAliases(ctx, ain)
		if err != nil {
			if isDenied(err) {
				break // aliases are cosmetic; keep going without them
			}
			return nil, err
		}
		for _, al := range out.Aliases {
			if al.TargetKeyId != nil {
				aliases[*al.TargetKeyId] = append(aliases[*al.TargetKeyId], aws.ToString(al.AliasName))
			}
		}
		if !out.Truncated || out.NextMarker == nil {
			break
		}
		ain.Marker = out.NextMarker
	}

	var rows []module.Row
	in := &kms.ListKeysInput{}
	for {
		out, err := c.ListKeys(ctx, in)
		if err != nil {
			return rows, err
		}
		for _, k := range out.Keys {
			id := aws.ToString(k.KeyId)
			d, err := c.DescribeKey(ctx, &kms.DescribeKeyInput{KeyId: k.KeyId})
			if err != nil {
				switch {
				case scan.Code(err) == "NotFoundException":
					continue // deleted between list and describe
				case isDenied(err):
					if p.query == "" && p.manager == "" && p.rotation == "" && p.state == "" {
						rows = append(rows, deniedKeyRow(a, region, id, aliases[id]))
					}
					continue
				}
				return rows, fmt.Errorf("describe key %s: %w", id, err)
			}
			if d.KeyMetadata == nil {
				continue
			}
			if r, ok := m.row(ctx, c, a, region, d.KeyMetadata, aliases[id], p); ok {
				rows = append(rows, r)
			}
		}
		if !out.Truncated || out.NextMarker == nil {
			return rows, nil
		}
		in.Marker = out.NextMarker
	}
}

func deniedKeyRow(a awsx.Account, region, id string, aliases []string) module.Row {
	return module.Row{
		Account: a,
		Cells:   []string{scan.Label(a), region, id, strings.Join(aliases, ","), "n/a", "n/a", "n/a", "n/a", ""},
		Detail:  lines("Account: "+scan.Label(a)+" ("+a.ID+")", "Region: "+region, "Key: "+id, "kms:DescribeKey was denied for this key."),
	}
}

func (m *kmsKeys) row(ctx context.Context, c kmsAPI, a awsx.Account, region string, md *kmstypes.KeyMetadata, aliases []string, p kmsParams) (module.Row, bool) {
	id := aws.ToString(md.KeyId)
	manager := string(md.KeyManager)
	state := string(md.KeyState)
	spec := string(md.KeySpec)
	if spec == "" {
		spec = string(md.CustomerMasterKeySpec)
	}
	if p.manager != "" && !strings.EqualFold(manager, p.manager) {
		return module.Row{}, false
	}
	if p.manager == "" && p.query == "" && md.KeyManager == kmstypes.KeyManagerTypeAws {
		return module.Row{}, false
	}
	if p.query != "" {
		hit := scan.Contains(id, p.query) || scan.Contains(aws.ToString(md.Description), p.query)
		for _, al := range aliases {
			hit = hit || scan.Contains(al, p.query)
		}
		if !hit {
			return module.Row{}, false
		}
	}
	if !scan.Contains(state, p.state) {
		return module.Row{}, false
	}

	// Rotation only applies to customer-managed symmetric keys with KMS key material.
	rotation := "n/a"
	symmetric := md.KeySpec == kmstypes.KeySpecSymmetricDefault || (md.KeySpec == "" && md.CustomerMasterKeySpec == kmstypes.CustomerMasterKeySpecSymmetricDefault)
	if md.KeyManager == kmstypes.KeyManagerTypeCustomer && symmetric && md.Origin != kmstypes.OriginTypeExternal &&
		md.Origin != kmstypes.OriginTypeExternalKeyStore {
		r, err := c.GetKeyRotationStatus(ctx, &kms.GetKeyRotationStatusInput{KeyId: md.KeyId})
		if err == nil {
			rotation = onOff(r.KeyRotationEnabled)
		}
	}
	if p.rotation == "off" && rotation != "off" {
		return module.Row{}, false
	}
	alias := strings.Join(aliases, ",")
	return module.Row{
		Account: a,
		Cells:   []string{scan.Label(a), region, id, alias, manager, state, rotation, spec, fmtTime(md.CreationDate)},
		Detail: lines(
			"Account: "+scan.Label(a)+" ("+a.ID+")",
			"Region: "+region,
			"Key ID: "+id,
			"ARN: "+aws.ToString(md.Arn),
			"Aliases: "+alias,
			"Description: "+aws.ToString(md.Description),
			"Manager: "+manager+"   State: "+state,
			"Usage: "+string(md.KeyUsage)+"   Spec: "+spec,
			"Origin: "+string(md.Origin),
			"Multi-region: "+yesNo(aws.ToBool(md.MultiRegion)),
			"Rotation: "+rotation,
			"Deletion date: "+fmtTime(md.DeletionDate),
		),
	}, true
}
