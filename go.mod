module github.com/sgcooper78/asearch

go 1.27.4

require (
	github.com/aws/aws-sdk-go-v2 v1.50.0
	github.com/aws/aws-sdk-go-v2/config v1.34.0
	github.com/aws/aws-sdk-go-v2/credentials v1.22.0
	github.com/aws/aws-sdk-go-v2/service/accessanalyzer v1.59.0
	github.com/aws/aws-sdk-go-v2/service/acm v1.55.0
	github.com/aws/aws-sdk-go-v2/service/apigateway v1.55.0
	github.com/aws/aws-sdk-go-v2/service/apigatewayv2 v1.48.0
	github.com/aws/aws-sdk-go-v2/service/autoscaling v1.84.0
	github.com/aws/aws-sdk-go-v2/service/cloudformation v1.89.0
	github.com/aws/aws-sdk-go-v2/service/cloudfront v1.80.0
	github.com/aws/aws-sdk-go-v2/service/cloudtrail v1.67.0
	github.com/aws/aws-sdk-go-v2/service/cloudwatch v1.79.0
	github.com/aws/aws-sdk-go-v2/service/cloudwatchlogs v1.94.0
	github.com/aws/aws-sdk-go-v2/service/codebuild v1.81.0
	github.com/aws/aws-sdk-go-v2/service/codepipeline v1.59.0
	github.com/aws/aws-sdk-go-v2/service/cognitoidentityprovider v1.82.0
	github.com/aws/aws-sdk-go-v2/service/configservice v1.78.0
	github.com/aws/aws-sdk-go-v2/service/dynamodb v1.76.0
	github.com/aws/aws-sdk-go-v2/service/ec2 v1.355.0
	github.com/aws/aws-sdk-go-v2/service/ecr v1.72.0
	github.com/aws/aws-sdk-go-v2/service/ecs v1.108.0
	github.com/aws/aws-sdk-go-v2/service/efs v1.55.0
	github.com/aws/aws-sdk-go-v2/service/eks v1.108.0
	github.com/aws/aws-sdk-go-v2/service/elasticache v1.68.0
	github.com/aws/aws-sdk-go-v2/service/elasticloadbalancingv2 v1.68.0
	github.com/aws/aws-sdk-go-v2/service/eventbridge v1.57.0
	github.com/aws/aws-sdk-go-v2/service/guardduty v1.104.0
	github.com/aws/aws-sdk-go-v2/service/iam v1.72.0
	github.com/aws/aws-sdk-go-v2/service/identitystore v1.52.0
	github.com/aws/aws-sdk-go-v2/service/kinesis v1.60.0
	github.com/aws/aws-sdk-go-v2/service/kms v1.65.0
	github.com/aws/aws-sdk-go-v2/service/lambda v1.121.0
	github.com/aws/aws-sdk-go-v2/service/opensearch v1.92.0
	github.com/aws/aws-sdk-go-v2/service/organizations v1.66.0
	github.com/aws/aws-sdk-go-v2/service/rds v1.138.0
	github.com/aws/aws-sdk-go-v2/service/redshift v1.75.0
	github.com/aws/aws-sdk-go-v2/service/resourcegroupstaggingapi v1.44.0
	github.com/aws/aws-sdk-go-v2/service/route53 v1.75.0
	github.com/aws/aws-sdk-go-v2/service/s3 v1.119.0
	github.com/aws/aws-sdk-go-v2/service/secretsmanager v1.53.0
	github.com/aws/aws-sdk-go-v2/service/securityhub v1.90.0
	github.com/aws/aws-sdk-go-v2/service/sfn v1.55.0
	github.com/aws/aws-sdk-go-v2/service/sns v1.50.0
	github.com/aws/aws-sdk-go-v2/service/sqs v1.55.0
	github.com/aws/aws-sdk-go-v2/service/ssm v1.86.0
	github.com/aws/aws-sdk-go-v2/service/ssoadmin v1.55.0
	github.com/aws/aws-sdk-go-v2/service/sts v1.57.0
	github.com/aws/smithy-go v1.30.1
	github.com/charmbracelet/bubbletea v1.3.11
	github.com/charmbracelet/lipgloss v1.1.1
	github.com/charmbracelet/x/ansi v0.11.6
)

require (
	github.com/aws/aws-sdk-go-v2/aws/protocol/eventstream v1.7.31 // indirect
	github.com/aws/aws-sdk-go-v2/feature/ec2/imds v1.20.14 // indirect
	github.com/aws/aws-sdk-go-v2/internal/configsources v1.5.17 // indirect
	github.com/aws/aws-sdk-go-v2/internal/endpoints/v2 v2.8.17 // indirect
	github.com/aws/aws-sdk-go-v2/internal/v4a v1.5.17 // indirect
	github.com/aws/aws-sdk-go-v2/service/internal/accept-encoding v1.13.29 // indirect
	github.com/aws/aws-sdk-go-v2/service/internal/checksum v1.11.18 // indirect
	github.com/aws/aws-sdk-go-v2/service/internal/endpoint-discovery v1.13.17 // indirect
	github.com/aws/aws-sdk-go-v2/service/internal/presigned-url v1.14.17 // indirect
	github.com/aws/aws-sdk-go-v2/service/internal/s3shared v1.20.17 // indirect
	github.com/aws/aws-sdk-go-v2/service/signin v1.16.0 // indirect
	github.com/aws/aws-sdk-go-v2/service/sso v1.41.0 // indirect
	github.com/aws/aws-sdk-go-v2/service/ssooidc v1.46.0 // indirect
	github.com/aymanbagabas/go-osc52/v2 v2.0.1 // indirect
	github.com/charmbracelet/colorprofile v0.4.1 // indirect
	github.com/charmbracelet/x/cellbuf v0.0.15 // indirect
	github.com/charmbracelet/x/term v0.2.2 // indirect
	github.com/clipperhouse/displaywidth v0.9.0 // indirect
	github.com/clipperhouse/stringish v0.1.1 // indirect
	github.com/clipperhouse/uax29/v2 v2.5.0 // indirect
	github.com/erikgeiser/coninput v0.0.0-20211004153227-1c3628e74d0f // indirect
	github.com/lucasb-eyer/go-colorful v1.3.0 // indirect
	github.com/mattn/go-isatty v0.0.20 // indirect
	github.com/mattn/go-localereader v0.0.1 // indirect
	github.com/mattn/go-runewidth v0.0.19 // indirect
	github.com/muesli/ansi v0.0.0-20230316100256-276c6243b2f6 // indirect
	github.com/muesli/cancelreader v0.2.2 // indirect
	github.com/muesli/termenv v0.16.0 // indirect
	github.com/rivo/uniseg v0.4.7 // indirect
	github.com/xo/terminfo v0.0.0-20220910002029-abceb7e1c41e // indirect
	golang.org/x/sys v0.38.0 // indirect
	golang.org/x/text v0.3.8 // indirect
)
