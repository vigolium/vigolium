package cloud_signed_url_leak

import (
	"regexp"

	"github.com/vigolium/vigolium/pkg/regexgate"
)

type signedURLType string

const (
	typeAWSPresigned signedURLType = "AWS Presigned URL"
	typeGCSSigned    signedURLType = "GCS Signed URL"
	typeAzureSAS     signedURLType = "Azure SAS Token"
)

type signedURLPattern struct {
	re      *regexgate.Regexp
	urlType signedURLType
}

var signedURLPatterns = []signedURLPattern{
	{
		re:      regexgate.MustCompile(`https?://[^\s"'<>]+X-Amz-Signature=[0-9a-fA-F]+[^\s"'<>]*`),
		urlType: typeAWSPresigned,
	},
	{
		re:      regexgate.MustCompile(`https?://[^\s"'<>]+X-Goog-Signature=[0-9a-fA-F]+[^\s"'<>]*`),
		urlType: typeGCSSigned,
	},
	{
		re:      regexgate.MustCompile(`https?://[^\s"'<>]+[?&]sv=[^\s"'<>]*sig=[^\s"'<>]+`),
		urlType: typeAzureSAS,
	},
}

var (
	awsExpiresRe  = regexp.MustCompile(`X-Amz-Expires=(\d+)`)
	gcsExpiresRe  = regexp.MustCompile(`X-Goog-Expires=(\d+)`)
	azureExpiryRe = regexp.MustCompile(`se=([^&]+)`)
	azurePermsRe  = regexp.MustCompile(`sp=([^&]+)`)
)

var writePermissions = map[signedURLType][]string{
	typeAWSPresigned: {"PUT", "DELETE", "POST"},
	typeGCSSigned:    {"PUT", "DELETE", "POST"},
	typeAzureSAS:     {"w", "d", "c", "a"},
}
