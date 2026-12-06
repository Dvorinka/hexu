package inventory

import "testing"

func TestConfirmIaCConfigType(t *testing.T) {
	tests := []struct {
		name    string
		content string
		want    string
	}{
		{"kubernetes", "apiVersion: v1\nkind: Pod\nmetadata:\n  name: p\n", ConfigTypeKubernetes},
		{"kubernetes multi-doc", "---\nkind: ConfigMap\napiVersion: v1\n---\nkind: Pod\napiVersion: v1\n", ConfigTypeKubernetes},
		{"cloudformation version", "AWSTemplateFormatVersion: '2010-09-09'\nResources: {}\n", ConfigTypeCloudFormation},
		{"cloudformation resources", "Resources:\n  Bucket:\n    Type: AWS::S3::Bucket\n", ConfigTypeCloudFormation},
		{"kubernetes json", "{\"apiVersion\":\"v1\",\"kind\":\"Pod\"}", ConfigTypeKubernetes},
		{"cloudformation json", "{\"Resources\":{\"Bucket\":{\"Type\":\"AWS::S3::Bucket\"}}}", ConfigTypeCloudFormation},
		{"ordinary yaml", "name: app\nreplicas: 2\n", ""},
		{"invalid yaml", "key: [unterminated\n", ""},
	}
	for _, test := range tests {
		if got := ConfirmIaCConfigType([]byte(test.content)); got != test.want {
			t.Errorf("%s: got %q want %q", test.name, got, test.want)
		}
	}
}
