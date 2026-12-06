package inventory

import (
	"bytes"
	"io"
	"strings"

	"github.com/goccy/go-yaml"
)

// ConfirmIaCConfigType proves Kubernetes or CloudFormation identity from
// immutable file content. Path metadata alone is never enough for those types:
// both use ordinary YAML/JSON filenames. Multi-document YAML is accepted when
// any document carries the required top-level identity keys.
func ConfirmIaCConfigType(content []byte) string {
	decoder := yaml.NewDecoder(bytes.NewReader(content))
	for {
		var document map[string]any
		err := decoder.Decode(&document)
		if err == io.EOF {
			return ""
		}
		if err != nil {
			return ""
		}
		if len(document) == 0 {
			continue
		}
		if _, hasAPIVersion := stringMapValue(document, "apiVersion"); hasAPIVersion {
			if _, hasKind := stringMapValue(document, "kind"); hasKind {
				return ConfigTypeKubernetes
			}
		}
		if _, ok := document["AWSTemplateFormatVersion"]; ok {
			return ConfigTypeCloudFormation
		}
		if cloudFormationResources(document) {
			return ConfigTypeCloudFormation
		}
	}
}

func stringMapValue(document map[string]any, key string) (string, bool) {
	value, ok := document[key].(string)
	return value, ok && strings.TrimSpace(value) != ""
}

func cloudFormationResources(document map[string]any) bool {
	resources, ok := document["Resources"].(map[string]any)
	if !ok || len(resources) == 0 {
		return false
	}
	for _, value := range resources {
		resource, ok := value.(map[string]any)
		if !ok {
			continue
		}
		if typeName, ok := resource["Type"].(string); ok && (strings.HasPrefix(typeName, "AWS::") || strings.HasPrefix(typeName, "Custom::")) {
			return true
		}
	}
	return false
}
