package telemetry

import (
	"encoding/hex"
	"encoding/json"
	"strconv"

	"google.golang.org/protobuf/encoding/protowire"
)

func appendStringField(b []byte, num protowire.Number, v string) []byte {
	if v == "" {
		return b
	}
	b = protowire.AppendTag(b, num, protowire.BytesType)
	return protowire.AppendString(b, v)
}

func appendBytesField(b []byte, num protowire.Number, v []byte) []byte {
	if len(v) == 0 {
		return b
	}
	b = protowire.AppendTag(b, num, protowire.BytesType)
	return protowire.AppendBytes(b, v)
}

func appendVarintField(b []byte, num protowire.Number, v uint64) []byte {
	b = protowire.AppendTag(b, num, protowire.VarintType)
	return protowire.AppendVarint(b, v)
}

func appendFixed64Field(b []byte, num protowire.Number, v uint64) []byte {
	b = protowire.AppendTag(b, num, protowire.Fixed64Type)
	return protowire.AppendFixed64(b, v)
}

func marshalKeyValue(attr Attr) []byte {
	var anyVal []byte
	switch attr.Kind {
	case AttrBool:
		var v uint64
		if attr.Bool {
			v = 1
		}
		anyVal = appendVarintField(anyVal, 2, v)
	case AttrInt:
		anyVal = appendVarintField(anyVal, 3, uint64(attr.IntVal))
	default:
		anyVal = protowire.AppendTag(anyVal, 1, protowire.BytesType)
		anyVal = protowire.AppendString(anyVal, attr.StrVal)
	}
	var kv []byte
	kv = appendStringField(kv, 1, attr.Key)
	kv = protowire.AppendTag(kv, 2, protowire.BytesType)
	kv = protowire.AppendBytes(kv, anyVal)
	return kv
}

func marshalSpanProto(s FinishedSpan) []byte {
	var out []byte
	out = appendBytesField(out, 1, s.TraceID[:])
	out = appendBytesField(out, 2, s.SpanID[:])
	if s.HasParent {
		out = appendBytesField(out, 4, s.ParentSpanID[:])
	}
	out = appendStringField(out, 5, s.Name)
	out = appendVarintField(out, 6, uint64(s.Kind))
	out = appendFixed64Field(out, 7, uint64(s.StartTime.UnixNano()))
	out = appendFixed64Field(out, 8, uint64(s.EndTime.UnixNano()))
	for _, attr := range s.Attrs {
		out = appendBytesField(out, 9, marshalKeyValue(attr))
	}
	if s.Status != StatusUnset || s.StatusMsg != "" {
		var statusBytes []byte
		statusBytes = appendStringField(statusBytes, 2, s.StatusMsg)
		if s.Status != StatusUnset {
			statusBytes = appendVarintField(statusBytes, 3, uint64(s.Status))
		}
		out = appendBytesField(out, 15, statusBytes)
	}
	return out
}

// MarshalOTLPProtobuf serializes spans into a standard
// opentelemetry.proto.collector.trace.v1.ExportTraceServiceRequest message.
func MarshalOTLPProtobuf(serviceName, serviceVersion, environment string, spans []FinishedSpan) []byte {
	var resourceBytes []byte
	for _, attr := range []Attr{
		StringAttr("service.name", serviceName),
		StringAttr("service.version", serviceVersion),
		StringAttr("deployment.environment", environment),
	} {
		resourceBytes = appendBytesField(resourceBytes, 1, marshalKeyValue(attr))
	}

	var scopeBytes []byte
	scopeBytes = appendStringField(scopeBytes, 1, "github.com/dvorinka/hexu/internal/telemetry")
	scopeBytes = appendStringField(scopeBytes, 2, serviceVersion)

	var scopeSpansBytes []byte
	scopeSpansBytes = appendBytesField(scopeSpansBytes, 1, scopeBytes)
	for _, sp := range spans {
		scopeSpansBytes = appendBytesField(scopeSpansBytes, 2, marshalSpanProto(sp))
	}

	var resourceSpansBytes []byte
	resourceSpansBytes = appendBytesField(resourceSpansBytes, 1, resourceBytes)
	resourceSpansBytes = appendBytesField(resourceSpansBytes, 2, scopeSpansBytes)

	var reqBytes []byte
	reqBytes = appendBytesField(reqBytes, 1, resourceSpansBytes)
	return reqBytes
}

type otlpJSONKeyValue struct {
	Key   string         `json:"key"`
	Value map[string]any `json:"value"`
}

func jsonAttrs(attrs []Attr) []otlpJSONKeyValue {
	out := make([]otlpJSONKeyValue, 0, len(attrs))
	for _, attr := range attrs {
		switch attr.Kind {
		case AttrBool:
			out = append(out, otlpJSONKeyValue{Key: attr.Key, Value: map[string]any{"boolValue": attr.Bool}})
		case AttrInt:
			out = append(out, otlpJSONKeyValue{Key: attr.Key, Value: map[string]any{"intValue": strconv.FormatInt(attr.IntVal, 10)}})
		default:
			out = append(out, otlpJSONKeyValue{Key: attr.Key, Value: map[string]any{"stringValue": attr.StrVal}})
		}
	}
	return out
}

// MarshalOTLPJSON serializes spans into standard OTLP/HTTP JSON format.
func MarshalOTLPJSON(serviceName, serviceVersion, environment string, spans []FinishedSpan) ([]byte, error) {
	jsonSpans := make([]map[string]any, 0, len(spans))
	for _, sp := range spans {
		item := map[string]any{
			"traceId":           hex.EncodeToString(sp.TraceID[:]),
			"spanId":            hex.EncodeToString(sp.SpanID[:]),
			"name":              sp.Name,
			"kind":              int(sp.Kind),
			"startTimeUnixNano": strconv.FormatInt(sp.StartTime.UnixNano(), 10),
			"endTimeUnixNano":   strconv.FormatInt(sp.EndTime.UnixNano(), 10),
			"attributes":        jsonAttrs(sp.Attrs),
		}
		if sp.HasParent {
			item["parentSpanId"] = hex.EncodeToString(sp.ParentSpanID[:])
		}
		if sp.Status != StatusUnset || sp.StatusMsg != "" {
			item["status"] = map[string]any{
				"code":    int(sp.Status),
				"message": sp.StatusMsg,
			}
		}
		jsonSpans = append(jsonSpans, item)
	}

	payload := map[string]any{
		"resourceSpans": []any{
			map[string]any{
				"resource": map[string]any{
					"attributes": jsonAttrs([]Attr{
						StringAttr("service.name", serviceName),
						StringAttr("service.version", serviceVersion),
						StringAttr("deployment.environment", environment),
					}),
				},
				"scopeSpans": []any{
					map[string]any{
						"scope": map[string]any{
							"name":    "github.com/dvorinka/hexu/internal/telemetry",
							"version": serviceVersion,
						},
						"spans": jsonSpans,
					},
				},
			},
		},
	}
	return json.Marshal(payload)
}
