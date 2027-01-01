package main

import (
	"strings"
	"testing"
)

func TestJSONDepthLimit(t *testing.T) {
	deep := strings.Repeat("[", 300) + strings.Repeat("]", 300)
	if _, err := parseOrdered([]byte(deep)); err == nil {
		t.Error("deep JSON should be rejected")
	}
	if _, err := parseOrdered([]byte(`{"a":{"b":[1,2,{"c":3}]}}`)); err != nil {
		t.Errorf("shallow JSON rejected: %v", err)
	}
	// toOrdered/writeOrdered 深嵌套不爆栈
	var v any = "leaf"
	for i := 0; i < 300; i++ {
		v = map[string]any{"a": v}
	}
	out := marshalOrdered(toOrdered(v))
	if !strings.Contains(string(out), "null") {
		t.Error("over-deep toOrdered should degrade to null, not crash")
	}
}
