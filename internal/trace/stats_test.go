package trace

import (
	"testing"
	"time"
)

func TestComputeStats(t *testing.T) {
	start := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	tr := &Trace{
		Model: "m1", CreatedAt: start, UpdatedAt: start.Add(90 * time.Second),
		Messages: []Message{
			{Role: RoleUser, Text: "key is [REDACTED:openai_key]"},
			{Role: RoleAssistant, Text: "ok", Tools: []Tool{
				{Name: "bash", Input: map[string]any{"command": "echo [REDACTED:gitlab-pat]"}, Output: "x"},
				{Name: "bash", Error: true},
				{Name: "read", Output: "[REDACTED:openai_key]"},
			}},
		},
	}
	s := tr.ComputeStats()
	if s.Messages != 2 || s.UserMessages != 1 || s.AssistantMessages != 1 || s.ToolCalls != 3 || s.ToolErrors != 1 {
		t.Errorf("counts: %+v", s)
	}
	if s.Tools["bash"] != 2 || s.Tools["read"] != 1 {
		t.Errorf("tools: %v", s.Tools)
	}
	if s.Redactions["openai_key"] != 2 || s.Redactions["gitlab-pat"] != 1 {
		t.Errorf("redactions: %v", s.Redactions)
	}
	if s.DurationSeconds != 90 || s.Model != "m1" {
		t.Errorf("duration/model: %+v", s)
	}
}
