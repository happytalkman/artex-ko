package db

import (
	"strings"
	"testing"
)

// TestBaseSchemaDoesNotNameLLMUsage pins the contract between Open and
// EnsureLLMUsageTable: the base schema never names llm_usage, because Open
// applies it before that function creates the table. One index on the table in
// schema.sql once made every fresh database fail to initialize.
func TestBaseSchemaDoesNotNameLLMUsage(t *testing.T) {
	for n, line := range strings.Split(schemaSQL, "\n") {
		if code, _, _ := strings.Cut(line, "--"); strings.Contains(code, "llm_usage") {
			t.Errorf("schema.sql:%d names llm_usage; the table is created by EnsureLLMUsageTable:\n%s", n+1, line)
		}
	}
}

// TestLLMUsageSchemaCarriesItsIndexes checks that every index on llm_usage is
// created together with the table, so the table never exists without them.
func TestLLMUsageSchemaCarriesItsIndexes(t *testing.T) {
	for _, index := range []string{"idx_llm_usage_task", "idx_llm_usage_model", "idx_llm_usage_exp", "idx_llm_usage_worker"} {
		if !strings.Contains(llmUsageSchema, "CREATE INDEX IF NOT EXISTS "+index+" ") {
			t.Errorf("llmUsageSchema does not create %s", index)
		}
	}
}
