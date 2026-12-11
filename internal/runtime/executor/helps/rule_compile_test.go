package helps

import (
	"os"
	"testing"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"gopkg.in/yaml.v3"
)

type antigravityRuleFixture struct {
	Antigravity struct {
		SensitiveWords []string                      `yaml:"sensitive-words"`
		Replacements   map[string]string             `yaml:"sensitive-words-replace"`
		Patterns       []config.SensitivePatternRule `yaml:"sensitive-patterns-replace"`
	} `yaml:"antigravity"`
}

func TestAntigravityCodexRulesCompile(t *testing.T) {
	raw, err := os.ReadFile("testdata/antigravity-codex-rules.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var rules antigravityRuleFixture
	if err := yaml.Unmarshal(raw, &rules); err != nil {
		t.Fatal(err)
	}
	matcher := BuildAntigravitySensitiveWordMatcherWithPatterns(rules.Antigravity.SensitiveWords, rules.Antigravity.Replacements, rules.Antigravity.Patterns)
	if matcher == nil {
		t.Fatal("expected compiled matcher")
	}
	for _, pattern := range rules.Antigravity.Patterns {
		if !matcher.Matches(pattern.Pattern) && matcher.regex == nil && len(matcher.patternRules) == 0 {
			t.Fatalf("pattern was not compiled: %q", pattern.Pattern)
		}
	}
}
