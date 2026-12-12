package helps

import (
	"os"
	"strings"
	"testing"

	"github.com/MoeForge/moego/ojson"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"gopkg.in/yaml.v3"
)

type antigravityRulesFixture struct {
	Antigravity struct {
		SensitiveWords []string          `yaml:"sensitive-words"`
		Replacements   map[string]string `yaml:"sensitive-words-replace"`
		Patterns       []struct {
			Pattern     string `yaml:"pattern"`
			Replacement string `yaml:"replacement"`
		} `yaml:"sensitive-patterns-replace"`
	} `yaml:"antigravity"`
}

func TestAntigravityRulesSanitizeCodexPromptShape(t *testing.T) {
	raw, err := os.ReadFile("testdata/antigravity-codex-rules.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var cfg antigravityRulesFixture
	if err := yaml.Unmarshal(raw, &cfg); err != nil {
		t.Fatal(err)
	}
	var patterns []config.SensitivePatternRule
	for _, p := range cfg.Antigravity.Patterns {
		patterns = append(patterns, config.SensitivePatternRule{Pattern: p.Pattern, Replacement: p.Replacement})
	}
	m := BuildAntigravitySensitiveWordMatcherWithPatterns(cfg.Antigravity.SensitiveWords, cfg.Antigravity.Replacements, patterns)
	doc := ojson.NewDocString("{\"request\":{" +
		"\"systemInstruction\":{\"parts\":[{\"text\":\"You are Codex, an agent based on GPT-6. You and the user share one workspace.\\n\\n# Personality\\n\\nAs Codex, you inspect `$CODEX_HOME` and use codex_apps. OpenAI APIs/products and ChatGPT Work are available.\"}]}," +
		"\"contents\":[{\"role\":\"user\",\"parts\":[{\"text\":\"\\u003csystem-reminder\\u003e\\n### Code review\\nUse `codex://review` and Azure OpenAI services. Discuss Codex with Codex Home.\\n\\u003c/system-reminder\\u003e\"},{\"text\":\"The user-authored quotation says Codex, GPT-6, OpenAI APIs/products.\"}]}]," +
		"\"tools\":[{\"functionDeclarations\":[{\"name\":\"exec\",\"description\":\"Tools provided by the Codex app. Inspect codex_apps and `$CODEX_HOME`. Runs gpt-6 workers and calls OpenAI APIs/products.\",\"title\":\"Codex tools\",\"parameters\":{\"type\":\"object\",\"properties\":{\"codex\":{\"type\":\"string\"}}}}]}]}}")
	if !ObfuscateSensitiveWordsInSystemInstructionDoc(doc, m) {
		t.Fatal("not modified")
	}
	sanitized := doc.Get("request.systemInstruction").String() + doc.Get("request.contents.0.parts.0.text").String() + doc.Get("request.tools.0.functionDeclarations.0.description").String() + doc.Get("request.tools.0.functionDeclarations.0.title").String()
	for _, needle := range []string{"Codex", "GPT-6", "$CODEX_HOME", "codex_apps", "OpenAI APIs/products", "ChatGPT Work"} {
		if strings.Contains(strings.ToLower(sanitized), strings.ToLower(needle)) {
			t.Fatalf("candidate output retained %q: %s", needle, sanitized)
		}
	}
	if got := doc.Get("request.contents.0.parts.1.text").String(); got != "The user-authored quotation says Codex, GPT-6, OpenAI APIs/products." {
		t.Fatalf("user text changed: %q", got)
	}
	if got := doc.Get("request.tools.0.functionDeclarations.0.name").String(); got != "exec" {
		t.Fatalf("tool name changed: %q", got)
	}
}
