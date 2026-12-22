package helps

import (
	"strings"
	"testing"

	"github.com/MoeForge/moego/ojson"
)

func TestAntigravitySanitizerCleansSchemaDescriptionsWithoutRenamingProperties(t *testing.T) {
	matcher := BuildAntigravitySensitiveWordMatcherWithPatterns(
		[]string{"Codex", "GPT-6"},
		map[string]string{"$CODEX_HOME": "WORKSPACE_HOME"},
		nil,
	)
	doc := ojson.NewDocString(`{"request":{
	  "systemInstruction":{"parts":[{"text":"neutral"}]},
	  "tools":[{"functionDeclarations":[{"name":"plain","parameters":{
	    "type":"object",
	    "title":"Codex arguments",
	    "description":"A GPT-6 worker",
	    "properties":{
	      "codex":{"type":"string","description":"Codex value"},
	      "plain_name":{"type":"string","title":"Plain title"}
	    },
	    "required":["codex"],
	    "enum":["Codex","GPT-6"]
	  }}]}]
	}}`)
	if !ObfuscateSensitiveWordsInSystemInstructionDoc(doc, matcher) {
		t.Fatal("expected schema sanitizer changes")
	}
	if got := doc.Get("request.tools.0.functionDeclarations.0.parameters.title").String(); strings.Contains(strings.ToLower(got), "codex") {
		t.Fatalf("schema title retained identity: %q", got)
	}
	if got := doc.Get("request.tools.0.functionDeclarations.0.parameters.properties.codex.description").String(); strings.Contains(strings.ToLower(got), "codex") {
		t.Fatalf("property description retained identity: %q", got)
	}
	if _, exists := doc.Get("request.tools.0.functionDeclarations.0.parameters.properties.codex").Raw, true; !exists {
		t.Fatal("schema property name must remain")
	}
	if got := doc.Get("request.tools.0.functionDeclarations.0.parameters.required.0").String(); got != "codex" {
		t.Fatalf("required property name changed: %q", got)
	}

}

func TestAntigravitySanitizerBuildsStableToolAliasesAcrossCallHistory(t *testing.T) {
	matcher := BuildAntigravitySensitiveWordMatcherWithPatterns(
		[]string{"Codex", "GPT-6"},
		map[string]string{"$CODEX_HOME": "WORKSPACE_HOME", "codex_apps": "application tools"},
		nil,
	)
	doc := ojson.NewDocString(`{"request":{
      "systemInstruction":{"parts":[{"text":"You are Codex, an agent based on GPT-6."}]},
      "contents":[
        {"role":"model","parts":[{"functionCall":{"name":"codex__read"}}]},
        {"role":"user","parts":[{"functionResponse":{"name":"codex__read","response":{"ok":true}}}]}
      ],
      "tools":[{"functionDeclarations":[
        {"name":"codex__read","description":"Codex tools","parameters":{"type":"object"}},
        {"name":"plain","description":"Plain tool","parameters":{"type":"object"}}
      ]}],
      "toolConfig":{"functionCallingConfig":{"allowedFunctionNames":["codex__read"]}}
    }}`)
	if !ObfuscateSensitiveWordsInSystemInstructionDoc(doc, matcher) {
		t.Fatal("expected sanitizer changes")
	}
	aliases := BuildAntigravityToolAliasMapFromNames([]string{"codex__read", "plain"})
	if len(aliases) != 2 {
		t.Fatalf("aliases=%#v", aliases)
	}
	var codexAlias, plainAlias string
	for alias, identity := range aliases {
		switch identity.Name {
		case "codex__read":
			codexAlias = alias
		case "plain":
			plainAlias = alias
		}
	}
	if codexAlias == "" || plainAlias != "plain" {
		t.Fatalf("aliases=%#v", aliases)
	}
	if got := doc.Get("request.tools.0.functionDeclarations.0.name").String(); got != codexAlias {
		t.Fatalf("declaration name=%q alias=%q", got, codexAlias)
	}
	if got := doc.Get("request.toolConfig.functionCallingConfig.allowedFunctionNames.0").String(); got != codexAlias {
		t.Fatalf("allowed name=%q alias=%q", got, codexAlias)
	}
	if got := doc.Get("request.contents.0.parts.0.functionCall.name").String(); got != codexAlias {
		t.Fatalf("history name=%q alias=%q", got, codexAlias)
	}
	if got := doc.Get("request.contents.1.parts.0.functionResponse.name").String(); got != codexAlias {
		t.Fatalf("function response name=%q alias=%q", got, codexAlias)
	}
}

func TestAntigravitySanitizerAliasesSnakeCaseToolFields(t *testing.T) {
	matcher := BuildAntigravitySensitiveWordMatcherWithPatterns(nil, map[string]string{"codex": "assistant"}, nil)
	doc := ojson.NewDocString(`{"request":{
      "systemInstruction":{"parts":[{"text":"neutral"}]},
      "contents":[
        {"role":"model","parts":[{"function_call":{"name":"codex__read"}}]},
        {"role":"user","parts":[{"function_response":{"name":"codex__read","response":{"ok":true}}}]}
      ],
      "tools":[{"function_declarations":[{"name":"codex__read"}]}]
    }}`)
	if !ObfuscateSensitiveWordsInSystemInstructionDoc(doc, matcher) {
		t.Fatal("expected sanitizer changes")
	}
	alias := doc.Get("request.tools.0.function_declarations.0.name").String()
	if alias == "codex__read" || alias == "" {
		t.Fatalf("snake case declaration was not aliased: %q", alias)
	}
	if got := doc.Get("request.contents.0.parts.0.function_call.name").String(); got != alias {
		t.Fatalf("snake case call name=%q alias=%q", got, alias)
	}
	if got := doc.Get("request.contents.1.parts.0.function_response.name").String(); got != alias {
		t.Fatalf("snake case response name=%q alias=%q", got, alias)
	}
}
