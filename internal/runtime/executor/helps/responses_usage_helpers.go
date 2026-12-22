package helps

import (
	"bytes"
	"context"
	"strings"

	"github.com/MoeForge/moego/ojson"
)

type responsesToolAliasContextKey struct{}

// WithResponsesToolAliasMap stores the alias to client-name map
// for response translation after payload rules have run.
func WithResponsesToolAliasMap(ctx context.Context, aliases map[string]string) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	if len(aliases) == 0 {
		return ctx
	}
	cloned := make(map[string]string, len(aliases))
	for alias, name := range aliases {
		if alias = strings.TrimSpace(alias); alias != "" && name != "" {
			cloned[alias] = name
		}
	}
	if len(cloned) == 0 {
		return ctx
	}
	return context.WithValue(ctx, responsesToolAliasContextKey{}, cloned)
}

// ResponsesToolAliasMap returns the request-scoped alias map, if any.
func ResponsesToolAliasMap(ctx context.Context) map[string]string {
	if ctx == nil {
		return nil
	}
	aliases, _ := ctx.Value(responsesToolAliasContextKey{}).(map[string]string)
	return aliases
}

// EnsureResponsesUsageDetails ensures that Responses usage objects contain output_tokens_details
// (defaulting reasoning_tokens to 0) and input_tokens_details (defaulting cached_tokens to 0).
// It supports plain JSON payloads, single-line SSE data: lines, and multi-line SSE frames (e.g. event: ...\ndata: ...).
func EnsureResponsesUsageDetails(payload []byte) []byte {
	return EnsureResponsesUsageDetailsWithAliases(payload, nil)
}

// EnsureResponsesUsageDetailsWithAliases restores final upstream tool aliases
// and normalizes Responses usage details in one request-local response pass.
func EnsureResponsesUsageDetailsWithAliases(payload []byte, aliases map[string]string) []byte {
	if len(payload) == 0 {
		return payload
	}

	trimmed := bytes.TrimSpace(payload)
	if len(trimmed) == 0 {
		return payload
	}

	// 1. JSON-first: If trimmed payload starts with '{', process as a plain JSON object.
	if trimmed[0] == '{' {
		if ojson.GetBytesNoCopy(trimmed, "object").String() == "response.compaction" {
			return payload
		}
		doc := ojson.NewDoc(trimmed)
		changed := restoreResponsesToolNamesDoc(doc, aliases)
		if EnsureResponsesUsageDetailsDoc(doc) {
			changed = true
		}
		if !changed {
			return payload
		}
		return doc.Bytes()
	}

	// 2. SSE frames: Scan lines for data: prefixed lines and patch their JSON payloads.
	if bytes.Contains(payload, []byte("data:")) {
		lines := bytes.Split(payload, []byte("\n"))
		modified := false
		for i, line := range lines {
			trimmedLine := bytes.TrimSpace(line)
			if !bytes.HasPrefix(trimmedLine, []byte("data:")) {
				continue
			}
			prefixLen := len("data:")
			if bytes.HasPrefix(line, []byte("data: ")) {
				prefixLen = len("data: ")
			} else if bytes.HasPrefix(line, []byte("data:")) {
				prefixLen = len("data:")
			}
			dataPayload := bytes.TrimSpace(line[prefixLen:])
			if len(dataPayload) == 0 || dataPayload[0] != '{' {
				continue
			}
			if ojson.GetBytesNoCopy(dataPayload, "object").String() == "response.compaction" {
				continue
			}
			doc := ojson.NewDoc(dataPayload)
			changed := restoreResponsesToolNamesDoc(doc, aliases)
			if EnsureResponsesUsageDetailsDoc(doc) {
				changed = true
			}
			if changed {
				newPrefix := bytes.Clone(line[:prefixLen])
				lines[i] = append(newPrefix, doc.Bytes()...)
				modified = true
			}
		}
		if modified {
			return bytes.Join(lines, []byte("\n"))
		}
		return payload
	}

	return payload
}

func restoreResponsesToolNamesDoc(doc *ojson.Doc, aliases map[string]string) bool {
	if doc == nil || len(aliases) == 0 {
		return false
	}
	changed := false
	for _, outputPath := range []string{"response.output", "output"} {
		outputs := doc.Get(outputPath)
		if !outputs.IsArray() {
			continue
		}
		outputs.ForEach(func(index, item ojson.Result) bool {
			name := strings.TrimSpace(item.Get("name").String())
			if restored, ok := aliases[name]; ok && restored != "" && restored != name {
				if doc.Set(outputPath+"."+index.String()+".name", restored) == nil {
					changed = true
				}
			}
			return true
		})
		// SSE output_item.done events carry the same callable under item.name.
		outputs.ForEach(func(index, item ojson.Result) bool {
			child := item.Get("item")
			if !child.IsObject() {
				return true
			}
			name := strings.TrimSpace(child.Get("name").String())
			if restored, ok := aliases[name]; ok && restored != "" && restored != name {
				if doc.Set(outputPath+"."+index.String()+".item.name", restored) == nil {
					changed = true
				}
			}
			return true
		})
	}
	for _, itemPath := range []string{"item", "response.item"} {
		item := doc.Get(itemPath)
		if !item.IsObject() {
			continue
		}
		name := strings.TrimSpace(item.Get("name").String())
		if restored, ok := aliases[name]; ok && restored != "" && restored != name {
			if doc.Set(itemPath+".name", restored) == nil {
				changed = true
			}
		}
	}
	for _, itemPath := range []string{"response.output_item.done.item", "output_item.done.item"} {
		item := doc.Get(itemPath)
		if !item.IsObject() {
			continue
		}
		name := strings.TrimSpace(item.Get("name").String())
		if restored, ok := aliases[name]; ok && restored != "" && restored != name {
			if doc.Set(itemPath+".name", restored) == nil {
				changed = true
			}
		}
	}
	return changed
}

// EnsureResponsesUsageDetailsDoc ensures that Responses usage objects in doc contain
// output_tokens_details and input_tokens_details in place.
func EnsureResponsesUsageDetailsDoc(doc *ojson.Doc) bool {
	if doc == nil || doc.Len() == 0 {
		return false
	}
	if doc.Get("object").String() == "response.compaction" {
		return false
	}
	changed1 := ensureUsageDetailsAtDoc(doc, "response.usage")
	changed2 := ensureUsageDetailsAtDoc(doc, "usage")
	return changed1 || changed2
}

func ensureUsageDetailsAtDoc(doc *ojson.Doc, path string) bool {
	usageNode := doc.Get(path)
	if !usageNode.Exists() || !usageNode.IsObject() {
		return false
	}

	changed := false
	outputDetails := usageNode.Get("output_tokens_details")
	if !outputDetails.Exists() {
		if errSet := doc.Set(path+".output_tokens_details.reasoning_tokens", 0); errSet == nil {
			changed = true
		}
	} else if outputDetails.Type == ojson.Null || !outputDetails.IsObject() {
		if errSet := doc.SetRaw(path+".output_tokens_details", `{"reasoning_tokens":0}`); errSet == nil {
			changed = true
		}
	} else {
		reasoning := outputDetails.Get("reasoning_tokens")
		if !reasoning.Exists() || reasoning.Type == ojson.Null {
			if errSet := doc.Set(path+".output_tokens_details.reasoning_tokens", 0); errSet == nil {
				changed = true
			}
		}
	}

	inputDetails := usageNode.Get("input_tokens_details")
	if !inputDetails.Exists() {
		if errSet := doc.Set(path+".input_tokens_details.cached_tokens", 0); errSet == nil {
			changed = true
		}
	} else if inputDetails.Type == ojson.Null || !inputDetails.IsObject() {
		if errSet := doc.SetRaw(path+".input_tokens_details", `{"cached_tokens":0}`); errSet == nil {
			changed = true
		}
	} else {
		cached := inputDetails.Get("cached_tokens")
		if !cached.Exists() || cached.Type == ojson.Null {
			if errSet := doc.Set(path+".input_tokens_details.cached_tokens", 0); errSet == nil {
				changed = true
			}
		}
	}

	return changed
}
