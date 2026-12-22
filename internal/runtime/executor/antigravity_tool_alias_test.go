package executor

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/MoeForge/moego/ojson"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	cliproxyauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
	cliproxyexecutor "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
	sdktranslator "github.com/router-for-me/CLIProxyAPI/v8/sdk/translator"
)

func TestAntigravityResponseToolNameRoundTrip(t *testing.T) {
	for _, stream := range []bool{false, true} {
		t.Run(fmt.Sprintf("stream=%t", stream), func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				body, err := io.ReadAll(r.Body)
				if err != nil {
					t.Error(err)
					return
				}
				name := ojson.GetBytes(body, "request.tools.0.functionDeclarations.0.name").String()
				if !strings.HasPrefix(name, "tool_") {
					t.Errorf("unexpected upstream tool %q", name)
				}
				payload := fmt.Sprintf(`{"response":{"responseId":"test-turn","candidates":[{"content":{"role":"model","parts":[{"functionCall":{"name":%q,"args":{}}}]},"finishReason":"STOP"}]}}`, name)
				if stream {
					w.Header().Set("Content-Type", "text/event-stream")
					_, _ = fmt.Fprintf(w, "data: %s\n\n", payload)
				} else {
					w.Header().Set("Content-Type", "application/json")
					_, _ = io.WriteString(w, payload)
				}
			}))
			defer server.Close()
			e := NewAntigravityExecutor(&config.Config{Antigravity: config.AntigravityConfig{SensitiveWords: []string{"Codex"}}})
			auth := &cliproxyauth.Auth{Metadata: map[string]any{"access_token": "test", "expired": time.Now().Add(time.Hour).Format(time.RFC3339), "project_id": "test"}, Attributes: map[string]string{"base_url": server.URL}}
			req := cliproxyexecutor.Request{Model: "gemini-4-hydrogen-xhigh", Payload: []byte(`{"model":"gemini-4-hydrogen-xhigh","input":"Read the file.","tools":[{"type":"function","name":"codex__read","parameters":{"type":"object","properties":{}}}]}`)}
			opts := cliproxyexecutor.Options{SourceFormat: sdktranslator.FormatOpenAIResponse, ResponseFormat: sdktranslator.FormatOpenAIResponse, Stream: stream}
			var got bytes.Buffer
			if stream {
				result, err := e.ExecuteStream(t.Context(), auth, req, opts)
				if err != nil {
					t.Fatal(err)
				}
				for part := range result.Chunks {
					if part.Err != nil {
						t.Fatal(part.Err)
					}
					got.Write(part.Payload)
				}
			} else {
				result, err := e.Execute(t.Context(), auth, req, opts)
				if err != nil {
					t.Fatal(err)
				}
				got.Write(result.Payload)
			}
			if !strings.Contains(got.String(), `"name":"codex__read"`) || strings.Contains(got.String(), `"name":"tool_`) {
				t.Fatalf("client tool name not restored: %s", got.String())
			}
		})
	}
}
