package executor

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/MoeForge/moego/ojson"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	_ "github.com/router-for-me/CLIProxyAPI/v8/internal/translator"
	auth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
	ex "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
	tr "github.com/router-for-me/CLIProxyAPI/v8/sdk/translator"
)

func TestSelectedCodexPlan(t *testing.T) {
	const ua = "cuihu-messages-bridge/1"
	const biz = "self_serve_business_prolite"
	const astra = "gpt-6.3-astra"
	const sol = "gpt-6.2-sol"
	const marker = "__cpa_scoped_service_tier"
	cfg := &config.Config{}
	all := []config.PayloadModelRule{{Name: "*", Protocol: "codex"}}
	var scoped []config.PayloadModelRule
	key := "Bearer fixture"
	fixture := auth.AccessTokenSHA256(&auth.Auth{Metadata: map[string]any{"access_token": "fixture"}})
	for _, m := range []string{astra, sol} {
		scoped = append(scoped, config.PayloadModelRule{Name: m, Protocol: "codex", Headers: map[string]string{"Authorization": key, "User-Agent": ua, ":codex-unclassified-token-sha256": fixture}})
		for _, plan := range []string{"team", biz, "business"} {
			scoped = append(scoped, config.PayloadModelRule{Name: m, Protocol: "codex", Headers: map[string]string{"Authorization": key, "User-Agent": ua, ":codex-plan": plan}})
		}
	}
	cfg.Payload.Override = []config.PayloadRule{{Models: all, Params: map[string]any{marker: false}}, {Models: scoped, Params: map[string]any{marker: true, "service_tier": "priority"}}}
	cfg.Payload.Filter = []config.PayloadFilterRule{{Models: []config.PayloadModelRule{{Name: "*", NotMatch: []map[string]any{{marker: true}}}}, Params: []string{"service_tier"}}, {Models: all, Params: []string{marker}}}
	sent := make(chan []byte, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		sent <- b
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, "data: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp_1\",\"status\":\"completed\",\"output\":[]}}\n\n")
	}))
	defer server.Close()
	executor := NewCodexExecutor(cfg)
	for _, stream := range []bool{true, false} {
		for _, m := range []string{astra, sol, "gpt-5.4"} {
			headers := http.Header{"User-Agent": {ua}, "Authorization": {key}, ":CoDeX-PLan": {"team"}, ":codex-unclassified-token-sha256": {fixture}}
			opts := ex.Options{Headers: headers, SourceFormat: tr.FromString("openai-response"), Stream: stream}
			req := ex.Request{Model: m, Payload: []byte(`{"model":"` + m + `","input":"hello","reasoning":{"effort":"medium"}}`)}
			for _, tc := range []struct{ plan, agent, token, want string }{
				{biz, ua, key, "priority"}, {"business", ua, key, "priority"}, {"promax", ua, key, ""}, {"prolite", ua, key, ""}, {"team", ua, key, "priority"}, {"", ua, key, ""}, {"free", ua, key, ""}, {"pro", ua, key, ""}, {"team", "other", key, ""}, {"team", ua, "Bearer other", ""}, {"legacy", ua, key, "priority"}, {"rotated", ua, key, ""}, {"legacy", "other", key, ""}, {"legacy", ua, "Bearer other", ""}, {biz, ua, key, "priority"},
			} {
				headers.Set("User-Agent", tc.agent)
				headers.Set("Authorization", tc.token)
				a := &auth.Auth{Provider: "codex", Attributes: map[string]string{"base_url": server.URL, "plan_type": tc.plan}, Metadata: map[string]any{"access_token": "fixture", "plan_type": tc.plan}}
				if tc.plan == "legacy" || tc.plan == "rotated" {
					delete(a.Metadata, "plan_type")
					a.Attributes["plan_type"] = "free"
					if tc.plan == "rotated" {
						a.Metadata["access_token"] = "other"
					}
				}
				if stream {
					s, err := executor.ExecuteStream(context.Background(), a, req, opts)
					if err != nil {
						t.Fatal(err)
					}
					for chunk := range s.Chunks {
						if chunk.Err != nil {
							t.Fatal(chunk.Err)
						}
					}
				} else if _, err := executor.Execute(context.Background(), a, req, opts); err != nil {
					t.Fatal(err)
				}
				b := <-sent
				want := tc.want
				if m == "gpt-5.4" {
					want = ""
				}
				if got := ojson.GetBytes(b, "service_tier").String(); got != want || ojson.GetBytes(b, marker).Exists() || ojson.GetBytes(b, "reasoning.effort").String() != "medium" {
					t.Fatalf("stream=%t model=%s plan=%s got tier=%q want=%q", stream, m, tc.plan, got, want)
				}
			}
		}
	}
}
