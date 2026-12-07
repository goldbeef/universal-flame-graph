package planner

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// fakeServer is an OpenAI-compatible server: /models returns the given models, /chat/completions
// answers one sentence, and it records the Authorization header and model it got.
func fakeServer(t *testing.T, models ...string) (*httptest.Server, *[]string, *string) {
	t.Helper()
	var auths []string
	var gotModel string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auths = append(auths, r.Header.Get("Authorization"))
		switch r.URL.Path {
		case "/v1/models":
			var data []map[string]string
			for _, m := range models {
				data = append(data, map[string]string{"id": m, "object": "model"})
			}
			json.NewEncoder(w).Encode(map[string]any{"object": "list", "data": data})
		case "/v1/chat/completions":
			var req chatRequest
			json.NewDecoder(r.Body).Decode(&req)
			gotModel = req.Model
			w.Write([]byte(`{"choices":[{"message":{"role":"assistant","content":"ok"},"finish_reason":"stop"}]}`))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv, &auths, &gotModel
}

// Environment: an empty base leaves OPENAI_BASE_URL unset.
func setLLMEnv(t *testing.T, base, key, model string) {
	t.Helper()
	t.Setenv("OPENAI_BASE_URL", base)
	t.Setenv("OPENAI_API_KEY", key)
	t.Setenv("UFG_LLM_MODEL", model)
}

// OPENAI_BASE_URL points at a local model server: no key needed, and the model is the server's only one.
func TestClientSelfHosted(t *testing.T) {
	srv, auths, gotModel := fakeServer(t, "qwen3:8b")
	ctx := context.Background()
	setLLMEnv(t, srv.URL+"/v1/", "", "")

	c, err := NewClientFromEnv(ctx, "")
	if err != nil {
		t.Fatal(err)
	}
	if c.Model != "qwen3:8b" || c.BaseURL != srv.URL+"/v1" || c.Server() != srv.URL+"/v1" {
		t.Errorf("client = %+v, want the server's only model and a trimmed URL", c)
	}
	if _, _, _, err := c.Chat(ctx, []Message{{Role: "user", Content: "hi"}}, nil); err != nil {
		t.Fatal(err)
	}
	if *gotModel != "qwen3:8b" {
		t.Errorf("chat used model %q", *gotModel)
	}
	for _, a := range *auths {
		if a != "" {
			t.Errorf("no key set, but the server got Authorization %q", a)
		}
	}

	// a key that is set is still sent (vLLM --api-key etc.); with a model given, /models is not queried
	setLLMEnv(t, srv.URL+"/v1", "sk-local", "")
	*auths = nil
	c, err = NewClientFromEnv(ctx, "qwen3:8b")
	if err != nil {
		t.Fatal(err)
	}
	c.Chat(ctx, []Message{{Role: "user", Content: "hi"}}, nil)
	if len(*auths) != 1 || (*auths)[0] != "Bearer sk-local" {
		t.Errorf("auth headers = %q, want one Bearer sk-local", *auths)
	}
}

func TestClientModelChoice(t *testing.T) {
	ctx := context.Background()
	srv, _, _ := fakeServer(t, "llama3.1:8b", "qwen3:8b")
	setLLMEnv(t, srv.URL+"/v1", "", "")
	if _, err := NewClientFromEnv(ctx, ""); err == nil || !strings.Contains(err.Error(), "llama3.1:8b, qwen3:8b") {
		t.Errorf("several models: err = %v, want the list", err)
	}
	setLLMEnv(t, srv.URL+"/v1", "", "qwen3:8b")
	if c, err := NewClientFromEnv(ctx, ""); err != nil || c.Model != "qwen3:8b" {
		t.Errorf("UFG_LLM_MODEL: %v %v", c, err)
	}

	empty, _, _ := fakeServer(t)
	setLLMEnv(t, empty.URL+"/v1", "", "")
	if _, err := NewClientFromEnv(ctx, ""); err == nil || !strings.Contains(err.Error(), "no models") {
		t.Errorf("no models: err = %v", err)
	}
	setLLMEnv(t, "http://127.0.0.1:1/v1", "", "")
	if _, err := NewClientFromEnv(ctx, ""); err == nil || !strings.Contains(err.Error(), "is the server running") {
		t.Errorf("server down: err = %v", err)
	}
}

func TestClientOpenAI(t *testing.T) {
	setLLMEnv(t, "", "", "")
	if _, err := NewClientFromEnv(context.Background(), ""); err == nil || !strings.Contains(err.Error(), "OPENAI_BASE_URL") {
		t.Errorf("OpenAI without a key: err = %v, want a hint about OPENAI_BASE_URL", err)
	}
	setLLMEnv(t, "", "sk-x", "")
	c, err := NewClientFromEnv(context.Background(), "")
	if err != nil {
		t.Fatal(err)
	}
	if c.BaseURL != DefaultBaseURL || c.APIKey != "sk-x" || c.Model != DefaultModel || c.Server() != "OpenAI API" {
		t.Errorf("OpenAI client = %+v", c)
	}
}

// Without tools a request must not carry tool_choice (OpenAI rejects it); with tools it carries auto.
func TestChatToolChoice(t *testing.T) {
	var bodies []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		bodies = append(bodies, string(b))
		w.Write([]byte(`{"choices":[{"message":{"role":"assistant","content":"ok"},"finish_reason":"stop"}]}`))
	}))
	defer srv.Close()
	c := &Client{BaseURL: srv.URL, Model: "m", HTTP: srv.Client()}
	msgs := []Message{{Role: "user", Content: "hi"}}
	c.Chat(context.Background(), msgs, nil)
	c.Chat(context.Background(), msgs, []ToolDef{{Type: "function", Function: FunctionDef{Name: "f", Parameters: map[string]any{"type": "object"}}}})
	if len(bodies) != 2 || strings.Contains(bodies[0], "tool_choice") || !strings.Contains(bodies[1], `"tool_choice":"auto"`) {
		t.Errorf("request bodies:\n%s", strings.Join(bodies, "\n"))
	}
}
