package planner

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"
)

// The OpenAI-compatible Chat Completions API (with tool calls). Plain net/http: the request format is
// stable, no new dependency is needed, and tests point BaseURL at a local fake server. Besides
// OpenAI, Ollama, vLLM, llama.cpp's llama-server, LM Studio and others serve the same API, so a local
// model only needs OPENAI_BASE_URL pointed at it.

const (
	DefaultBaseURL = "https://api.openai.com/v1"
	// DefaultModel is the model --llm cloud uses without --llm-model / UFG_LLM_MODEL.
	DefaultModel = "gpt-5"
)

// Client calls an OpenAI-compatible Chat Completions API.
type Client struct {
	BaseURL string // e.g. https://api.openai.com/v1
	APIKey  string // no Authorization header when empty
	Model   string
	// Effort, when set, is sent as reasoning_effort (OpenAI reasoning models: minimal, low, medium,
	// high). Less reasoning means faster replies and fewer tokens; empty means the server's default
	// (medium for gpt-5).
	Effort string
	HTTP   *http.Client
}

// Server names where the client connects, for messages: "OpenAI API" or e.g. "http://127.0.0.1:11434/v1".
func (c *Client) Server() string {
	if c.BaseURL == DefaultBaseURL {
		return "OpenAI API"
	}
	return c.BaseURL
}

// NewClientFromEnv builds a client from environment variables (the same conventions as OpenAI's SDKs):
//
//	OPENAI_BASE_URL  the server, api.openai.com by default; point it at a local or self-hosted
//	                 compatible server for a local model, e.g. http://127.0.0.1:11434/v1 (Ollama),
//	                 http://gpu-box:8000/v1 (vLLM)
//	OPENAI_API_KEY   required for OpenAI; most self-hosted servers do not check it
//	UFG_LLM_MODEL    the model (--llm-model wins). DefaultModel on OpenAI; self-hosted servers have
//	                 no common default, so without one ufg asks the server for its models and uses
//	                 the only one, or fails listing them
//	UFG_LLM_EFFORT   reasoning effort (--llm-effort wins), sent as reasoning_effort; not sent if unset
func NewClientFromEnv(ctx context.Context, model string) (*Client, error) {
	if model == "" {
		model = os.Getenv("UFG_LLM_MODEL")
	}
	c := &Client{
		BaseURL: strings.TrimRight(os.Getenv("OPENAI_BASE_URL"), "/"),
		APIKey:  os.Getenv("OPENAI_API_KEY"),
		Model:   model,
		Effort:  os.Getenv("UFG_LLM_EFFORT"),
		HTTP:    &http.Client{Timeout: 5 * time.Minute},
	}
	if c.BaseURL == "" {
		c.BaseURL = DefaultBaseURL
	}
	if c.BaseURL == DefaultBaseURL {
		if c.APIKey == "" {
			return nil, errors.New("OPENAI_API_KEY is not set (needed for the OpenAI API; to use a local or self-hosted model instead, set OPENAI_BASE_URL to its OpenAI-compatible endpoint, e.g. http://127.0.0.1:11434/v1)")
		}
		if c.Model == "" {
			c.Model = DefaultModel
		}
		return c, nil
	}
	if c.Model == "" {
		m, err := c.onlyModel(ctx)
		if err != nil {
			return nil, err
		}
		c.Model = m
	}
	return c, nil
}

// onlyModel asks the server for its models (GET /models) and returns the model if there is exactly one.
func (c *Client) onlyModel(ctx context.Context) (string, error) {
	var models struct {
		Data []struct {
			ID string `json:"id"`
		} `json:"data"`
	}
	if err := c.get(ctx, "/models", &models); err != nil {
		return "", fmt.Errorf("no model given and cannot list the models of %s: %w (is the server running, and does the URL end in /v1?)", c.BaseURL, err)
	}
	ids := make([]string, 0, len(models.Data))
	for _, m := range models.Data {
		ids = append(ids, m.ID)
	}
	switch len(ids) {
	case 1:
		return ids[0], nil
	case 0:
		return "", fmt.Errorf("%s has no models", c.BaseURL)
	}
	return "", fmt.Errorf("%s has several models, pick one with --llm-model or UFG_LLM_MODEL: %s", c.BaseURL, strings.Join(ids, ", "))
}

func (c *Client) get(ctx context.Context, path string, v any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.BaseURL+path, nil)
	if err != nil {
		return err
	}
	c.auth(req)
	hc := c.HTTP
	if hc == nil {
		hc = http.DefaultClient
	}
	resp, err := hc.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(v)
}

func (c *Client) auth(req *http.Request) {
	if c.APIKey != "" {
		req.Header.Set("Authorization", "Bearer "+c.APIKey)
	}
}

// Message is one message of the conversation (system / user / assistant / tool).
type Message struct {
	Role       string     `json:"role"`
	Content    string     `json:"content"`
	ToolCalls  []ToolCall `json:"tool_calls,omitempty"`
	ToolCallID string     `json:"tool_call_id,omitempty"`
}

// ToolCall is a function call made by the model; Arguments is a JSON string.
type ToolCall struct {
	ID       string `json:"id"`
	Type     string `json:"type"`
	Function struct {
		Name      string `json:"name"`
		Arguments string `json:"arguments"`
	} `json:"function"`
}

// ToolDef is a function definition offered to the model.
type ToolDef struct {
	Type     string      `json:"type"`
	Function FunctionDef `json:"function"`
}

// FunctionDef describes a function: name, description, and parameters as JSON Schema.
type FunctionDef struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	Parameters  map[string]any `json:"parameters"`
	Strict      bool           `json:"strict,omitempty"`
}

type chatRequest struct {
	Model           string    `json:"model"`
	Messages        []Message `json:"messages"`
	Tools           []ToolDef `json:"tools,omitempty"`
	ToolChoice      string    `json:"tool_choice,omitempty"`
	ReasoningEffort string    `json:"reasoning_effort,omitempty"`
}

type chatResponse struct {
	Choices []struct {
		Message      Message `json:"message"`
		FinishReason string  `json:"finish_reason"`
	} `json:"choices"`
	Usage struct {
		PromptTokens     int `json:"prompt_tokens"`
		CompletionTokens int `json:"completion_tokens"`
	} `json:"usage"`
	Error *struct {
		Message string `json:"message"`
		Type    string `json:"type"`
	} `json:"error"`
}

// Usage is the tokens one call used.
type Usage struct{ Prompt, Completion int }

// Chat sends one round of the conversation and returns the model's reply.
func (c *Client) Chat(ctx context.Context, msgs []Message, tools []ToolDef) (Message, string, Usage, error) {
	creq := chatRequest{Model: c.Model, Messages: msgs, Tools: tools, ReasoningEffort: c.Effort}
	if len(tools) > 0 {
		creq.ToolChoice = "auto" // OpenAI rejects tool_choice without tools
	}
	body, err := json.Marshal(creq)
	if err != nil {
		return Message{}, "", Usage{}, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.BaseURL+"/chat/completions", bytes.NewReader(body))
	if err != nil {
		return Message{}, "", Usage{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	c.auth(req)
	hc := c.HTTP
	if hc == nil {
		hc = http.DefaultClient
	}
	resp, err := hc.Do(req)
	if err != nil {
		return Message{}, "", Usage{}, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if err != nil {
		return Message{}, "", Usage{}, err
	}
	var cr chatResponse
	if err := json.Unmarshal(data, &cr); err != nil {
		return Message{}, "", Usage{}, fmt.Errorf("%s: HTTP %d, unreadable response", c.Server(), resp.StatusCode)
	}
	if resp.StatusCode != http.StatusOK || cr.Error != nil {
		msg := http.StatusText(resp.StatusCode)
		if cr.Error != nil && cr.Error.Message != "" {
			msg = cr.Error.Message
		}
		return Message{}, "", Usage{}, fmt.Errorf("%s: HTTP %d: %s", c.Server(), resp.StatusCode, msg)
	}
	if len(cr.Choices) == 0 {
		return Message{}, "", Usage{}, fmt.Errorf("%s: response has no choices", c.Server())
	}
	ch := cr.Choices[0]
	return ch.Message, ch.FinishReason, Usage{cr.Usage.PromptTokens, cr.Usage.CompletionTokens}, nil
}
