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

// OpenAI 兼容的 Chat Completions 接口（带工具调用）。直接用 net/http：请求格式稳定，不引入新依赖，
// 测试时把 BaseURL 指向本地的假服务器即可。OpenAI 之外，Ollama、vLLM、llama.cpp 的 llama-server、
// LM Studio 等都提供同样的接口，所以用本地模型只需把 OPENAI_BASE_URL 指过去。

const (
	DefaultBaseURL = "https://api.openai.com/v1"
	// DefaultModel 是 --llm cloud 未指定 --llm-model / UFG_LLM_MODEL 时使用的模型。
	DefaultModel = "gpt-5"
)

// Client 调用 OpenAI 兼容的 Chat Completions 接口。
type Client struct {
	BaseURL string // 例如 https://api.openai.com/v1
	APIKey  string // 为空时不发 Authorization 头
	Model   string
	// Effort 非空时作为 reasoning_effort 发送（OpenAI 推理模型：minimal、low、medium、high）。
	// 推理越少回复越快、token 越少；为空时用服务的默认值（gpt-5 为 medium）。
	Effort string
	HTTP   *http.Client
}

// Server 描述客户端连到哪里，用于提示信息，例如 "OpenAI API" 或 "http://127.0.0.1:11434/v1"。
func (c *Client) Server() string {
	if c.BaseURL == DefaultBaseURL {
		return "OpenAI API"
	}
	return c.BaseURL
}

// NewClientFromEnv 按环境变量构造客户端（与 OpenAI 官方 SDK 的约定相同）：
//
//	OPENAI_BASE_URL  服务地址，默认 api.openai.com；指向本地或自建的兼容服务即可用本地模型，
//	                 例如 http://127.0.0.1:11434/v1（Ollama）、http://gpu-box:8000/v1（vLLM）
//	OPENAI_API_KEY   OpenAI 必需；自建服务大多不校验，可以不设
//	UFG_LLM_MODEL    模型（--llm-model 优先）。OpenAI 默认 DefaultModel；自建服务没有通用的默认值，
//	                 都没给时问服务有哪些模型，只有一个就用它，否则报错并列出来
//	UFG_LLM_EFFORT   推理强度（--llm-effort 优先），作为 reasoning_effort 发送；不设就不发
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

// onlyModel 问服务有哪些模型（GET /models）；恰好一个时返回它。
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

// Message 是对话中的一条消息（system / user / assistant / tool）。
type Message struct {
	Role       string     `json:"role"`
	Content    string     `json:"content"`
	ToolCalls  []ToolCall `json:"tool_calls,omitempty"`
	ToolCallID string     `json:"tool_call_id,omitempty"`
}

// ToolCall 是模型发起的一次函数调用；Arguments 是 JSON 字符串。
type ToolCall struct {
	ID       string `json:"id"`
	Type     string `json:"type"`
	Function struct {
		Name      string `json:"name"`
		Arguments string `json:"arguments"`
	} `json:"function"`
}

// ToolDef 是提供给模型的函数定义。
type ToolDef struct {
	Type     string      `json:"type"`
	Function FunctionDef `json:"function"`
}

// FunctionDef 描述一个函数：名字、说明与 JSON Schema 形式的参数。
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

// Usage 是一次调用消耗的 token 数。
type Usage struct{ Prompt, Completion int }

// Chat 发送一轮对话，返回模型的回复消息。
func (c *Client) Chat(ctx context.Context, msgs []Message, tools []ToolDef) (Message, string, Usage, error) {
	creq := chatRequest{Model: c.Model, Messages: msgs, Tools: tools, ReasoningEffort: c.Effort}
	if len(tools) > 0 {
		creq.ToolChoice = "auto" // 没有工具时不能带 tool_choice，OpenAI 会拒绝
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
