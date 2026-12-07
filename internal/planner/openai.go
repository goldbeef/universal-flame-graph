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

// OpenAI 的 Chat Completions 接口（带工具调用）。直接用 net/http：请求格式稳定，不引入新依赖，
// 测试时把 BaseURL 指向本地的假服务器即可。

const (
	DefaultBaseURL = "https://api.openai.com/v1"
	// DefaultModel 是未指定 --llm-model / UFG_LLM_MODEL 时使用的模型。
	DefaultModel = "gpt-5"
)

// Client 调用 OpenAI 兼容的 Chat Completions 接口。
type Client struct {
	BaseURL string // 例如 https://api.openai.com/v1
	APIKey  string
	Model   string
	HTTP    *http.Client
}

// NewClientFromEnv 按环境变量构造客户端：OPENAI_API_KEY（必需）、OPENAI_BASE_URL（可选）。
// model 为空时用 UFG_LLM_MODEL，再为空用 DefaultModel。
func NewClientFromEnv(model string) (*Client, error) {
	key := os.Getenv("OPENAI_API_KEY")
	if key == "" {
		return nil, errors.New("OPENAI_API_KEY is not set (the LLM planner uses the OpenAI API)")
	}
	base := os.Getenv("OPENAI_BASE_URL")
	if base == "" {
		base = DefaultBaseURL
	}
	if model == "" {
		model = os.Getenv("UFG_LLM_MODEL")
	}
	if model == "" {
		model = DefaultModel
	}
	return &Client{BaseURL: strings.TrimRight(base, "/"), APIKey: key, Model: model, HTTP: &http.Client{Timeout: 5 * time.Minute}}, nil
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
	Model      string    `json:"model"`
	Messages   []Message `json:"messages"`
	Tools      []ToolDef `json:"tools,omitempty"`
	ToolChoice string    `json:"tool_choice,omitempty"`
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
	body, err := json.Marshal(chatRequest{Model: c.Model, Messages: msgs, Tools: tools, ToolChoice: "auto"})
	if err != nil {
		return Message{}, "", Usage{}, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.BaseURL+"/chat/completions", bytes.NewReader(body))
	if err != nil {
		return Message{}, "", Usage{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+c.APIKey)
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
		return Message{}, "", Usage{}, fmt.Errorf("OpenAI API: HTTP %d, unreadable response", resp.StatusCode)
	}
	if resp.StatusCode != http.StatusOK || cr.Error != nil {
		msg := http.StatusText(resp.StatusCode)
		if cr.Error != nil && cr.Error.Message != "" {
			msg = cr.Error.Message
		}
		return Message{}, "", Usage{}, fmt.Errorf("OpenAI API: HTTP %d: %s", resp.StatusCode, msg)
	}
	if len(cr.Choices) == 0 {
		return Message{}, "", Usage{}, errors.New("OpenAI API: response has no choices")
	}
	ch := cr.Choices[0]
	return ch.Message, ch.FinishReason, Usage{cr.Usage.PromptTokens, cr.Usage.CompletionTokens}, nil
}
