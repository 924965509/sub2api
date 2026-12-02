package service

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Wei-Shaw/sub2api/internal/config"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

func TestShouldFallbackToOpenAIPromptCompaction(t *testing.T) {
	compactBody := []byte(`{"model":"gpt-6.2-sol","stream":true,"input":[{"type":"message","role":"user","content":"hi"},{"type":"compaction_trigger"}]}`)
	normalBody := []byte(`{"model":"gpt-6.2-sol","stream":true,"input":[{"type":"message","role":"user","content":"hi"}]}`)
	errBody := []byte(`{"error":{"message":"The 'compaction_trigger' item must be the final input item.","param":"input","type":"invalid_request_error"}}`)

	c := newOpenAICompactFallbackTestContext(t, "/v1/responses")
	MarkOpenAINativeCompactionV2(c)

	require.True(t, shouldFallbackToOpenAIPromptCompaction(c, compactBody, http.StatusBadRequest, "The 'compaction_trigger' item must be the final input item.", errBody))
	require.False(t, shouldFallbackToOpenAIPromptCompaction(newOpenAICompactFallbackTestContext(t, "/v1/responses"), normalBody, http.StatusBadRequest, "The 'compaction_trigger' item must be the final input item.", errBody))
	require.False(t, shouldFallbackToOpenAIPromptCompaction(c, compactBody, http.StatusBadRequest, "invalid tool schema", []byte(`{"error":{"message":"invalid tool schema"}}`)))
	require.True(t, shouldFallbackToOpenAIPromptCompaction(c, compactBody, http.StatusNotImplemented, "not implemented", []byte(`{"error":{"message":"not implemented"}}`)))
}

func TestBuildOpenAIPromptCompactionRequestBody(t *testing.T) {
	raw := []byte(`{
		"model":"gpt-6.2-sol",
		"stream":false,
		"store":true,
		"previous_response_id":"resp_old",
		"tools":[{"type":"function","name":"shell"}],
		"input":[
			{"type":"message","role":"user","content":"hello"},
			{"type":"compaction_trigger"}
		]
	}`)

	out, err := buildOpenAIPromptCompactionRequestBody(raw)
	require.NoError(t, err)
	require.True(t, gjson.GetBytes(out, "stream").Bool())
	require.False(t, gjson.GetBytes(out, "store").Bool())
	require.False(t, gjson.GetBytes(out, "previous_response_id").Exists())
	require.Equal(t, "none", gjson.GetBytes(out, "tool_choice").String())
	require.NotEmpty(t, gjson.GetBytes(out, "instructions").String())

	items := gjson.GetBytes(out, "input").Array()
	require.Len(t, items, 2)
	require.Equal(t, "message", items[0].Get("type").String())
	require.Equal(t, "message", items[1].Get("type").String())
	require.Equal(t, "user", items[1].Get("role").String())
	require.Contains(t, items[1].Get("content.0.text").String(), "<summary>")
}

func TestExpandSyntheticOpenAICompactionItems(t *testing.T) {
	// Native upstream compaction item (no sub2api_cmp_v1: prefix) must stay untouched.
	nativeBody := []byte(`{"model":"gpt-6.2-sol","input":[{"type":"compaction","id":"cmp_real","encrypted_content":"gAAAAABrealblob"},{"type":"message","role":"user","content":"next"}]}`)
	unchanged, changed, err := expandSyntheticOpenAICompactionItems(nativeBody)
	require.NoError(t, err)
	require.False(t, changed)
	require.Equal(t, nativeBody, unchanged)

	// Synthetic compaction item must expand to <conversation_summary> user message.
	summary := "<summary>\n1. Primary Request: fix US-West cloud-init\n</summary>"
	blob := encodeSyntheticOpenAICompactionBlob(summary)
	synthBody := []byte(`{"model":"gpt-6.2-sol","max_output_tokens":9007199254740993,"input":[{"type":"compaction","id":"cmp_123","status":"completed","encrypted_content":"` + blob + `"},{"type":"message","role":"user","content":"continue"}]}`)
	expanded, changed, err := expandSyntheticOpenAICompactionItems(synthBody)
	require.NoError(t, err)
	require.True(t, changed)
	require.Equal(t, "9007199254740993", gjson.GetBytes(expanded, "max_output_tokens").Raw)

	items := gjson.GetBytes(expanded, "input").Array()
	require.Len(t, items, 2)
	require.Equal(t, "message", items[0].Get("type").String())
	require.Equal(t, "user", items[0].Get("role").String())
	require.Equal(t, "<conversation_summary>\n"+summary+"\n</conversation_summary>", items[0].Get("content.0.text").String())
	require.Equal(t, "continue", items[1].Get("content").String())
}

func TestForward_PromptCompactionFallbackAndReplay(t *testing.T) {
	gin.SetMode(gin.TestMode)

	upstream := &httpUpstreamRecorder{
		responses: []*http.Response{
			// 1st call: upstream relay rejects compaction_trigger with 400 (shuxin79.top behavior)
			{
				StatusCode: http.StatusBadRequest,
				Header:     http.Header{"Content-Type": []string{"application/json"}},
				Body:       io.NopCloser(strings.NewReader(`{"error":{"message":"The 'compaction_trigger' item must be the final input item.","param":"input","type":"invalid_request_error"}}`)),
			},
			// 2nd call: fallback normal streaming /v1/responses summarization succeeds
			{
				StatusCode: http.StatusOK,
				Header:     http.Header{"Content-Type": []string{"text/event-stream"}, "x-request-id": []string{"req_sum_1"}},
				Body: io.NopCloser(strings.NewReader(
					"event: response.output_text.delta\n" +
						"data: {\"type\":\"response.output_text.delta\",\"delta\":\"<summary>User fixed cloud-init on 212.189.31.131.</summary>\"}\n\n" +
						"event: response.completed\n" +
						"data: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp_sum_1\",\"model\":\"gpt-6.2-sol\",\"status\":\"completed\",\"output\":[{\"type\":\"message\",\"role\":\"assistant\",\"content\":[{\"type\":\"output_text\",\"text\":\"<summary>User fixed cloud-init on 212.189.31.131.</summary>\"}]}],\"usage\":{\"input_tokens\":120,\"output_tokens\":30,\"total_tokens\":150,\"input_tokens_details\":{\"cached_tokens\":40}}}}\n\n",
				)),
			},
			// 3rd call: follow-up turn replaying the synthesized compaction item
			{
				StatusCode: http.StatusOK,
				Header:     http.Header{"Content-Type": []string{"text/event-stream"}, "x-request-id": []string{"req_next_1"}},
				Body: io.NopCloser(strings.NewReader(
					"event: response.completed\n" +
						"data: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp_next_1\",\"model\":\"gpt-6.2-sol\",\"status\":\"completed\",\"output\":[{\"type\":\"message\",\"role\":\"assistant\",\"content\":[{\"type\":\"output_text\",\"text\":\"Continuing from summary!\"}]}],\"usage\":{\"input_tokens\":50,\"output_tokens\":10,\"total_tokens\":60}}}\n\n",
				)),
			},
		},
	}

	svc := &OpenAIGatewayService{
		httpUpstream: upstream,
		cfg:          &config.Config{},
	}
	account := &Account{
		ID:       2219,
		Name:     "https://shuxin79.top/",
		Platform: PlatformOpenAI,
		Type:     AccountTypeAPIKey,
		Status:   StatusActive,
		Credentials: map[string]any{
			"api_key":  "sk-test",
			"base_url": "https://shuxin79.top",
		},
		Extra: map[string]any{
			"openai_responses_supported": true,
		},
	}

	// Step 1: Compact turn triggers fallback and synthesizes Codex V2 compaction SSE
	rec1 := httptest.NewRecorder()
	c1, _ := gin.CreateTestContext(rec1)
	c1.Request = httptest.NewRequest(http.MethodPost, "/v1/responses", nil)
	c1.Request.Header.Set("x-codex-beta-features", "remote_compaction_v2")
	MarkOpenAINativeCompactionV2(c1)

	compactReq := []byte(`{"model":"gpt-6.2-sol","stream":true,"store":false,"instructions":"You are helpful.","input":[{"type":"message","role":"user","content":"fix cloud-init"},{"type":"compaction_trigger"}]}`)
	res1, err := svc.Forward(c1.Request.Context(), c1, account, compactReq)
	require.NoError(t, err)
	require.NotNil(t, res1)
	require.Equal(t, http.StatusOK, rec1.Code)
	require.Equal(t, 120, res1.Usage.InputTokens)
	require.Equal(t, 30, res1.Usage.OutputTokens)
	require.Equal(t, 40, res1.Usage.CacheReadInputTokens)
	require.Len(t, upstream.requests, 2)

	// Verify 2nd upstream request stripped compaction_trigger and remote_compaction_v2 header
	require.Empty(t, upstream.requests[1].Header.Get("x-codex-beta-features"))
	require.False(t, gjson.GetBytes(upstream.bodies[1], `input.#(type=="compaction_trigger")`).Exists())

	// Extract synthesized compaction item from SSE output_item.done
	sseOut := rec1.Body.String()
	require.Contains(t, sseOut, "event: response.output_item.done")
	require.Contains(t, sseOut, "event: response.completed")
	var compactItemRaw string
	for _, line := range strings.Split(sseOut, "\n") {
		if strings.HasPrefix(line, "data: ") && strings.Contains(line, `"response.output_item.done"`) {
			compactItemRaw = gjson.Get(strings.TrimPrefix(line, "data: "), "item").Raw
		}
	}
	require.NotEmpty(t, compactItemRaw)
	require.Equal(t, "compaction", gjson.Get(compactItemRaw, "type").String())
	require.True(t, strings.HasPrefix(gjson.Get(compactItemRaw, "encrypted_content").String(), syntheticOpenAICompactionPrefix))

	// Step 2: Replay synthesized compaction item in next turn; upstream must receive <conversation_summary>
	rec2 := httptest.NewRecorder()
	c2, _ := gin.CreateTestContext(rec2)
	c2.Request = httptest.NewRequest(http.MethodPost, "/v1/responses", nil)
	replayReq := []byte(`{"model":"gpt-6.2-sol","stream":true,"store":false,"instructions":"You are helpful.","input":[` + compactItemRaw + `,{"type":"message","role":"user","content":"what did we fix?"}]}`)

	res2, err := svc.Forward(c2.Request.Context(), c2, account, replayReq)
	require.NoError(t, err)
	require.NotNil(t, res2)
	require.Equal(t, http.StatusOK, rec2.Code)
	require.Len(t, upstream.requests, 3)

	replayedInput := gjson.GetBytes(upstream.bodies[2], "input").Array()
	require.Len(t, replayedInput, 2)
	require.Equal(t, "message", replayedInput[0].Get("type").String())
	require.Contains(t, replayedInput[0].Get("content.0.text").String(), "<conversation_summary>")
	require.Contains(t, replayedInput[0].Get("content.0.text").String(), "User fixed cloud-init on 212.189.31.131.")
	require.False(t, strings.Contains(string(upstream.bodies[2]), syntheticOpenAICompactionPrefix))
}
