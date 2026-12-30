package service

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
)

func TestEncryptedFunctionOutput_TrimAllShapes(t *testing.T) {
	t.Parallel()

	t.Run("top_level_encrypted_content_and_output_placeholder", func(t *testing.T) {
		t.Parallel()
		reqBody := map[string]any{
			"input": []any{
				map[string]any{
					"type":              "function_call_output",
					"call_id":           "call_1",
					"encrypted_content": "cipher-top-1",
				},
				map[string]any{
					"type":             "function_call_output",
					"call_id":          "call_2",
					"output":           "plain search summary",
					"encrypted_output": "cipher-top-2",
				},
			},
		}

		require.True(t, trimOpenAIEncryptedReasoningItems(reqBody))
		input := reqBody["input"].([]any)
		require.Len(t, input, 2)

		first := input[0].(map[string]any)
		require.Equal(t, "call_1", first["call_id"])
		_, hasEnc1 := first["encrypted_content"]
		require.False(t, hasEnc1)
		require.Equal(t, openAIStrippedEncryptedOutputPlaceholder, first["output"])

		second := input[1].(map[string]any)
		require.Equal(t, "call_2", second["call_id"])
		_, hasEnc2 := second["encrypted_output"]
		require.False(t, hasEnc2)
		require.Equal(t, "plain search summary", second["output"])
	})

	t.Run("nested_output_array_encrypted_parts", func(t *testing.T) {
		t.Parallel()
		reqBody := map[string]any{
			"input": []any{
				map[string]any{
					"type":    "function_call_output",
					"call_id": "call_mixed",
					"output": []any{
						map[string]any{"type": "input_text", "text": "visible text"},
						map[string]any{"type": "encrypted_content", "encrypted_content": "cipher-part-1"},
					},
				},
				map[string]any{
					"type":    "custom_tool_call_output",
					"call_id": "call_only_enc",
					"output": []any{
						map[string]any{"type": "input_encrypted_content", "encrypted_content": "cipher-part-2"},
					},
				},
				map[string]any{
					"type":    "tool_search_output",
					"call_id": "call_search",
					"output": map[string]any{
						"type":              "encrypted_content",
						"encrypted_content": "cipher-obj-3",
					},
				},
			},
		}

		require.True(t, trimOpenAIEncryptedReasoningItems(reqBody))
		input := reqBody["input"].([]any)
		require.Len(t, input, 3)

		mixed := input[0].(map[string]any)
		mixedOut := mixed["output"].([]any)
		require.Len(t, mixedOut, 1)
		require.Equal(t, "visible text", mixedOut[0].(map[string]any)["text"])

		onlyEnc := input[1].(map[string]any)
		require.Equal(t, openAIStrippedEncryptedOutputPlaceholder, onlyEnc["output"])

		searchOut := input[2].(map[string]any)
		require.Equal(t, openAIStrippedEncryptedOutputPlaceholder, searchOut["output"])
	})

	t.Run("sealed_function_call_and_plain_string_untouched", func(t *testing.T) {
		t.Parallel()
		reqBody := map[string]any{
			"input": []any{
				map[string]any{
					"type":                    "function_call",
					"call_id":                 "call_sealed",
					"name":                    "send_message",
					"arguments":               `{"message":"hi"}`,
					"encrypted_function_args": []any{"message"},
					"encrypted_content":       "cipher-call-1",
				},
				map[string]any{
					"type":    "function_call_output",
					"call_id": "call_plain",
					"output":  `{"note":"mentions encrypted_content as plain text"}`,
				},
			},
		}

		require.True(t, trimOpenAIEncryptedReasoningItems(reqBody))
		input := reqBody["input"].([]any)
		call := input[0].(map[string]any)
		_, hasEnc := call["encrypted_content"]
		_, hasArgs := call["encrypted_function_args"]
		require.False(t, hasEnc)
		require.False(t, hasArgs)
		require.Equal(t, `{"message":"hi"}`, call["arguments"])

		plain := input[1].(map[string]any)
		require.Equal(t, `{"note":"mentions encrypted_content as plain text"}`, plain["output"])
	})
}

func TestEncryptedFunctionOutput_LineageCollectProbeAndStrip(t *testing.T) {
	t.Parallel()

	payload := []byte(`{"model":"gpt-6.2-sol","input":[
		{"type":"reasoning","id":"rs_1","encrypted_content":"rs-cipher"},
		{"type":"function_call","call_id":"call_1","name":"search","arguments":"{}","encrypted_function_args":["q"],"encrypted_content":"fc-cipher"},
		{"type":"function_call_output","call_id":"call_1","output":[{"type":"input_text","text":"ok"},{"type":"encrypted_content","encrypted_content":"fco-nested-cipher"}]},
		{"type":"function_call_output","call_id":"call_2","encrypted_output":"fco-top-cipher"},
		{"type":"function_call_output","call_id":"call_3","output":"plain text"}
	]}`)

	require.True(t, openAIRawPayloadHasAnyEncryptedContent(payload))

	digests := collectOpenAIEncryptedContentDigestsRaw(payload)
	require.Equal(t, []string{
		openAIEncryptedContentDigest("rs-cipher"),
		openAIEncryptedContentDigest("fc-cipher"),
		openAIEncryptedContentDigest("fco-nested-cipher"),
		openAIEncryptedContentDigest("fco-top-cipher"),
	}, digests)

	// Targeted strip only removes matching function_call_output ciphertext, leaving others untouched.
	onlyNested := openAIEncryptedDigestSet([]string{openAIEncryptedContentDigest("fco-nested-cipher")})
	require.True(t, openAIRawPayloadHasInvalidEncryptedContent(payload, onlyNested))

	strippedPayload, count, err := stripOpenAIInvalidEncryptedContentRaw(payload, onlyNested)
	require.NoError(t, err)
	require.Equal(t, 1, count)
	require.Contains(t, string(strippedPayload), "rs-cipher")
	require.Contains(t, string(strippedPayload), "fco-top-cipher")
	require.NotContains(t, string(strippedPayload), "fco-nested-cipher")
	require.Contains(t, string(strippedPayload), `"text":"ok"`)

	// Replay items strip works identically for nested encrypted_content.
	items := []json.RawMessage{
		json.RawMessage(`{"type":"function_call_output","call_id":"call_1","output":[{"type":"encrypted_content","encrypted_content":"fco-nested-cipher"}]}`),
		json.RawMessage(`{"type":"function_call_output","call_id":"call_3","output":"plain text"}`),
	}
	nextItems, replayStripped := stripOpenAIInvalidEncryptedContentFromReplayItems(items, onlyNested)
	require.Equal(t, 1, replayStripped)
	require.Len(t, nextItems, 2)
	require.Contains(t, string(nextItems[0]), openAIStrippedEncryptedOutputPlaceholder)
	require.Same(t, &items[1][0], &nextItems[1][0])
}

func TestEncryptedFunctionOutput_StreamResponseFailedSignalBeforeClientOutput(t *testing.T) {
	gin.SetMode(gin.TestMode)

	sseBody := strings.Join([]string{
		"event: response.created",
		`data: {"type":"response.created","sequence_number":0,"response":{"id":"resp_1","model":"gpt-6.2-sol","status":"in_progress"}}`,
		"",
		"event: response.in_progress",
		`data: {"type":"response.in_progress","sequence_number":1,"response":{"id":"resp_1","model":"gpt-6.2-sol","status":"in_progress"}}`,
		"",
		"event: response.failed",
		`data: {"type":"response.failed","sequence_number":2,"response":{"id":"resp_1","model":"gpt-6.2-sol","status":"failed","error":{"code":"invalid_encrypted_content","message":"Encrypted function output content could not be decrypted or decoded.","type":"invalid_request_error"}}}`,
		"",
		"",
	}, "\n")

	t.Run("retry_allowed_returns_signal_with_zero_client_bytes", func(t *testing.T) {
		rec := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(rec)
		c.Request = httptest.NewRequest(http.MethodPost, "/v1/responses", nil)
		setOpenAIStreamInvalidEncryptedRetryAllowed(c, true)

		resp := &http.Response{
			StatusCode: http.StatusOK,
			Header:     http.Header{"Content-Type": []string{"text/event-stream"}},
			Body:       io.NopCloser(strings.NewReader(sseBody)),
		}
		account := &Account{ID: 2229, Name: "aico7", Platform: PlatformOpenAI, Type: AccountTypeAPIKey}
		svc := newCompactBridgeTestService()

		_, err := svc.handleStreamingResponseWithReasoning(context.Background(), resp, c, account, time.Now(), "gpt-6.2-sol", "gpt-6.2-sol", "")
		require.Error(t, err)
		sig, ok := asOpenAIStreamInvalidEncryptedContentSignal(err)
		require.True(t, ok, "expected openAIStreamInvalidEncryptedContentSignal, got %v", err)
		require.Contains(t, sig.message, "Encrypted function output content could not be decrypted or decoded.")
		require.Zero(t, rec.Body.Len(), "must not flush any bytes to client before same-request retry")
	})

	t.Run("retry_disallowed_delivers_failed_event_normally", func(t *testing.T) {
		rec := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(rec)
		c.Request = httptest.NewRequest(http.MethodPost, "/v1/responses", nil)
		setOpenAIStreamInvalidEncryptedRetryAllowed(c, false)

		resp := &http.Response{
			StatusCode: http.StatusOK,
			Header:     http.Header{"Content-Type": []string{"text/event-stream"}},
			Body:       io.NopCloser(strings.NewReader(sseBody)),
		}
		account := &Account{ID: 2229, Name: "aico7", Platform: PlatformOpenAI, Type: AccountTypeAPIKey}
		svc := newCompactBridgeTestService()

		_, err := svc.handleStreamingResponseWithReasoning(context.Background(), resp, c, account, time.Now(), "gpt-6.2-sol", "gpt-6.2-sol", "")
		require.Error(t, err)
		_, ok := asOpenAIStreamInvalidEncryptedContentSignal(err)
		require.False(t, ok)
		require.Contains(t, rec.Body.String(), "response.failed")
	})
}

func TestIsOpenAIInvalidEncryptedContentFailure_Guardrails(t *testing.T) {
	t.Parallel()

	require.True(t, isOpenAIInvalidEncryptedContentFailure("invalid_encrypted_content", "anything"))
	require.True(t, isOpenAIInvalidEncryptedContentFailure("", "Encrypted function output content could not be decrypted or decoded."))
	require.True(t, isOpenAIInvalidEncryptedContentFailure("thinking_signature_invalid", "The encrypted content could not be verified."))
	require.False(t, isOpenAIInvalidEncryptedContentFailure("invalid_value", "echoed user text: invalid_encrypted_content"))
	require.False(t, isOpenAIInvalidEncryptedContentFailure("invalid_value", "Encrypted function output content could not be decrypted or decoded."))
	require.False(t, isOpenAIInvalidEncryptedContentFailure("", "ordinary bad request"))
}
