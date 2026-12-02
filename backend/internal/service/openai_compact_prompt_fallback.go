package service

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/Wei-Shaw/sub2api/internal/pkg/logger"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/tidwall/gjson"
	"github.com/tidwall/sjson"
)

const (
	syntheticOpenAICompactionPrefix = "sub2api_cmp_v1:"
	promptCompactionMaxSSEScanBytes = 10 * 1024 * 1024
)

// shouldFallbackToOpenAIPromptCompaction reports whether a failed explicit
// compact request should be retried via normal /v1/responses summarization and
// synthesized back into a standard compaction item.
//
// This handles relays that break native remote_compaction_v2 (for example by
// appending trailing items to input, causing upstream 400 "The
// 'compaction_trigger' item must be the final input item.") or explicitly
// advertise compact as unsupported.
func shouldFallbackToOpenAIPromptCompaction(c *gin.Context, body []byte, statusCode int, upstreamMsg string, upstreamBody []byte) bool {
	if !isExplicitOpenAICompactRequest(c, body) {
		return false
	}
	if statusCode == http.StatusBadRequest {
		lower := strings.ToLower(strings.TrimSpace(upstreamMsg + " " + string(upstreamBody)))
		if strings.Contains(lower, "compaction_trigger") && strings.Contains(lower, "final input item") {
			return true
		}
	}
	return shouldMarkOpenAICompactUnsupported(statusCode, upstreamBody)
}

// buildOpenAIPromptCompactionRequestBody converts a native compaction_trigger
// (or legacy /responses/compact) body into a normal streaming /v1/responses
// summarization request that works on relays where compaction_trigger fails.
func buildOpenAIPromptCompactionRequestBody(body []byte) ([]byte, error) {
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.UseNumber()
	var payload map[string]any
	if err := decoder.Decode(&payload); err != nil {
		return nil, fmt.Errorf("decode prompt compaction request: %w", err)
	}
	input, err := normalizeGrokCompactInput(payload["input"])
	if err != nil {
		return nil, err
	}
	filtered := make([]any, 0, len(input)+1)
	for _, raw := range input {
		if item, ok := raw.(map[string]any); ok {
			if strings.TrimSpace(stringValue(item["type"])) == openAICompactionTriggerItemType {
				continue
			}
		}
		filtered = append(filtered, raw)
	}
	filtered = append(filtered, map[string]any{
		"type": "message",
		"role": "user",
		"content": []any{map[string]any{
			"type": "input_text",
			"text": grokCompactSummaryPrompt,
		}},
	})
	payload["input"] = filtered
	payload["stream"] = true
	payload["store"] = false
	delete(payload, "previous_response_id")
	if strings.TrimSpace(stringValue(payload["instructions"])) == "" {
		payload["instructions"] = "You are a helpful coding assistant."
	}
	if tools, ok := payload["tools"].([]any); ok && len(tools) > 0 {
		payload["tool_choice"] = "none"
	}
	encoded, err := marshalOpenAIUpstreamJSON(payload)
	if err != nil {
		return nil, fmt.Errorf("encode prompt compaction request: %w", err)
	}
	return encoded, nil
}

// expandSyntheticOpenAICompactionItems rewrites prior synthetic compaction
// items (emitted by our prompt-based fallback with the sub2api_cmp_v1: prefix)
// back into standard <conversation_summary> user messages so ANY downstream
// upstream (original relay or failover target) can continue the conversation
// without rejecting an unknown encrypted_content blob.
func expandSyntheticOpenAICompactionItems(body []byte) ([]byte, bool, error) {
	if len(body) == 0 || !bytes.Contains(body, []byte(syntheticOpenAICompactionPrefix)) {
		return body, false, nil
	}
	input := gjson.GetBytes(body, "input")
	if !input.IsArray() {
		return body, false, nil
	}
	items := input.Array()
	changed := false
	rawItems := make([][]byte, 0, len(items))
	for _, item := range items {
		if item.IsObject() && isOpenAICompactionType(item.Get("type").String()) {
			enc := strings.TrimSpace(item.Get("encrypted_content").String())
			if strings.HasPrefix(enc, syntheticOpenAICompactionPrefix) {
				summary := decodeSyntheticOpenAICompactionSummary(enc, item)
				if summary != "" {
					msg, err := marshalOpenAIUpstreamJSON(map[string]any{
						"type": "message",
						"role": "user",
						"content": []any{map[string]any{
							"type": "input_text",
							"text": "<conversation_summary>\n" + summary + "\n</conversation_summary>",
						}},
					})
					if err != nil {
						return body, false, fmt.Errorf("marshal expanded compaction summary: %w", err)
					}
					rawItems = append(rawItems, msg)
					changed = true
					continue
				}
			}
		}
		rawItems = append(rawItems, []byte(item.Raw))
	}
	if !changed {
		return body, false, nil
	}
	rebuilt := append([]byte{'['}, bytes.Join(rawItems, []byte{','})...)
	rebuilt = append(rebuilt, ']')
	next, err := sjson.SetRawBytes(body, "input", rebuilt)
	if err != nil {
		return body, false, fmt.Errorf("set expanded compaction input: %w", err)
	}
	return next, true, nil
}

func decodeSyntheticOpenAICompactionSummary(enc string, item gjson.Result) string {
	encoded := strings.TrimPrefix(enc, syntheticOpenAICompactionPrefix)
	if encoded != "" {
		if decoded, err := base64.StdEncoding.DecodeString(encoded); err == nil {
			if text := strings.TrimSpace(string(decoded)); text != "" {
				return text
			}
		}
	}
	if summary := item.Get("summary"); summary.IsArray() {
		var parts []string
		for _, part := range summary.Array() {
			if text := strings.TrimSpace(part.Get("text").String()); text != "" {
				parts = append(parts, text)
			}
		}
		return strings.TrimSpace(strings.Join(parts, "\n"))
	}
	return ""
}

func encodeSyntheticOpenAICompactionBlob(summary string) string {
	return syntheticOpenAICompactionPrefix + base64.StdEncoding.EncodeToString([]byte(summary))
}

func buildSyntheticOpenAICompactionResponse(summaryText, clientModel, responseID string, usage *OpenAIUsage) ([]byte, error) {
	summaryText = strings.TrimSpace(summaryText)
	if summaryText == "" {
		return nil, errors.New("prompt compaction returned empty summary")
	}
	if strings.TrimSpace(responseID) == "" {
		responseID = "resp_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	}
	compactItem := map[string]any{
		"id":                "cmp_" + strings.ReplaceAll(uuid.NewString(), "-", ""),
		"type":              "compaction",
		"status":            "completed",
		"encrypted_content": encodeSyntheticOpenAICompactionBlob(summaryText),
		"summary": []any{map[string]any{
			"type": "summary_text",
			"text": summaryText,
		}},
	}
	respObj := map[string]any{
		"id":         responseID,
		"object":     "response",
		"created_at": time.Now().Unix(),
		"model":      clientModel,
		"status":     "completed",
		"output":     []any{compactItem},
	}
	if usage != nil {
		usageMap := map[string]any{
			"input_tokens":  usage.InputTokens,
			"output_tokens": usage.OutputTokens,
			"total_tokens":  usage.InputTokens + usage.OutputTokens,
		}
		if usage.CacheReadInputTokens > 0 {
			usageMap["input_tokens_details"] = map[string]any{
				"cached_tokens": usage.CacheReadInputTokens,
			}
		}
		respObj["usage"] = usageMap
	}
	return json.Marshal(respObj)
}

func stripOpenAICompactHeadersAndPathForSummary(req *http.Request) {
	if req == nil {
		return
	}
	if req.URL != nil && strings.HasSuffix(req.URL.Path, "/compact") {
		req.URL.Path = strings.TrimSuffix(req.URL.Path, "/compact")
		req.URL.RawPath = ""
	}
	req.Header.Set("Accept", "text/event-stream")
	if raw := strings.TrimSpace(req.Header.Get("x-codex-beta-features")); raw != "" {
		var kept []string
		for _, token := range strings.Split(raw, ",") {
			token = strings.TrimSpace(token)
			if token == "" || strings.EqualFold(token, openAIRemoteCompactionV2Feature) {
				continue
			}
			kept = append(kept, token)
		}
		if len(kept) == 0 {
			req.Header.Del("x-codex-beta-features")
		} else {
			req.Header.Set("x-codex-beta-features", strings.Join(kept, ","))
		}
	}
}

type promptCompactionCollected struct {
	summaryText  string
	responseID   string
	usage        OpenAIUsage
	firstTokenMs *int
}

func collectOpenAIPromptCompactionSummary(resp *http.Response, startTime time.Time) (*promptCompactionCollected, error) {
	if resp == nil || resp.Body == nil {
		return nil, errors.New("empty upstream response")
	}
	if !isEventStreamResponse(resp.Header) {
		raw, err := io.ReadAll(io.LimitReader(resp.Body, promptCompactionMaxSSEScanBytes))
		if err != nil {
			return nil, fmt.Errorf("read prompt compaction json response: %w", err)
		}
		return extractPromptCompactionFromFinalJSON(raw, startTime)
	}

	collected := &promptCompactionCollected{}
	var deltaBuf strings.Builder
	var completedRaw []byte
	var streamErrMsg string

	scanner := bufio.NewScanner(resp.Body)
	scanner.Buffer(make([]byte, 64*1024), promptCompactionMaxSSEScanBytes)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if !strings.HasPrefix(line, "data:") {
			continue
		}
		data := strings.TrimSpace(strings.TrimPrefix(line, "data:"))
		if data == "" || data == "[DONE]" {
			continue
		}
		dataBytes := []byte(data)
		eventType := strings.TrimSpace(gjson.GetBytes(dataBytes, "type").String())
		switch eventType {
		case "response.output_text.delta":
			if delta := gjson.GetBytes(dataBytes, "delta").String(); delta != "" {
				if collected.firstTokenMs == nil {
					ms := int(time.Since(startTime).Milliseconds())
					collected.firstTokenMs = &ms
				}
				deltaBuf.WriteString(delta)
			}
		case "response.output_text.done":
			if deltaBuf.Len() == 0 {
				if text := gjson.GetBytes(dataBytes, "text").String(); text != "" {
					deltaBuf.WriteString(text)
				}
			}
		case "response.completed", "response.incomplete":
			if respNode := gjson.GetBytes(dataBytes, "response"); respNode.IsObject() {
				completedRaw = []byte(respNode.Raw)
			}
		case "response.failed":
			msg := strings.TrimSpace(gjson.GetBytes(dataBytes, "response.error.message").String())
			if msg == "" {
				msg = strings.TrimSpace(gjson.GetBytes(dataBytes, "error.message").String())
			}
			if msg == "" {
				msg = "upstream prompt compaction stream failed"
			}
			streamErrMsg = msg
		case "error":
			msg := strings.TrimSpace(gjson.GetBytes(dataBytes, "error.message").String())
			if msg == "" {
				msg = strings.TrimSpace(gjson.GetBytes(dataBytes, "message").String())
			}
			if msg != "" {
				streamErrMsg = msg
			}
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("scan prompt compaction sse: %w", err)
	}
	if len(completedRaw) > 0 {
		fromCompleted, err := extractPromptCompactionFromFinalJSON(completedRaw, startTime)
		if err == nil {
			if collected.firstTokenMs != nil {
				fromCompleted.firstTokenMs = collected.firstTokenMs
			}
			if fromCompleted.summaryText == "" && deltaBuf.Len() > 0 {
				fromCompleted.summaryText = strings.TrimSpace(deltaBuf.String())
			}
			if fromCompleted.summaryText != "" {
				return fromCompleted, nil
			}
		}
	}
	if streamErrMsg != "" {
		return nil, errors.New(streamErrMsg)
	}
	if text := strings.TrimSpace(deltaBuf.String()); text != "" {
		collected.summaryText = text
		return collected, nil
	}
	return nil, errors.New("prompt compaction stream produced no summary text")
}

func extractPromptCompactionFromFinalJSON(raw []byte, startTime time.Time) (*promptCompactionCollected, error) {
	if !gjson.ValidBytes(raw) {
		return nil, errors.New("invalid prompt compaction json response")
	}
	root := gjson.ParseBytes(raw)
	collected := &promptCompactionCollected{
		responseID: strings.TrimSpace(root.Get("id").String()),
	}
	ms := int(time.Since(startTime).Milliseconds())
	collected.firstTokenMs = &ms

	if u := root.Get("usage"); u.IsObject() {
		collected.usage.InputTokens = int(u.Get("input_tokens").Int())
		collected.usage.OutputTokens = int(u.Get("output_tokens").Int())
		if cached := int(u.Get("input_tokens_details.cached_tokens").Int()); cached > 0 {
			collected.usage.CacheReadInputTokens = cached
		}
	}
	var parts []string
	for _, item := range root.Get("output").Array() {
		if strings.TrimSpace(item.Get("type").String()) != "message" {
			continue
		}
		for _, content := range item.Get("content").Array() {
			if text := strings.TrimSpace(content.Get("text").String()); text != "" {
				parts = append(parts, text)
			}
		}
	}
	if len(parts) > 0 {
		collected.summaryText = strings.TrimSpace(strings.Join(parts, "\n"))
	} else if text := strings.TrimSpace(root.Get("output_text").String()); text != "" {
		collected.summaryText = text
	}
	return collected, nil
}

func (s *OpenAIGatewayService) executeOpenAIPromptCompactionFallback(
	ctx context.Context,
	c *gin.Context,
	account *Account,
	body []byte,
	reqStream bool,
	startTime time.Time,
	originalModel string,
	billingModel string,
	upstreamModel string,
	reasoningEffort *string,
	proxyURL string,
	passthrough bool,
	origResp *http.Response,
	origErrBody []byte,
	origErrMsg string,
	buildReq func(reqCtx context.Context, fallbackBody []byte) (*http.Request, error),
) (*OpenAIForwardResult, error) {
	fallbackBody, err := buildOpenAIPromptCompactionRequestBody(body)
	if err != nil {
		return nil, err
	}
	upstreamCtx, releaseUpstreamCtx := detachUpstreamContext(ctx)
	upstreamReq, err := buildReq(upstreamCtx, fallbackBody)
	releaseUpstreamCtx()
	if err != nil {
		return nil, err
	}
	stripOpenAICompactHeadersAndPathForSummary(upstreamReq)

	s.appendOpenAICompactFallbackRetryOps(c, account, origResp, origErrBody, origErrMsg, passthrough)
	logger.LegacyPrintf(
		"service.openai_gateway",
		"[OpenAI] Falling back to prompt-based compaction synthesis (account: %s, model: %s, passthrough: %v, reason: %s)",
		account.Name, upstreamModel, passthrough, sanitizeUpstreamErrorMessage(origErrMsg),
	)

	upstreamStart := time.Now()
	resp, err := s.doOpenAIUpstream(upstreamReq, proxyURL, account)
	SetOpsLatencyMs(c, OpsUpstreamLatencyMsKey, time.Since(upstreamStart).Milliseconds())
	if err != nil {
		return nil, fmt.Errorf("prompt compaction upstream request failed: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		errBody := s.readUpstreamErrorBody(resp)
		return nil, fmt.Errorf("prompt compaction upstream status %d: %s", resp.StatusCode, sanitizeUpstreamErrorMessage(extractUpstreamErrorMessage(errBody)))
	}

	collected, err := collectOpenAIPromptCompactionSummary(resp, startTime)
	if err != nil {
		return nil, err
	}

	clientModel := originalModel
	if strings.TrimSpace(clientModel) == "" {
		clientModel = upstreamModel
	}
	synthJSON, err := buildSyntheticOpenAICompactionResponse(collected.summaryText, clientModel, collected.responseID, &collected.usage)
	if err != nil {
		return nil, err
	}

	if reqStream || openAICompactClientWantsStream(c) {
		ssePayload, ok := buildOpenAICompactSSEPayload(synthJSON)
		if !ok {
			return nil, errors.New("failed to build SSE payload for prompt compaction")
		}
		committed := StopOpenAICompactSSEKeepaliveCommitted(c)
		if !committed {
			header := c.Writer.Header()
			header.Set("Content-Type", "text/event-stream")
			header.Set("Cache-Control", "no-cache")
			header.Set("Connection", "keep-alive")
			header.Set("X-Accel-Buffering", "no")
			c.Writer.WriteHeader(http.StatusOK)
		}
		_, _ = c.Writer.Write(ssePayload)
		c.Writer.Flush()
	} else {
		_ = StopOpenAICompactSSEKeepaliveCommitted(c)
		c.Data(http.StatusOK, "application/json", synthJSON)
	}

	result := &OpenAIForwardResult{
		RequestID:       resp.Header.Get("x-request-id"),
		UpstreamHeaders: resp.Header,
		ResponseID:      collected.responseID,
		Usage:           collected.usage,
		Model:           originalModel,
		BillingModel:    billingModel,
		UpstreamModel:   upstreamModel,
		ReasoningEffort: reasoningEffort,
		Stream:          reqStream,
		OpenAIWSMode:    false,
		Duration:        time.Since(startTime),
		FirstTokenMs:    collected.firstTokenMs,
	}
	stampOpenAIResponsesUpstreamEndpoint(c, result)
	return result, nil
}
