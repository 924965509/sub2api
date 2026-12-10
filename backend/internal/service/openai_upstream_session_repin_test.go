package service

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

func newTestPoolOpenAIAccount(id int64) *Account {
	return &Account{
		ID:       id,
		Name:     "https://aico7.cc",
		Platform: PlatformOpenAI,
		Type:     AccountTypeAPIKey,
		Credentials: map[string]any{
			"api_key":   "sk-test",
			"base_url":  "https://aico7.cc",
			"pool_mode": true,
		},
	}
}

func newRepinTestGinContext(sessionID string, turnState string, manualRepin bool) *gin.Context {
	gin.SetMode(gin.TestMode)
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	req := httptest.NewRequest(http.MethodPost, "/v1/responses", nil)
	if sessionID != "" {
		req.Header.Set("session_id", sessionID)
		req.Header.Set("conversation_id", sessionID)
	}
	if turnState != "" {
		req.Header.Set(openAICodexTurnStateHeader, turnState)
	}
	if manualRepin {
		req.Header.Set(openAIUpstreamSessionRepinHeader, "1")
	}
	c.Request = req
	c.Set("api_key", &APIKey{ID: 133})
	return c
}

func TestOpenAIUpstreamSessionRepin_CacheDropAndSlowTTFBTriggersImmediateEscape(t *testing.T) {
	svc := &OpenAIGatewayService{}
	account := newTestPoolOpenAIAccount(2229)
	origSession := "01a21fe0-bbf9-7791-a0de-c93a6da79d8d"
	origBody := []byte(`{"model":"gpt-6.2-sol","prompt_cache_key":"01a21fe0-bbf9-7791-a0de-c93a6da79d8d","input":"hi"}`)

	// Turn 1: Healthy cached turn (generation=0) -> zero mutation.
	c1 := newRepinTestGinContext(origSession, "ts-gen0", false)
	outBody1 := svc.prepareOpenAIUpstreamSessionRepin(c1, account, origBody)
	require.Equal(t, origBody, outBody1)
	h1 := c1.Request.Header.Clone()
	svc.applyOpenAIUpstreamSessionRepinHeaders(c1, account, h1)
	require.Equal(t, origSession, h1.Get("session_id"))
	require.Equal(t, "ts-gen0", h1.Get(openAICodexTurnStateHeader))

	ft1 := 6818
	svc.observeOpenAIUpstreamSessionRepinResult(context.Background(), c1, account, &OpenAIForwardResult{
		Usage:        OpenAIUsage{InputTokens: 36160, CacheReadInputTokens: 158700, OutputTokens: 817},
		FirstTokenMs: &ft1,
		Duration:     22731 * time.Millisecond,
	})

	// Turn 2: Exact id=1719188 anomaly (195,755 uncached input, 0 cache, 33.06s TTFB, 45 output).
	c2 := newRepinTestGinContext(origSession, "ts-gen0", false)
	outBody2 := svc.prepareOpenAIUpstreamSessionRepin(c2, account, origBody)
	require.Equal(t, origBody, outBody2) // still gen 0 during this turn
	ft2 := 33061
	svc.observeOpenAIUpstreamSessionRepinResult(context.Background(), c2, account, &OpenAIForwardResult{
		Usage:        OpenAIUsage{InputTokens: 195755, CacheReadInputTokens: 0, OutputTokens: 45},
		FirstTokenMs: &ft2,
		Duration:     36497 * time.Millisecond,
	})

	// Turn 3: Escaped to generation=1! Body prompt_cache_key & headers rewritten to matching valid UUID, old turn-state stripped.
	c3 := newRepinTestGinContext(origSession, "ts-gen0", false)
	outBody3 := svc.prepareOpenAIUpstreamSessionRepin(c3, account, origBody)
	repinnedPCK := gjson.GetBytes(outBody3, "prompt_cache_key").String()
	require.NotEqual(t, origSession, repinnedPCK)
	_, uuidErr := uuid.Parse(repinnedPCK)
	require.NoError(t, uuidErr)

	h3 := c3.Request.Header.Clone()
	svc.applyOpenAIUpstreamSessionRepinHeaders(c3, account, h3)
	require.Equal(t, repinnedPCK, h3.Get("session_id"))
	require.Equal(t, repinnedPCK, h3.Get("conversation_id"))
	require.Empty(t, h3.Get(openAICodexTurnStateHeader), "stale turn-state from degraded account must be stripped")

	// New healthy account returns a fresh turn-state + cold warmup (cache_read=0, fast TTFB).
	svc.noteOpenAIUpstreamSessionRepinTurnState(c3, account, http.Header{
		http.CanonicalHeaderKey(openAICodexTurnStateHeader): []string{"ts-gen1"},
	})
	ft3 := 8394
	svc.observeOpenAIUpstreamSessionRepinResult(context.Background(), c3, account, &OpenAIForwardResult{
		Usage:        OpenAIUsage{InputTokens: 195823, CacheReadInputTokens: 0, OutputTokens: 320},
		FirstTokenMs: &ft3,
		Duration:     14000 * time.Millisecond,
	})

	// Turn 4: Stays stably pinned on generation=1 AND preserves the new healthy turn-state!
	c4 := newRepinTestGinContext(origSession, "ts-gen1", false)
	outBody4 := svc.prepareOpenAIUpstreamSessionRepin(c4, account, origBody)
	require.Equal(t, repinnedPCK, gjson.GetBytes(outBody4, "prompt_cache_key").String())
	h4 := c4.Request.Header.Clone()
	svc.applyOpenAIUpstreamSessionRepinHeaders(c4, account, h4)
	require.Equal(t, repinnedPCK, h4.Get("session_id"))
	require.Equal(t, "ts-gen1", h4.Get(openAICodexTurnStateHeader), "fresh turn-state from new healthy account must be preserved")
}

func TestOpenAIUpstreamSessionRepin_ConsecutiveSlowLowOutputTriggersOnSecondTurn(t *testing.T) {
	svc := &OpenAIGatewayService{}
	account := newTestPoolOpenAIAccount(2229)
	origSession := "session-slow-low-out"
	origBody := []byte(`{"model":"gpt-6.2-sol","prompt_cache_key":"session-slow-low-out"}`)

	// Turn 1: single slow + tiny output -> should NOT repin yet.
	c1 := newRepinTestGinContext(origSession, "", false)
	svc.prepareOpenAIUpstreamSessionRepin(c1, account, origBody)
	ft1 := 28000
	svc.observeOpenAIUpstreamSessionRepinResult(context.Background(), c1, account, &OpenAIForwardResult{
		Usage:        OpenAIUsage{InputTokens: 20000, CacheReadInputTokens: 100000, OutputTokens: 50},
		FirstTokenMs: &ft1,
		Duration:     31000 * time.Millisecond,
	})

	c2 := newRepinTestGinContext(origSession, "", false)
	outBody2 := svc.prepareOpenAIUpstreamSessionRepin(c2, account, origBody)
	require.Equal(t, origSession, gjson.GetBytes(outBody2, "prompt_cache_key").String())

	// Turn 2: second consecutive slow + tiny output -> triggers repin!
	ft2 := 29500
	svc.observeOpenAIUpstreamSessionRepinResult(context.Background(), c2, account, &OpenAIForwardResult{
		Usage:        OpenAIUsage{InputTokens: 21000, CacheReadInputTokens: 100000, OutputTokens: 40},
		FirstTokenMs: &ft2,
		Duration:     32000 * time.Millisecond,
	})

	c3 := newRepinTestGinContext(origSession, "", false)
	outBody3 := svc.prepareOpenAIUpstreamSessionRepin(c3, account, origBody)
	require.NotEqual(t, origSession, gjson.GetBytes(outBody3, "prompt_cache_key").String())
}

func TestOpenAIUpstreamSessionRepin_ManualHeaderAndErrorTriggers(t *testing.T) {
	svc := &OpenAIGatewayService{}
	account := newTestPoolOpenAIAccount(2219)
	origSession := "session-manual"
	origBody := []byte(`{"model":"gpt-6.2-sol","prompt_cache_key":"session-manual"}`)

	// Manual header forces immediate generation=1 on this very turn.
	c1 := newRepinTestGinContext(origSession, "old-ts", true)
	outBody1 := svc.prepareOpenAIUpstreamSessionRepin(c1, account, origBody)
	gen1PCK := gjson.GetBytes(outBody1, "prompt_cache_key").String()
	require.NotEqual(t, origSession, gen1PCK)
	h1 := c1.Request.Header.Clone()
	svc.applyOpenAIUpstreamSessionRepinHeaders(c1, account, h1)
	require.Empty(t, h1.Get(openAICodexTurnStateHeader))

	// Error 503 serverless_unavailable on a different session triggers immediate repin.
	cErr := newRepinTestGinContext("session-503", "", false)
	svc.prepareOpenAIUpstreamSessionRepin(cErr, account, []byte(`{"model":"gpt-6.2-sol","prompt_cache_key":"session-503"}`))
	svc.observeOpenAIUpstreamSessionRepinError(context.Background(), cErr, account, http.StatusServiceUnavailable, []byte(`{"error":{"type":"serverless_unavailable"}}`))

	cAfterErr := newRepinTestGinContext("session-503", "", false)
	outAfterErr := svc.prepareOpenAIUpstreamSessionRepin(cAfterErr, account, []byte(`{"model":"gpt-6.2-sol","prompt_cache_key":"session-503"}`))
	require.NotEqual(t, "session-503", gjson.GetBytes(outAfterErr, "prompt_cache_key").String())
}

func TestOpenAIUpstreamSessionRepin_SkipsNonPoolOrDisabledAccounts(t *testing.T) {
	svc := &OpenAIGatewayService{}
	origBody := []byte(`{"model":"gpt-6.2-sol","prompt_cache_key":"sess-1"}`)

	nonPool := &Account{
		ID:          10,
		Platform:    PlatformOpenAI,
		Type:        AccountTypeAPIKey,
		Credentials: map[string]any{"api_key": "sk-1", "pool_mode": false},
	}
	require.False(t, accountSupportsOpenAIUpstreamSessionRepin(nonPool))

	disabled := newTestPoolOpenAIAccount(2229)
	disabled.Extra = map[string]any{AccountExtraSessionRepinDisabled: true}
	require.False(t, accountSupportsOpenAIUpstreamSessionRepin(disabled))

	c := newRepinTestGinContext("sess-1", "ts-keep", true)
	out := svc.prepareOpenAIUpstreamSessionRepin(c, disabled, origBody)
	require.Equal(t, origBody, out)
}

func TestOpenAIUpstreamSessionRepin_SnapshotAndClear(t *testing.T) {
	ClearOpenAIUpstreamSessionRepinEvents()
	svc := &OpenAIGatewayService{}
	account := newTestPoolOpenAIAccount(2229)
	account.Extra = map[string]any{AccountExtraUpstreamRequestIDHeader: "x-sub2api-usage-id"}
	origSession := "snap-sess-1"
	origBody := []byte(`{"model":"gpt-6.2-sol","prompt_cache_key":"snap-sess-1"}`)

	c1 := newRepinTestGinContext(origSession, "", false)
	c1.Set("api_key", &APIKey{ID: 133, Name: "zxx"})
	svc.prepareOpenAIUpstreamSessionRepin(c1, account, origBody)
	ft1 := 5000
	svc.observeOpenAIUpstreamSessionRepinResult(context.Background(), c1, account, &OpenAIForwardResult{
		Model:        "gpt-6.2-sol",
		Usage:        OpenAIUsage{InputTokens: 30000, CacheReadInputTokens: 150000, OutputTokens: 500},
		FirstTokenMs: &ft1,
		Duration:     12 * time.Second,
	})

	c2 := newRepinTestGinContext(origSession, "", false)
	c2.Set("api_key", &APIKey{ID: 133, Name: "zxx"})
	svc.prepareOpenAIUpstreamSessionRepin(c2, account, origBody)
	ft2 := 33061
	svc.observeOpenAIUpstreamSessionRepinResult(context.Background(), c2, account, &OpenAIForwardResult{
		Model:           "gpt-6.2-sol",
		UpstreamHeaders: http.Header{"X-Sub2api-Usage-Id": []string{"client:abc-123"}},
		Usage:           OpenAIUsage{InputTokens: 195755, CacheReadInputTokens: 0, OutputTokens: 45},
		FirstTokenMs:    &ft2,
		Duration:        36497 * time.Millisecond,
	})

	snap := SnapshotOpenAIUpstreamSessionRepinEvents(2229, 50)
	require.GreaterOrEqual(t, snap.TotalEvents, 1)
	require.NotEmpty(t, snap.Events)
	top := snap.Events[0]
	require.Equal(t, int64(2229), top.AccountID)
	require.Equal(t, "zxx", top.APIKeyName)
	require.Equal(t, "gpt-6.2-sol", top.Model)
	require.Equal(t, "big_context_cache_drop_and_slow_ttfb", top.Reason)
	require.Equal(t, "client:abc-123", top.UpstreamRequestID)

	ClearOpenAIUpstreamSessionRepinEvents()
	afterClear := SnapshotOpenAIUpstreamSessionRepinEvents(0, 50)
	require.Equal(t, 0, afterClear.TotalEvents)
	require.Empty(t, afterClear.Events)
}

func TestOpenAIUpstreamSessionRepin_GlobalToggleDisablesAndReenables(t *testing.T) {
	t.Cleanup(func() {
		_ = SetOpenAIUpstreamSessionRepinEnabled(context.Background(), true)
	})
	svc := &OpenAIGatewayService{}
	account := newTestPoolOpenAIAccount(2229)
	origBody := []byte(`{"model":"gpt-6.2-sol","prompt_cache_key":"toggle-sess"}`)

	require.NoError(t, SetOpenAIUpstreamSessionRepinEnabled(context.Background(), false))
	require.False(t, IsOpenAIUpstreamSessionRepinEnabled())
	require.False(t, SnapshotOpenAIUpstreamSessionRepinEvents(0, 10).Enabled)
	require.False(t, accountSupportsOpenAIUpstreamSessionRepin(account))

	cOff := newRepinTestGinContext("toggle-sess", "ts-keep", true)
	outOff := svc.prepareOpenAIUpstreamSessionRepin(cOff, account, origBody)
	require.Equal(t, origBody, outOff, "disabled global switch must not rewrite session even with manual header")

	require.NoError(t, SetOpenAIUpstreamSessionRepinEnabled(context.Background(), true))
	require.True(t, IsOpenAIUpstreamSessionRepinEnabled())
	require.True(t, SnapshotOpenAIUpstreamSessionRepinEvents(0, 10).Enabled)
	require.True(t, accountSupportsOpenAIUpstreamSessionRepin(account))
}
