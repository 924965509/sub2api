package service

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Wei-Shaw/sub2api/internal/pkg/logger"
	"github.com/gin-gonic/gin"
	"github.com/tidwall/gjson"
	"github.com/tidwall/sjson"
	"go.uber.org/zap"
)

const (
	// AccountExtraSessionRepinDisabled 可在账户 extra 中显式置为 true 以关闭
	// 上游号池会话自动换盐逃逸（默认对 OpenAI APIKey pool_mode 账号开启）。
	AccountExtraSessionRepinDisabled = "session_repin_disabled"

	// openAIUpstreamSessionRepinHeader 允许客户端/管理员手动强制触发一次换盐重绑。
	openAIUpstreamSessionRepinHeader = "X-Sub2API-Repin"

	openAIUpstreamSessionRepinContextKey = "openai_upstream_session_repin_ctx"

	openAIUpstreamSessionRepinTTL            = 2 * time.Hour
	openAIUpstreamSessionRepinCooldown       = 60 * time.Second
	openAIUpstreamSessionRepinBigCtxMin      = 80000
	openAIUpstreamSessionRepinSlowTTFBMs     = 20000
	openAIUpstreamSessionRepinSevereTTFBMs   = 25000
	openAIUpstreamSessionRepinLowOutputMax   = 120
	openAIUpstreamSessionRepinLowTPSMax      = 3.0
	openAIUpstreamSessionRepinStreakTrigger  = 2
	openAIUpstreamSessionRepinSweepInterval  = 256
)

var openAIUpstreamSessionRepinStickyHeaders = []string{
	"session_id",
	"session-id",
	"conversation_id",
	"x-session-id",
	"x-session-affinity",
	"x-conversation-id",
	"x-opencode-session",
}

type openAIUpstreamSessionRepinState struct {
	mu                      sync.Mutex
	generation              int
	turnsInGeneration       int
	consecutiveBad          int
	lastHadCacheHit         bool
	lastTurnStateGeneration int
	lastRepinAt             time.Time
	expiresAt               time.Time
}

type openAIUpstreamSessionRepinRequestCtx struct {
	accountID      int64
	storeKey       string
	generation     int
	stripTurnState bool
}

func accountSupportsOpenAIUpstreamSessionRepin(account *Account) bool {
	if account == nil || account.ID <= 0 {
		return false
	}
	if account.Platform != PlatformOpenAI || account.Type != AccountTypeAPIKey || !account.IsPoolMode() {
		return false
	}
	if account.Extra != nil {
		if raw, ok := account.Extra[AccountExtraSessionRepinDisabled]; ok && raw != nil {
			switch v := raw.(type) {
			case bool:
				if v {
					return false
				}
			case string:
				if parsed, err := strconv.ParseBool(strings.TrimSpace(v)); err == nil && parsed {
					return false
				}
			}
		}
	}
	return true
}

func openAIUpstreamSessionRepinStoreKey(accountID, apiKeyID int64, rawSessionSeed string) string {
	seed := strings.TrimSpace(rawSessionSeed)
	if accountID <= 0 || seed == "" {
		return ""
	}
	return fmt.Sprintf("%d:%d:%s", accountID, apiKeyID, seed)
}

func deriveRepinnedOpenAISessionID(accountID int64, generation int, raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" || generation <= 0 {
		return raw
	}
	return deriveStableUUIDv4(fmt.Sprintf(
		"sub2api:openai-session-repin:v1:account:%d:gen:%d:val:%s",
		accountID,
		generation,
		raw,
	))
}

func isManualOpenAIUpstreamSessionRepinRequested(c *gin.Context) bool {
	if c == nil || c.Request == nil {
		return false
	}
	v := strings.ToLower(strings.TrimSpace(c.GetHeader(openAIUpstreamSessionRepinHeader)))
	return v == "1" || v == "true" || v == "yes"
}

func (s *OpenAIGatewayService) loadOrCreateOpenAIUpstreamSessionRepinState(storeKey string, now time.Time) *openAIUpstreamSessionRepinState {
	if raw, ok := s.openaiUpstreamSessionRepins.Load(storeKey); ok {
		if st, ok := raw.(*openAIUpstreamSessionRepinState); ok && st != nil {
			st.mu.Lock()
			expired := !st.expiresAt.IsZero() && now.After(st.expiresAt)
			if !expired {
				st.expiresAt = now.Add(openAIUpstreamSessionRepinTTL)
				st.mu.Unlock()
				return st
			}
			st.mu.Unlock()
			s.openaiUpstreamSessionRepins.Delete(storeKey)
		}
	}
	fresh := &openAIUpstreamSessionRepinState{
		expiresAt: now.Add(openAIUpstreamSessionRepinTTL),
	}
	actual, loaded := s.openaiUpstreamSessionRepins.LoadOrStore(storeKey, fresh)
	if !loaded {
		s.sweepOpenAIUpstreamSessionRepins(now)
	}
	if st, ok := actual.(*openAIUpstreamSessionRepinState); ok && st != nil {
		return st
	}
	return fresh
}

func (s *OpenAIGatewayService) sweepOpenAIUpstreamSessionRepins(now time.Time) {
	if s.openaiUpstreamSessionRepinWrites.Add(1)%openAIUpstreamSessionRepinSweepInterval != 0 {
		return
	}
	s.openaiUpstreamSessionRepins.Range(func(key, value any) bool {
		st, ok := value.(*openAIUpstreamSessionRepinState)
		if !ok || st == nil {
			s.openaiUpstreamSessionRepins.Delete(key)
			return true
		}
		st.mu.Lock()
		expired := !st.expiresAt.IsZero() && now.After(st.expiresAt)
		st.mu.Unlock()
		if expired {
			s.openaiUpstreamSessionRepins.Delete(key)
		}
		return true
	})
}

func getOpenAIUpstreamSessionRepinRequestCtx(c *gin.Context) (openAIUpstreamSessionRepinRequestCtx, bool) {
	if c == nil {
		return openAIUpstreamSessionRepinRequestCtx{}, false
	}
	raw, ok := c.Get(openAIUpstreamSessionRepinContextKey)
	if !ok {
		return openAIUpstreamSessionRepinRequestCtx{}, false
	}
	reqCtx, ok := raw.(openAIUpstreamSessionRepinRequestCtx)
	return reqCtx, ok && reqCtx.storeKey != ""
}

// prepareOpenAIUpstreamSessionRepin 为 OpenAI APIKey 号池模式账号准备会话换盐逃逸：
//   - 健康会话（generation == 0）：零拷贝、零改写、直接返回原始 body。
//   - 已被标记异常/降智的会话（generation > 0）或手动携带 X-Sub2API-Repin: 1：
//     将 body 中的 prompt_cache_key 改写为同一 generation 派生的稳定 UUID，
//     并暂存 generation 供请求头构造阶段同步改写 session_id / conversation_id 并剥离旧 turn-state。
func (s *OpenAIGatewayService) prepareOpenAIUpstreamSessionRepin(
	c *gin.Context,
	account *Account,
	body []byte,
) []byte {
	if s == nil || c == nil || !accountSupportsOpenAIUpstreamSessionRepin(account) {
		if c != nil {
			c.Set(openAIUpstreamSessionRepinContextKey, openAIUpstreamSessionRepinRequestCtx{})
		}
		return body
	}

	rawSeed := explicitOpenAIRequestSessionID(c, body)
	storeKey := openAIUpstreamSessionRepinStoreKey(account.ID, getAPIKeyIDFromContext(c), rawSeed)
	if storeKey == "" {
		c.Set(openAIUpstreamSessionRepinContextKey, openAIUpstreamSessionRepinRequestCtx{})
		return body
	}

	now := time.Now()
	st := s.loadOrCreateOpenAIUpstreamSessionRepinState(storeKey, now)
	st.mu.Lock()
	if isManualOpenAIUpstreamSessionRepinRequested(c) {
		st.generation++
		st.turnsInGeneration = 0
		st.consecutiveBad = 0
		st.lastHadCacheHit = false
		st.lastRepinAt = now
		st.expiresAt = now.Add(openAIUpstreamSessionRepinTTL)
		logger.L().Warn("openai_upstream_session_repinned",
			zap.Int64("account_id", account.ID),
			zap.String("account_name", account.Name),
			zap.Int64("api_key_id", getAPIKeyIDFromContext(c)),
			zap.String("session_sha256", hashSensitiveValueForLog(rawSeed)),
			zap.Int("generation", st.generation),
			zap.String("reason", "manual_header"),
		)
	}
	generation := st.generation
	stripTurnState := generation > 0 && generation > st.lastTurnStateGeneration
	st.mu.Unlock()

	c.Set(openAIUpstreamSessionRepinContextKey, openAIUpstreamSessionRepinRequestCtx{
		accountID:      account.ID,
		storeKey:       storeKey,
		generation:     generation,
		stripTurnState: stripTurnState,
	})

	if generation <= 0 || len(body) == 0 {
		return body
	}

	rawPCK := strings.TrimSpace(gjson.GetBytes(body, "prompt_cache_key").String())
	if rawPCK == "" {
		return body
	}
	repinnedPCK := deriveRepinnedOpenAISessionID(account.ID, generation, rawPCK)
	if repinnedPCK == "" || repinnedPCK == rawPCK {
		return body
	}
	updated, err := sjson.SetBytes(body, "prompt_cache_key", repinnedPCK)
	if err != nil {
		return body
	}
	return updated
}

// applyOpenAIUpstreamSessionRepinHeaders 在构造发往上游号池的请求头时，
// 若当前会话已进入换盐代际（generation > 0），同步改写所有粘性会话头并剥离旧账号铸造的 turn-state。
func (s *OpenAIGatewayService) applyOpenAIUpstreamSessionRepinHeaders(
	c *gin.Context,
	account *Account,
	h http.Header,
) {
	if s == nil || h == nil || account == nil {
		return
	}
	reqCtx, ok := getOpenAIUpstreamSessionRepinRequestCtx(c)
	if !ok || reqCtx.accountID != account.ID || reqCtx.generation <= 0 {
		return
	}

	for _, name := range openAIUpstreamSessionRepinStickyHeaders {
		if val := strings.TrimSpace(h.Get(name)); val != "" {
			if derived := deriveRepinnedOpenAISessionID(account.ID, reqCtx.generation, val); derived != "" {
				h.Set(name, derived)
			}
		}
	}
	if reqCtx.stripTurnState {
		h.Del(openAICodexTurnStateHeader)
	}
}

// noteOpenAIUpstreamSessionRepinTurnState 在换盐后的新健康号首次返回新 turn-state 时，
// 推进 lastTurnStateGeneration，使后续轮次继续正常回带新账号的 turn-state。
func (s *OpenAIGatewayService) noteOpenAIUpstreamSessionRepinTurnState(
	c *gin.Context,
	account *Account,
	upstreamHeaders http.Header,
) {
	if s == nil || account == nil || extractOpenAICodexTurnState(upstreamHeaders) == "" {
		return
	}
	reqCtx, ok := getOpenAIUpstreamSessionRepinRequestCtx(c)
	if !ok || reqCtx.accountID != account.ID || reqCtx.generation <= 0 {
		return
	}
	raw, exists := s.openaiUpstreamSessionRepins.Load(reqCtx.storeKey)
	if !exists {
		return
	}
	st, ok := raw.(*openAIUpstreamSessionRepinState)
	if !ok || st == nil {
		return
	}
	st.mu.Lock()
	if reqCtx.generation > st.lastTurnStateGeneration {
		st.lastTurnStateGeneration = reqCtx.generation
	}
	st.mu.Unlock()
}

// observeOpenAIUpstreamSessionRepinResult 在请求完成后评估上游号池表现，
// 发现高置信度掉缓存/慢首字或连续降智特征时递增会话代际，使下一轮请求自动逃离坏号。
func (s *OpenAIGatewayService) observeOpenAIUpstreamSessionRepinResult(
	ctx context.Context,
	c *gin.Context,
	account *Account,
	result *OpenAIForwardResult,
) {
	if s == nil || account == nil || result == nil || !accountSupportsOpenAIUpstreamSessionRepin(account) {
		return
	}
	reqCtx, ok := getOpenAIUpstreamSessionRepinRequestCtx(c)
	if !ok || reqCtx.accountID != account.ID {
		return
	}

	now := time.Now()
	st := s.loadOrCreateOpenAIUpstreamSessionRepinState(reqCtx.storeKey, now)

	inputTokens := result.Usage.InputTokens
	cacheReadTokens := result.Usage.CacheReadInputTokens
	outputTokens := result.Usage.OutputTokens
	firstTokenMs := 0
	if result.FirstTokenMs != nil {
		firstTokenMs = *result.FirstTokenMs
	}
	durationMs := result.Duration.Milliseconds()
	durationSec := result.Duration.Seconds()
	effectiveTPS := 0.0
	if durationSec > 0 && outputTokens > 0 {
		effectiveTPS = float64(outputTokens) / durationSec
	}

	bigCtxCacheDrop := inputTokens >= openAIUpstreamSessionRepinBigCtxMin && cacheReadTokens == 0
	slowTTFB := firstTokenMs >= openAIUpstreamSessionRepinSlowTTFBMs
	severeSlowLowOutput := firstTokenMs >= openAIUpstreamSessionRepinSevereTTFBMs &&
		(outputTokens <= openAIUpstreamSessionRepinLowOutputMax || (outputTokens > 0 && effectiveTPS < openAIUpstreamSessionRepinLowTPSMax))

	st.mu.Lock()
	defer st.mu.Unlock()
	st.expiresAt = now.Add(openAIUpstreamSessionRepinTTL)

	// 仅在当前代际已完成过至少 1 轮（或此前已命中过缓存）后，才把大上下文 0 缓存视作异常掉缓存；
	// 避免新会话首轮或换盐后的首轮缓存预热误触发。
	if st.generation != reqCtx.generation {
		return
	}
	warmExpected := st.turnsInGeneration > 0 || st.lastHadCacheHit
	st.turnsInGeneration++

	reason := ""
	switch {
	case bigCtxCacheDrop && slowTTFB && warmExpected:
		// 典型降智/切冷号特征（如 195K 输入 0 缓存 + 33s 首字）：单次即触发逃逸。
		reason = "big_context_cache_drop_and_slow_ttfb"
	case severeSlowLowOutput:
		st.consecutiveBad++
		if st.consecutiveBad >= openAIUpstreamSessionRepinStreakTrigger {
			reason = "consecutive_slow_low_output"
		}
	case bigCtxCacheDrop && warmExpected:
		st.consecutiveBad++
		if st.consecutiveBad >= openAIUpstreamSessionRepinStreakTrigger {
			reason = "consecutive_big_context_cache_drop"
		}
	default:
		st.consecutiveBad = 0
		if cacheReadTokens > 0 {
			st.lastHadCacheHit = true
		}
		return
	}

	if reason == "" {
		return
	}
	if !st.lastRepinAt.IsZero() && now.Sub(st.lastRepinAt) < openAIUpstreamSessionRepinCooldown {
		return
	}

	st.generation++
	st.turnsInGeneration = 0
	st.consecutiveBad = 0
	st.lastHadCacheHit = false
	st.lastRepinAt = now

	logger.FromContext(ctx).Warn("openai_upstream_session_repinned",
		zap.String("component", "service.openai_gateway"),
		zap.Int64("account_id", account.ID),
		zap.String("account_name", account.Name),
		zap.Int64("api_key_id", getAPIKeyIDFromContext(c)),
		zap.Int("generation", st.generation),
		zap.String("reason", reason),
		zap.Int("input_tokens", inputTokens),
		zap.Int("cache_read_tokens", cacheReadTokens),
		zap.Int("output_tokens", outputTokens),
		zap.Int("first_token_ms", firstTokenMs),
		zap.Int64("duration_ms", durationMs),
	)
}

// observeOpenAIUpstreamSessionRepinError 在上游号池返回 502/503/524/429 时记录失败，
// 遇到明确的路由不可用错误（serverless_unavailable）或连续错误时自动换盐。
func (s *OpenAIGatewayService) observeOpenAIUpstreamSessionRepinError(
	ctx context.Context,
	c *gin.Context,
	account *Account,
	statusCode int,
	respBody []byte,
) {
	if s == nil || account == nil || !accountSupportsOpenAIUpstreamSessionRepin(account) {
		return
	}
	if statusCode != http.StatusBadGateway &&
		statusCode != http.StatusServiceUnavailable &&
		statusCode != http.StatusTooManyRequests &&
		statusCode != 524 {
		return
	}
	reqCtx, ok := getOpenAIUpstreamSessionRepinRequestCtx(c)
	if !ok || reqCtx.accountID != account.ID {
		return
	}

	now := time.Now()
	st := s.loadOrCreateOpenAIUpstreamSessionRepinState(reqCtx.storeKey, now)
	st.mu.Lock()
	defer st.mu.Unlock()
	st.expiresAt = now.Add(openAIUpstreamSessionRepinTTL)

	immediate := statusCode == http.StatusServiceUnavailable && bytes.Contains(respBody, []byte("serverless_unavailable"))
	st.consecutiveBad++
	if !immediate && st.consecutiveBad < openAIUpstreamSessionRepinStreakTrigger {
		return
	}
	if !st.lastRepinAt.IsZero() && now.Sub(st.lastRepinAt) < openAIUpstreamSessionRepinCooldown {
		return
	}

	st.generation++
	st.turnsInGeneration = 0
	st.consecutiveBad = 0
	st.lastHadCacheHit = false
	st.lastRepinAt = now

	reason := fmt.Sprintf("upstream_http_%d", statusCode)
	if immediate {
		reason = "upstream_503_serverless_unavailable"
	}
	logger.FromContext(ctx).Warn("openai_upstream_session_repinned",
		zap.String("component", "service.openai_gateway"),
		zap.Int64("account_id", account.ID),
		zap.String("account_name", account.Name),
		zap.Int64("api_key_id", getAPIKeyIDFromContext(c)),
		zap.Int("generation", st.generation),
		zap.String("reason", reason),
		zap.Int("status_code", statusCode),
	)
}
