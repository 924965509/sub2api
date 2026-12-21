package service

import (
	"context"
	"fmt"
	"math"
	"net/url"
	"sort"
	"strings"
	"time"
)

// ChannelCacheStatsGroupBy defines aggregation granularity for channel cache analytics.
type ChannelCacheStatsGroupBy string

const (
	ChannelCacheGroupByAccount ChannelCacheStatsGroupBy = "account"
	ChannelCacheGroupByChannel ChannelCacheStatsGroupBy = "channel"
	ChannelCacheGroupByModel   ChannelCacheStatsGroupBy = "model"
)

// ChannelCacheStatsFilter specifies query filters for channel/account cache analytics.
type ChannelCacheStatsFilter struct {
	StartTime time.Time
	EndTime   time.Time
	GroupBy   ChannelCacheStatsGroupBy
	GroupID   int64
	AccountID int64
	Platform  string
	Model     string
}

// ChannelCacheRawRow is a database aggregation row at (account, [model]) granularity.
type ChannelCacheRawRow struct {
	AccountID               int64
	AccountName             string
	Platform                string
	AccountType             string
	AccountRateMultiplier   float64
	BaseURL                 string
	ChannelID               *int64
	ChannelName             string
	Model                   string
	Requests                int64
	InputTokens             int64
	OutputTokens            int64
	CacheReadTokens         int64
	CacheCreationTokens     int64
	CacheCreation5mTokens   int64
	CacheCreation1hTokens   int64
	CacheCreation30mTokens  int64
	CacheCreation12hTokens  int64
	InputCost               float64
	OutputCost              float64
	CacheReadCost           float64
	CacheCreationCost       float64
	TotalCost               float64
	ActualCost              float64
	AccountCost             float64
	TransferRatio           float64
	TransferTarget          string
	TransferModels          string
}

// ChannelCacheStatsItem represents one aggregated row returned to the admin UI.
type ChannelCacheStatsItem struct {
	Key                              string  `json:"key"`
	GroupBy                          string  `json:"group_by"`
	AccountID                        int64   `json:"account_id,omitempty"`
	AccountName                      string  `json:"account_name,omitempty"`
	AccountCount                     int     `json:"account_count"`
	ChannelID                        *int64  `json:"channel_id,omitempty"`
	ChannelName                      string  `json:"channel_name"`
	ChannelHost                      string  `json:"channel_host"`
	Platform                         string  `json:"platform"`
	AccountType                      string  `json:"account_type,omitempty"`
	Model                            string  `json:"model,omitempty"`
	Requests                         int64   `json:"requests"`
	InputTokens                      int64   `json:"input_tokens"`
	OutputTokens                     int64   `json:"output_tokens"`
	CacheReadTokens                  int64   `json:"cache_read_tokens"`
	CacheCreationTokens              int64   `json:"cache_creation_tokens"`
	CacheCreation5mTokens            int64   `json:"cache_creation_5m_tokens"`
	CacheCreation1hTokens            int64   `json:"cache_creation_1h_tokens"`
	CacheCreation30mTokens           int64   `json:"cache_creation_30m_tokens"`
	CacheCreation12hTokens           int64   `json:"cache_creation_12h_tokens"`
	PromptTokens                     int64   `json:"prompt_tokens"`
	TotalTokens                      int64   `json:"total_tokens"`
	BilledCacheHitRate               float64 `json:"billed_cache_hit_rate"`
	CacheWriteRatio                  float64 `json:"cache_write_ratio"`
	TransferRatio                    float64 `json:"transfer_ratio"`
	TransferTarget                   string  `json:"transfer_target,omitempty"`
	TransferModels                   string  `json:"transfer_models,omitempty"`
	EstimatedUpstreamCacheReadTokens int64   `json:"estimated_upstream_cache_read_tokens"`
	EstimatedUpstreamCacheHitRate    float64 `json:"estimated_upstream_cache_hit_rate"`
	EstimatedTransferredTokens       int64   `json:"estimated_transferred_tokens"`
	EstimatedTransferCostDelta       float64 `json:"estimated_transfer_cost_delta"`
	EstimatedPreTransferTotalCost    float64 `json:"estimated_pre_transfer_total_cost"`
	EstimatedCacheSavings            float64 `json:"estimated_cache_savings"`
	InputCost                        float64 `json:"input_cost"`
	OutputCost                       float64 `json:"output_cost"`
	CacheReadCost                    float64 `json:"cache_read_cost"`
	CacheCreationCost                float64 `json:"cache_creation_cost"`
	TotalCost                        float64 `json:"total_cost"`
	ActualCost                       float64 `json:"actual_cost"`
	AccountCost                      float64 `json:"account_cost"`
	GrossProfit                      float64 `json:"gross_profit"`
	GrossMargin                      float64 `json:"gross_margin"`
	AccountRateMultiplier            float64 `json:"account_rate_multiplier"`
	EffectiveGroupMultiplier         float64 `json:"effective_group_multiplier"`
	EffectiveAccountMultiplier       float64 `json:"effective_account_multiplier"`
}

// ChannelCacheStatsSummary summarizes totals across all returned rows.
type ChannelCacheStatsSummary struct {
	TotalItems                       int     `json:"total_items"`
	TotalRequests                    int64   `json:"total_requests"`
	InputTokens                      int64   `json:"input_tokens"`
	OutputTokens                     int64   `json:"output_tokens"`
	CacheReadTokens                  int64   `json:"cache_read_tokens"`
	CacheCreationTokens              int64   `json:"cache_creation_tokens"`
	PromptTokens                     int64   `json:"prompt_tokens"`
	TotalTokens                      int64   `json:"total_tokens"`
	BilledCacheHitRate               float64 `json:"billed_cache_hit_rate"`
	CacheWriteRatio                  float64 `json:"cache_write_ratio"`
	EstimatedUpstreamCacheReadTokens int64   `json:"estimated_upstream_cache_read_tokens"`
	EstimatedUpstreamCacheHitRate    float64 `json:"estimated_upstream_cache_hit_rate"`
	EstimatedTransferredTokens       int64   `json:"estimated_transferred_tokens"`
	EstimatedTransferCostDelta       float64 `json:"estimated_transfer_cost_delta"`
	EstimatedPreTransferTotalCost    float64 `json:"estimated_pre_transfer_total_cost"`
	EstimatedCacheSavings            float64 `json:"estimated_cache_savings"`
	TotalCost                        float64 `json:"total_cost"`
	ActualCost                       float64 `json:"actual_cost"`
	AccountCost                      float64 `json:"account_cost"`
	GrossProfit                      float64 `json:"gross_profit"`
	GrossMargin                      float64 `json:"gross_margin"`
	EffectiveGroupMultiplier         float64 `json:"effective_group_multiplier"`
	EffectiveAccountMultiplier       float64 `json:"effective_account_multiplier"`
}

// ChannelCacheStatsResponse is the API payload for GET /api/v1/admin/usage/channel-cache-stats.
type ChannelCacheStatsResponse struct {
	GroupBy   string                   `json:"group_by"`
	StartTime string                   `json:"start_time"`
	EndTime   string                   `json:"end_time"`
	Summary   ChannelCacheStatsSummary `json:"summary"`
	Items     []ChannelCacheStatsItem  `json:"items"`
}

// ChannelCacheStatsRepository is an optional repository capability for channel cache aggregation.
type ChannelCacheStatsRepository interface {
	QueryChannelCacheRawRows(ctx context.Context, filter ChannelCacheStatsFilter) ([]ChannelCacheRawRow, error)
}

// NormalizeChannelCacheGroupBy normalizes and validates the group_by query parameter.
func NormalizeChannelCacheGroupBy(raw string) ChannelCacheStatsGroupBy {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "channel":
		return ChannelCacheGroupByChannel
	case "model":
		return ChannelCacheGroupByModel
	default:
		return ChannelCacheGroupByAccount
	}
}

// ExtractChannelHost extracts a normalized host/origin identifier from an account's base_url.
func ExtractChannelHost(baseURL, platform, accountType string) string {
	trimmed := strings.TrimSpace(baseURL)
	if trimmed != "" {
		if parsed, err := url.Parse(trimmed); err == nil && parsed.Host != "" {
			return strings.ToLower(parsed.Host)
		}
		if parsed, err := url.Parse("https://" + trimmed); err == nil && parsed.Host != "" {
			return strings.ToLower(parsed.Host)
		}
	}
	p := strings.TrimSpace(platform)
	t := strings.TrimSpace(accountType)
	if p != "" && t != "" {
		return p + ":" + t
	}
	if p != "" {
		return p
	}
	return "direct"
}

func safeDiv(num, den float64) float64 {
	if den <= 0 || math.IsNaN(den) || math.IsInf(den, 0) {
		return 0
	}
	v := num / den
	if math.IsNaN(v) || math.IsInf(v, 0) {
		return 0
	}
	return v
}

func clampRatioPercent(ratio float64) float64 {
	if math.IsNaN(ratio) || math.IsInf(ratio, 0) || ratio < 0 {
		return 0
	}
	if ratio > 100 {
		return 100
	}
	return ratio
}

func matchesTransferModelPattern(model, patterns string) bool {
	trimmedPatterns := strings.TrimSpace(patterns)
	if trimmedPatterns == "" {
		return true
	}
	m := strings.ToLower(strings.TrimSpace(model))
	if m == "" {
		return true
	}
	for _, token := range strings.FieldsFunc(trimmedPatterns, func(r rune) bool {
		return r == ',' || r == '\n' || r == ';' || r == ' '
	}) {
		pat := strings.ToLower(strings.TrimSpace(token))
		if pat == "" {
			continue
		}
		if pat == "*" || pat == m {
			return true
		}
		if strings.HasSuffix(pat, "*") {
			prefix := strings.TrimSuffix(pat, "*")
			if strings.HasPrefix(m, prefix) {
				return true
			}
		}
	}
	return false
}

// ComputeChannelCacheItem computes billed and estimated pre-transfer cache metrics from a raw DB row.
func ComputeChannelCacheItem(row ChannelCacheRawRow, groupBy ChannelCacheStatsGroupBy) ChannelCacheStatsItem {
	promptTokens := row.InputTokens + row.CacheReadTokens + row.CacheCreationTokens
	totalTokens := promptTokens + row.OutputTokens
	billedHitRate := safeDiv(float64(row.CacheReadTokens), float64(promptTokens))
	writeRatio := safeDiv(float64(row.CacheCreationTokens), float64(promptTokens))

	ratio := clampRatioPercent(row.TransferRatio)
	target := strings.ToLower(strings.TrimSpace(row.TransferTarget))
	if target != "cache_creation" {
		target = "input"
	}

	effectiveTransfer := ratio > 0 && ratio < 100
	if effectiveTransfer && groupBy == ChannelCacheGroupByModel && !matchesTransferModelPattern(row.Model, row.TransferModels) {
		effectiveTransfer = false
	}

	estUpstreamRead := row.CacheReadTokens
	var estTransferred int64
	if effectiveTransfer && row.CacheReadTokens > 0 {
		orig := int64(math.Round(float64(row.CacheReadTokens) / (1.0 - ratio/100.0)))
		if orig > promptTokens {
			orig = promptTokens
		}
		if orig < row.CacheReadTokens {
			orig = row.CacheReadTokens
		}
		estUpstreamRead = orig
		estTransferred = orig - row.CacheReadTokens
	}
	estUpstreamHitRate := safeDiv(float64(estUpstreamRead), float64(promptTokens))

	// Unit prices inferred from aggregated cost/tokens on this row.
	inputUnit := safeDiv(row.InputCost, float64(row.InputTokens))
	cacheReadUnit := safeDiv(row.CacheReadCost, float64(row.CacheReadTokens))
	cacheCreateUnit := safeDiv(row.CacheCreationCost, float64(row.CacheCreationTokens))

	var estTransferDelta float64
	if estTransferred > 0 {
		if target == "cache_creation" {
			targetUnit := cacheCreateUnit
			if targetUnit <= 0 {
				targetUnit = inputUnit * 1.25
			}
			if targetUnit > cacheReadUnit {
				estTransferDelta = float64(estTransferred) * (targetUnit - cacheReadUnit)
			}
		} else {
			if inputUnit > cacheReadUnit {
				estTransferDelta = float64(estTransferred) * (inputUnit - cacheReadUnit)
			}
		}
		if estTransferDelta > row.TotalCost {
			estTransferDelta = row.TotalCost
		}
	}

	estPreTransferTotalCost := row.TotalCost - estTransferDelta
	if estPreTransferTotalCost < 0 {
		estPreTransferTotalCost = 0
	}

	var estCacheSavings float64
	if row.CacheReadTokens > 0 && inputUnit > cacheReadUnit {
		estCacheSavings = float64(row.CacheReadTokens) * (inputUnit - cacheReadUnit)
	}

	grossProfit := row.ActualCost - row.AccountCost
	grossMargin := safeDiv(grossProfit, row.ActualCost)

	channelHost := ExtractChannelHost(row.BaseURL, row.Platform, row.AccountType)
	channelName := strings.TrimSpace(row.ChannelName)
	if channelName == "" {
		channelName = channelHost
	}

	key := fmt.Sprintf("account:%d", row.AccountID)
	if groupBy == ChannelCacheGroupByModel {
		key = fmt.Sprintf("account:%d:model:%s", row.AccountID, row.Model)
	}

	return ChannelCacheStatsItem{
		Key:                              key,
		GroupBy:                          string(groupBy),
		AccountID:                        row.AccountID,
		AccountName:                      row.AccountName,
		AccountCount:                     1,
		ChannelID:                        row.ChannelID,
		ChannelName:                      channelName,
		ChannelHost:                      channelHost,
		Platform:                         row.Platform,
		AccountType:                      row.AccountType,
		Model:                            row.Model,
		Requests:                         row.Requests,
		InputTokens:                      row.InputTokens,
		OutputTokens:                     row.OutputTokens,
		CacheReadTokens:                  row.CacheReadTokens,
		CacheCreationTokens:              row.CacheCreationTokens,
		CacheCreation5mTokens:            row.CacheCreation5mTokens,
		CacheCreation1hTokens:            row.CacheCreation1hTokens,
		CacheCreation30mTokens:           row.CacheCreation30mTokens,
		CacheCreation12hTokens:           row.CacheCreation12hTokens,
		PromptTokens:                     promptTokens,
		TotalTokens:                      totalTokens,
		BilledCacheHitRate:               billedHitRate,
		CacheWriteRatio:                  writeRatio,
		TransferRatio:                    ratio,
		TransferTarget:                   target,
		TransferModels:                   strings.TrimSpace(row.TransferModels),
		EstimatedUpstreamCacheReadTokens: estUpstreamRead,
		EstimatedUpstreamCacheHitRate:    estUpstreamHitRate,
		EstimatedTransferredTokens:       estTransferred,
		EstimatedTransferCostDelta:       estTransferDelta,
		EstimatedPreTransferTotalCost:    estPreTransferTotalCost,
		EstimatedCacheSavings:            estCacheSavings,
		InputCost:                        row.InputCost,
		OutputCost:                       row.OutputCost,
		CacheReadCost:                    row.CacheReadCost,
		CacheCreationCost:                row.CacheCreationCost,
		TotalCost:                        row.TotalCost,
		ActualCost:                       row.ActualCost,
		AccountCost:                      row.AccountCost,
		GrossProfit:                      grossProfit,
		GrossMargin:                      grossMargin,
		AccountRateMultiplier:            row.AccountRateMultiplier,
		EffectiveGroupMultiplier:         safeDiv(row.ActualCost, row.TotalCost),
		EffectiveAccountMultiplier:       safeDiv(row.AccountCost, row.TotalCost),
	}
}

// AggregateChannelCacheStats transforms raw per-account (or per-account-model) rows into the requested grouping and summary.
func AggregateChannelCacheStats(rows []ChannelCacheRawRow, filter ChannelCacheStatsFilter) *ChannelCacheStatsResponse {
	groupBy := NormalizeChannelCacheGroupBy(string(filter.GroupBy))

	var items []ChannelCacheStatsItem
	if groupBy == ChannelCacheGroupByChannel {
		type accBucket struct {
			item          ChannelCacheStatsItem
			accountIDs    map[int64]struct{}
			weightedRatio float64
			ratioWeight   float64
			targets       map[string]struct{}
		}
		buckets := make(map[string]*accBucket)
		for _, row := range rows {
			// Compute per-account first so mixed transfer ratios across accounts under the same host stay mathematically accurate.
			computed := ComputeChannelCacheItem(row, ChannelCacheGroupByAccount)
			bucketKey := computed.Platform + "|" + computed.ChannelHost
			if computed.ChannelID != nil && *computed.ChannelID > 0 {
				bucketKey = fmt.Sprintf("ch:%d|%s", *computed.ChannelID, computed.Platform)
			}
			b, ok := buckets[bucketKey]
			if !ok {
				b = &accBucket{
					item: ChannelCacheStatsItem{
						Key:         "channel:" + bucketKey,
						GroupBy:     string(ChannelCacheGroupByChannel),
						ChannelID:   computed.ChannelID,
						ChannelName: computed.ChannelName,
						ChannelHost: computed.ChannelHost,
						Platform:    computed.Platform,
					},
					accountIDs: make(map[int64]struct{}),
					targets:    make(map[string]struct{}),
				}
				buckets[bucketKey] = b
			}
			b.accountIDs[computed.AccountID] = struct{}{}
			if computed.TransferRatio > 0 {
				b.weightedRatio += computed.TransferRatio * float64(computed.PromptTokens)
				b.ratioWeight += float64(computed.PromptTokens)
				b.targets[computed.TransferTarget] = struct{}{}
			}
			it := &b.item
			it.Requests += computed.Requests
			it.InputTokens += computed.InputTokens
			it.OutputTokens += computed.OutputTokens
			it.CacheReadTokens += computed.CacheReadTokens
			it.CacheCreationTokens += computed.CacheCreationTokens
			it.CacheCreation5mTokens += computed.CacheCreation5mTokens
			it.CacheCreation1hTokens += computed.CacheCreation1hTokens
			it.CacheCreation30mTokens += computed.CacheCreation30mTokens
			it.CacheCreation12hTokens += computed.CacheCreation12hTokens
			it.PromptTokens += computed.PromptTokens
			it.TotalTokens += computed.TotalTokens
			it.EstimatedUpstreamCacheReadTokens += computed.EstimatedUpstreamCacheReadTokens
			it.EstimatedTransferredTokens += computed.EstimatedTransferredTokens
			it.EstimatedTransferCostDelta += computed.EstimatedTransferCostDelta
			it.EstimatedPreTransferTotalCost += computed.EstimatedPreTransferTotalCost
			it.EstimatedCacheSavings += computed.EstimatedCacheSavings
			it.InputCost += computed.InputCost
			it.OutputCost += computed.OutputCost
			it.CacheReadCost += computed.CacheReadCost
			it.CacheCreationCost += computed.CacheCreationCost
			it.TotalCost += computed.TotalCost
			it.ActualCost += computed.ActualCost
			it.AccountCost += computed.AccountCost
		}

		items = make([]ChannelCacheStatsItem, 0, len(buckets))
		for _, b := range buckets {
			it := b.item
			it.AccountCount = len(b.accountIDs)
			it.BilledCacheHitRate = safeDiv(float64(it.CacheReadTokens), float64(it.PromptTokens))
			it.CacheWriteRatio = safeDiv(float64(it.CacheCreationTokens), float64(it.PromptTokens))
			it.EstimatedUpstreamCacheHitRate = safeDiv(float64(it.EstimatedUpstreamCacheReadTokens), float64(it.PromptTokens))
			it.GrossProfit = it.ActualCost - it.AccountCost
			it.GrossMargin = safeDiv(it.GrossProfit, it.ActualCost)
			it.EffectiveGroupMultiplier = safeDiv(it.ActualCost, it.TotalCost)
			it.EffectiveAccountMultiplier = safeDiv(it.AccountCost, it.TotalCost)
			it.AccountRateMultiplier = it.EffectiveAccountMultiplier
			if b.ratioWeight > 0 {
				it.TransferRatio = b.weightedRatio / b.ratioWeight
			}
			if len(b.targets) == 1 {
				for tgt := range b.targets {
					it.TransferTarget = tgt
				}
			} else if len(b.targets) > 1 {
				it.TransferTarget = "mixed"
			}
			items = append(items, it)
		}
	} else {
		items = make([]ChannelCacheStatsItem, 0, len(rows))
		for _, row := range rows {
			items = append(items, ComputeChannelCacheItem(row, groupBy))
		}
	}

	sort.Slice(items, func(i, j int) bool {
		if items[i].ActualCost != items[j].ActualCost {
			return items[i].ActualCost > items[j].ActualCost
		}
		if items[i].PromptTokens != items[j].PromptTokens {
			return items[i].PromptTokens > items[j].PromptTokens
		}
		return items[i].Key < items[j].Key
	})

	summary := ChannelCacheStatsSummary{
		TotalItems: len(items),
	}
	for _, it := range items {
		summary.TotalRequests += it.Requests
		summary.InputTokens += it.InputTokens
		summary.OutputTokens += it.OutputTokens
		summary.CacheReadTokens += it.CacheReadTokens
		summary.CacheCreationTokens += it.CacheCreationTokens
		summary.PromptTokens += it.PromptTokens
		summary.TotalTokens += it.TotalTokens
		summary.EstimatedUpstreamCacheReadTokens += it.EstimatedUpstreamCacheReadTokens
		summary.EstimatedTransferredTokens += it.EstimatedTransferredTokens
		summary.EstimatedTransferCostDelta += it.EstimatedTransferCostDelta
		summary.EstimatedPreTransferTotalCost += it.EstimatedPreTransferTotalCost
		summary.EstimatedCacheSavings += it.EstimatedCacheSavings
		summary.TotalCost += it.TotalCost
		summary.ActualCost += it.ActualCost
		summary.AccountCost += it.AccountCost
	}
	summary.BilledCacheHitRate = safeDiv(float64(summary.CacheReadTokens), float64(summary.PromptTokens))
	summary.CacheWriteRatio = safeDiv(float64(summary.CacheCreationTokens), float64(summary.PromptTokens))
	summary.EstimatedUpstreamCacheHitRate = safeDiv(float64(summary.EstimatedUpstreamCacheReadTokens), float64(summary.PromptTokens))
	summary.GrossProfit = summary.ActualCost - summary.AccountCost
	summary.GrossMargin = safeDiv(summary.GrossProfit, summary.ActualCost)
	summary.EffectiveGroupMultiplier = safeDiv(summary.ActualCost, summary.TotalCost)
	summary.EffectiveAccountMultiplier = safeDiv(summary.AccountCost, summary.TotalCost)

	return &ChannelCacheStatsResponse{
		GroupBy:   string(groupBy),
		StartTime: filter.StartTime.UTC().Format(time.RFC3339),
		EndTime:   filter.EndTime.UTC().Format(time.RFC3339),
		Summary:   summary,
		Items:     items,
	}
}

// GetChannelCacheStats queries usage_logs and computes channel/account cache hit rates, transfer impact, and gross margin.
func (s *UsageService) GetChannelCacheStats(ctx context.Context, filter ChannelCacheStatsFilter) (*ChannelCacheStatsResponse, error) {
	querier, ok := s.usageRepo.(ChannelCacheStatsRepository)
	if !ok {
		return nil, fmt.Errorf("usage repository does not implement channel cache stats query")
	}
	rows, err := querier.QueryChannelCacheRawRows(ctx, filter)
	if err != nil {
		return nil, fmt.Errorf("query channel cache stats: %w", err)
	}
	return AggregateChannelCacheStats(rows, filter), nil
}
