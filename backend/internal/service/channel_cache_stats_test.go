//go:build unit

package service

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestComputeChannelCacheItem_WithInputTransferRestoresUpstreamHitRateAndDelta(t *testing.T) {
	// Scenario: upstream had 1,000,000 cache_read and 100,000 input (prompt=1,100,000, upstream hit=90.909%).
	// With 20% transfer to input: billed cache_read=800,000, billed input=300,000 (billed hit=72.727%).
	// Unit prices: input = $10/M ($1e-5/tok), cache_read = $1/M ($1e-6/tok).
	// Billed costs: input_cost = $3.00, cache_read_cost = $0.80, output_cost = $1.20 -> total_cost = $5.00.
	// Group multiplier 1.5x -> actual_cost = $7.50. Account cost = $3.00 (0.6x).
	row := ChannelCacheRawRow{
		AccountID:             2272,
		AccountName:           "zcode-6.3a",
		Platform:              "openai",
		AccountType:           "apikey",
		AccountRateMultiplier: 0.6,
		BaseURL:               "https://z-code.eu.cc",
		Requests:              100,
		InputTokens:           300_000,
		OutputTokens:          50_000,
		CacheReadTokens:       800_000,
		InputCost:             3.0,
		OutputCost:            1.2,
		CacheReadCost:         0.8,
		TotalCost:             5.0,
		ActualCost:            7.5,
		AccountCost:           3.0,
		TransferRatio:         20,
		TransferTarget:        "input",
	}

	item := ComputeChannelCacheItem(row, ChannelCacheGroupByAccount)

	require.Equal(t, int64(1_100_000), item.PromptTokens)
	require.Equal(t, int64(1_150_000), item.TotalTokens)
	require.Equal(t, "z-code.eu.cc", item.ChannelHost)
	require.InDelta(t, 800_000.0/1_100_000.0, item.BilledCacheHitRate, 1e-6)
	require.Equal(t, int64(1_000_000), item.EstimatedUpstreamCacheReadTokens)
	require.Equal(t, int64(200_000), item.EstimatedTransferredTokens)
	require.InDelta(t, 1_000_000.0/1_100_000.0, item.EstimatedUpstreamCacheHitRate, 1e-6)
	// Transferred 200,000 tokens * ($1e-5 - $1e-6) = $1.80
	require.InDelta(t, 1.80, item.EstimatedTransferCostDelta, 1e-6)
	require.InDelta(t, 3.20, item.EstimatedPreTransferTotalCost, 1e-6)
	// Savings on billed cache_read: 800,000 * ($1e-5 - $1e-6) = $7.20
	require.InDelta(t, 7.20, item.EstimatedCacheSavings, 1e-6)
	require.InDelta(t, 4.50, item.GrossProfit, 1e-6)
	require.InDelta(t, 0.60, item.GrossMargin, 1e-6)
	require.InDelta(t, 1.50, item.EffectiveGroupMultiplier, 1e-6)
	require.InDelta(t, 0.60, item.EffectiveAccountMultiplier, 1e-6)
}

func TestAggregateChannelCacheStats_MergesAccountsByChannelHostPreservingMixedTransferRatios(t *testing.T) {
	rows := []ChannelCacheRawRow{
		{
			AccountID:             2272,
			AccountName:           "zcode-6.3a",
			Platform:              "openai",
			AccountType:           "apikey",
			BaseURL:               "https://z-code.eu.cc",
			Requests:              10,
			InputTokens:           200_000,
			CacheReadTokens:       800_000,
			InputCost:             2.0,
			CacheReadCost:         0.8,
			TotalCost:             2.8,
			ActualCost:            4.2,
			AccountCost:           2.8,
			TransferRatio:         20,
			TransferTarget:        "input",
		},
		{
			AccountID:             2239,
			AccountName:           "https://z-code.eu.cc",
			Platform:              "openai",
			AccountType:           "apikey",
			BaseURL:               "https://z-code.eu.cc/v1",
			Requests:              20,
			InputTokens:           500_000,
			CacheReadTokens:       500_000,
			InputCost:             5.0,
			CacheReadCost:         0.5,
			TotalCost:             5.5,
			ActualCost:            8.25,
			AccountCost:           5.5,
			TransferRatio:         0,
			TransferTarget:        "input",
		},
	}

	now := time.Date(2026, 12, 21, 8, 0, 0, 0, time.UTC)
	resp := AggregateChannelCacheStats(rows, ChannelCacheStatsFilter{
		StartTime: now.Add(-24 * time.Hour),
		EndTime:   now,
		GroupBy:   ChannelCacheGroupByChannel,
	})

	require.Equal(t, "channel", resp.GroupBy)
	require.Len(t, resp.Items, 1)
	ch := resp.Items[0]
	require.Equal(t, "z-code.eu.cc", ch.ChannelHost)
	require.Equal(t, 2, ch.AccountCount)
	require.Equal(t, int64(30), ch.Requests)
	require.Equal(t, int64(2_000_000), ch.PromptTokens)
	require.Equal(t, int64(1_300_000), ch.CacheReadTokens)
	// Account 2272 upstream read = 1,000,000; account 2239 upstream read = 500,000 -> total 1,500,000
	require.Equal(t, int64(1_500_000), ch.EstimatedUpstreamCacheReadTokens)
	require.Equal(t, int64(200_000), ch.EstimatedTransferredTokens)
	require.InDelta(t, 0.75, ch.EstimatedUpstreamCacheHitRate, 1e-6)
	require.InDelta(t, 12.45, resp.Summary.ActualCost, 1e-6)
	require.InDelta(t, 8.30, resp.Summary.AccountCost, 1e-6)
	require.InDelta(t, 4.15, resp.Summary.GrossProfit, 1e-6)
}

func TestComputeChannelCacheItem_ModelScopeAndZeroGuards(t *testing.T) {
	row := ChannelCacheRawRow{
		AccountID:       1,
		AccountName:     "acc",
		Platform:        "anthropic",
		Model:           "claude-sonnet-5",
		Requests:        1,
		InputTokens:     1000,
		CacheReadTokens: 4000,
		TransferRatio:   25,
		TransferTarget:  "input",
		TransferModels:  "claude-opus-*",
	}
	item := ComputeChannelCacheItem(row, ChannelCacheGroupByModel)
	// Model does not match claude-opus-*, so no transfer reversal should be applied.
	require.Equal(t, int64(4000), item.EstimatedUpstreamCacheReadTokens)
	require.Equal(t, int64(0), item.EstimatedTransferredTokens)

	empty := ComputeChannelCacheItem(ChannelCacheRawRow{AccountID: 2, TransferRatio: 100}, ChannelCacheGroupByAccount)
	require.Equal(t, 0.0, empty.BilledCacheHitRate)
	require.Equal(t, 0.0, empty.EstimatedUpstreamCacheHitRate)
	require.Equal(t, 0.0, empty.GrossMargin)
}
