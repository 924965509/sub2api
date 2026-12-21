package repository

import (
	"context"
	"database/sql"
	"fmt"
	"strconv"
	"strings"

	"github.com/Wei-Shaw/sub2api/internal/service"
)

// QueryChannelCacheRawRows aggregates usage_logs token/cost totals per account (or per account+model)
// alongside account channel metadata and cache transfer settings.
func (r *usageLogRepository) QueryChannelCacheRawRows(
	ctx context.Context,
	filter service.ChannelCacheStatsFilter,
) ([]service.ChannelCacheRawRow, error) {
	groupBy := service.NormalizeChannelCacheGroupBy(string(filter.GroupBy))
	includeModel := groupBy == service.ChannelCacheGroupByModel

	conditions := []string{
		"ul.created_at >= $1",
		"ul.created_at < $2",
		usageLogSuccessFilterUL,
	}
	args := []any{filter.StartTime, filter.EndTime}
	argIdx := 3

	if filter.GroupID > 0 {
		conditions = append(conditions, fmt.Sprintf("ul.group_id = $%d", argIdx))
		args = append(args, filter.GroupID)
		argIdx++
	}
	if filter.AccountID > 0 {
		conditions = append(conditions, fmt.Sprintf("ul.account_id = $%d", argIdx))
		args = append(args, filter.AccountID)
		argIdx++
	}
	if platform := strings.TrimSpace(filter.Platform); platform != "" {
		conditions = append(conditions, fmt.Sprintf("a.platform = $%d", argIdx))
		args = append(args, platform)
		argIdx++
	}
	if model := strings.TrimSpace(filter.Model); model != "" {
		conditions = append(conditions, fmt.Sprintf("ul.model = $%d", argIdx))
		args = append(args, model)
		argIdx++
	}

	modelSelect := "''::text AS model"
	modelGroupBy := ""
	if includeModel {
		modelSelect = "ul.model"
		modelGroupBy = ", ul.model"
	}

	query := fmt.Sprintf(`
		SELECT
			ul.account_id,
			COALESCE(a.name, '') AS account_name,
			COALESCE(a.platform, '') AS platform,
			COALESCE(a.type, '') AS account_type,
			COALESCE(a.rate_multiplier, 1.0)::double precision AS account_rate_multiplier,
			COALESCE(a.credentials->>'base_url', '') AS base_url,
			ul.channel_id,
			COALESCE(ch.name, '') AS channel_name,
			%s,
			COUNT(*) AS requests,
			COALESCE(SUM(ul.input_tokens), 0) AS input_tokens,
			COALESCE(SUM(ul.output_tokens), 0) AS output_tokens,
			COALESCE(SUM(ul.cache_read_tokens), 0) AS cache_read_tokens,
			COALESCE(SUM(ul.cache_creation_tokens), 0) AS cache_creation_tokens,
			COALESCE(SUM(ul.cache_creation_5m_tokens), 0) AS cache_creation_5m_tokens,
			COALESCE(SUM(ul.cache_creation_1h_tokens), 0) AS cache_creation_1h_tokens,
			COALESCE(SUM(ul.cache_creation_30m_tokens), 0) AS cache_creation_30m_tokens,
			COALESCE(SUM(ul.cache_creation_12h_tokens), 0) AS cache_creation_12h_tokens,
			COALESCE(SUM(ul.input_cost), 0)::double precision AS input_cost,
			COALESCE(SUM(ul.output_cost), 0)::double precision AS output_cost,
			COALESCE(SUM(ul.cache_read_cost), 0)::double precision AS cache_read_cost,
			COALESCE(SUM(ul.cache_creation_cost), 0)::double precision AS cache_creation_cost,
			COALESCE(SUM(ul.total_cost), 0)::double precision AS total_cost,
			COALESCE(SUM(ul.actual_cost), 0)::double precision AS actual_cost,
			COALESCE(SUM(COALESCE(ul.account_stats_cost, ul.total_cost * COALESCE(ul.account_rate_multiplier, a.rate_multiplier, 1.0))), 0)::double precision AS account_cost,
			COALESCE(a.extra->>'channel_cache_transfer_ratio', '0') AS transfer_ratio_raw,
			COALESCE(a.extra->>'channel_cache_transfer_target', 'input') AS transfer_target,
			COALESCE(a.extra->>'channel_cache_transfer_models', '') AS transfer_models
		FROM usage_logs ul
		LEFT JOIN accounts a ON a.id = ul.account_id
		LEFT JOIN channels ch ON ch.id = ul.channel_id
		WHERE %s
		GROUP BY
			ul.account_id,
			a.name,
			a.platform,
			a.type,
			a.rate_multiplier,
			a.credentials->>'base_url',
			ul.channel_id,
			ch.name,
			a.extra->>'channel_cache_transfer_ratio',
			a.extra->>'channel_cache_transfer_target',
			a.extra->>'channel_cache_transfer_models'
			%s
		ORDER BY actual_cost DESC
		LIMIT 500
	`, modelSelect, strings.Join(conditions, " AND "), modelGroupBy)

	rows, err := r.sql.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	result := make([]service.ChannelCacheRawRow, 0, 32)
	for rows.Next() {
		var item service.ChannelCacheRawRow
		var channelID sql.NullInt64
		var transferRatioRaw string
		if err := rows.Scan(
			&item.AccountID,
			&item.AccountName,
			&item.Platform,
			&item.AccountType,
			&item.AccountRateMultiplier,
			&item.BaseURL,
			&channelID,
			&item.ChannelName,
			&item.Model,
			&item.Requests,
			&item.InputTokens,
			&item.OutputTokens,
			&item.CacheReadTokens,
			&item.CacheCreationTokens,
			&item.CacheCreation5mTokens,
			&item.CacheCreation1hTokens,
			&item.CacheCreation30mTokens,
			&item.CacheCreation12hTokens,
			&item.InputCost,
			&item.OutputCost,
			&item.CacheReadCost,
			&item.CacheCreationCost,
			&item.TotalCost,
			&item.ActualCost,
			&item.AccountCost,
			&transferRatioRaw,
			&item.TransferTarget,
			&item.TransferModels,
		); err != nil {
			return nil, err
		}
		if channelID.Valid {
			v := channelID.Int64
			item.ChannelID = &v
		}
		if parsed, err := strconv.ParseFloat(strings.TrimSpace(transferRatioRaw), 64); err == nil {
			item.TransferRatio = parsed
		}
		result = append(result, item)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return result, nil
}
