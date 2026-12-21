import type { ChannelCacheStatsItem } from '@/api/admin/usage'

export type ChannelCacheTransferTarget = 'input' | 'cache_creation'
export type CostBaselineMode = 'pre_transfer' | 'billed'

export interface EffectiveCostMetrics {
  multiplier: number
  isCustomMultiplier: boolean
  accountCost: number
  grossProfit: number
  grossMargin: number
}

export interface CacheSimulationInput {
  promptTokens: number
  outputTokens: number
  upstreamCacheHitRate: number // 0..100 (%)
  cacheWriteRatio: number // 0..100 (%)
  inputUnitPerMillion: number // $/1M
  outputUnitPerMillion: number // $/1M
  cacheReadUnitPerMillion: number // $/1M
  cacheWriteUnitPerMillion: number // $/1M
  groupMultiplier: number
  upstreamCostMultiplier: number
  transferRatio: number // 0..100 (%)
  transferTarget: ChannelCacheTransferTarget
}

export interface CacheSimulationResult {
  upstreamCacheReadTokens: number
  upstreamInputTokens: number
  upstreamCacheWriteTokens: number
  transferredTokens: number
  billedCacheReadTokens: number
  billedInputTokens: number
  billedCacheWriteTokens: number
  billedCacheHitRate: number // 0..100 (%)
  preTransferBaseCost: number
  billedBaseCost: number
  transferBaseCostDelta: number
  upstreamPurchaseCost: number
  revenue: number
  revenueAtZeroTransfer: number
  grossProfit: number
  grossMargin: number // 0..100 (%)
  profitLiftVsZeroTransfer: number
}

function clamp(v: number, min: number, max: number): number {
  if (!Number.isFinite(v)) return min
  return Math.min(max, Math.max(min, v))
}

function safeDiv(num: number, den: number): number {
  if (!Number.isFinite(num) || !Number.isFinite(den) || den <= 0) return 0
  return num / den
}

/**
 * Computes effective account purchase cost, gross profit, and margin for a stats row,
 * optionally overriding the account's purchase multiplier and choosing whether upstream
 * charges are evaluated on pre-transfer base cost or billed base cost.
 */
export function computeEffectiveCost(
  item: ChannelCacheStatsItem,
  customMultiplier: number | undefined,
  baseline: CostBaselineMode = 'pre_transfer'
): EffectiveCostMetrics {
  const hasCustom =
    typeof customMultiplier === 'number' && Number.isFinite(customMultiplier) && customMultiplier >= 0

  if (!hasCustom && baseline === 'billed') {
    const grossProfit = item.actual_cost - item.account_cost
    return {
      multiplier: item.effective_account_multiplier || item.account_rate_multiplier || 1,
      isCustomMultiplier: false,
      accountCost: item.account_cost,
      grossProfit,
      grossMargin: safeDiv(grossProfit, item.actual_cost)
    }
  }

  const multiplier = hasCustom
    ? customMultiplier
    : item.effective_account_multiplier || item.account_rate_multiplier || 1
  const base =
    baseline === 'pre_transfer'
      ? item.estimated_pre_transfer_total_cost
      : item.total_cost
  const accountCost = Math.max(0, base * multiplier)
  const grossProfit = item.actual_cost - accountCost
  return {
    multiplier,
    isCustomMultiplier: hasCustom,
    accountCost,
    grossProfit,
    grossMargin: safeDiv(grossProfit, item.actual_cost)
  }
}

/**
 * Derives a simulator preset directly from an aggregated channel/account row.
 */
export function buildSimulationFromRow(
  item: ChannelCacheStatsItem,
  customMultiplier?: number
): CacheSimulationInput {
  const promptTokens = Math.max(1, item.prompt_tokens)
  const outputTokens = Math.max(0, item.output_tokens)
  const inputUnitPerMillion =
    item.input_tokens > 0 && item.input_cost > 0
      ? (item.input_cost / item.input_tokens) * 1_000_000
      : 5
  const outputUnitPerMillion =
    item.output_tokens > 0 && item.output_cost > 0
      ? (item.output_cost / item.output_tokens) * 1_000_000
      : 25
  const cacheReadUnitPerMillion =
    item.cache_read_tokens > 0 && item.cache_read_cost > 0
      ? (item.cache_read_cost / item.cache_read_tokens) * 1_000_000
      : inputUnitPerMillion * 0.1
  const cacheWriteUnitPerMillion =
    item.cache_creation_tokens > 0 && item.cache_creation_cost > 0
      ? (item.cache_creation_cost / item.cache_creation_tokens) * 1_000_000
      : inputUnitPerMillion * 1.25

  const upstreamHitPct = clamp(item.estimated_upstream_cache_hit_rate * 100, 0, 100)
  const writePct = clamp(item.cache_write_ratio * 100, 0, Math.max(0, 100 - upstreamHitPct))

  return {
    promptTokens,
    outputTokens,
    upstreamCacheHitRate: Number(upstreamHitPct.toFixed(2)),
    cacheWriteRatio: Number(writePct.toFixed(2)),
    inputUnitPerMillion: Number(inputUnitPerMillion.toFixed(4)),
    outputUnitPerMillion: Number(outputUnitPerMillion.toFixed(4)),
    cacheReadUnitPerMillion: Number(cacheReadUnitPerMillion.toFixed(4)),
    cacheWriteUnitPerMillion: Number(cacheWriteUnitPerMillion.toFixed(4)),
    groupMultiplier: Number((item.effective_group_multiplier || 1).toFixed(4)),
    upstreamCostMultiplier: Number(
      (
        (typeof customMultiplier === 'number' && Number.isFinite(customMultiplier)
          ? customMultiplier
          : item.effective_account_multiplier || item.account_rate_multiplier || 1)
      ).toFixed(4)
    ),
    transferRatio: Number(clamp(item.transfer_ratio || 0, 0, 100).toFixed(2)),
    transferTarget: item.transfer_target === 'cache_creation' ? 'cache_creation' : 'input'
  }
}

/**
 * Forward simulation of channel cache transfer impact on billed hit rate, revenue, and margin.
 */
export function simulateCacheTransfer(input: CacheSimulationInput): CacheSimulationResult {
  const promptTokens = Math.max(0, Number(input.promptTokens) || 0)
  const outputTokens = Math.max(0, Number(input.outputTokens) || 0)
  const upstreamHit = clamp(input.upstreamCacheHitRate, 0, 100) / 100
  const maxWrite = Math.max(0, 1 - upstreamHit)
  const writeRatio = Math.min(maxWrite, clamp(input.cacheWriteRatio, 0, 100) / 100)
  const transferRatio = clamp(input.transferRatio, 0, 100) / 100

  const inPrice = Math.max(0, Number(input.inputUnitPerMillion) || 0) / 1_000_000
  const outPrice = Math.max(0, Number(input.outputUnitPerMillion) || 0) / 1_000_000
  const readPrice = Math.max(0, Number(input.cacheReadUnitPerMillion) || 0) / 1_000_000
  const writePrice = Math.max(0, Number(input.cacheWriteUnitPerMillion) || 0) / 1_000_000
  const groupMul = Math.max(0, Number(input.groupMultiplier) || 0)
  const upstreamMul = Math.max(0, Number(input.upstreamCostMultiplier) || 0)

  const upstreamCacheReadTokens = Math.round(promptTokens * upstreamHit)
  const upstreamCacheWriteTokens = Math.round(promptTokens * writeRatio)
  const upstreamInputTokens = Math.max(0, promptTokens - upstreamCacheReadTokens - upstreamCacheWriteTokens)

  const transferredTokens = Math.round(upstreamCacheReadTokens * transferRatio)
  const billedCacheReadTokens = upstreamCacheReadTokens - transferredTokens
  const billedInputTokens =
    input.transferTarget === 'input' ? upstreamInputTokens + transferredTokens : upstreamInputTokens
  const billedCacheWriteTokens =
    input.transferTarget === 'cache_creation'
      ? upstreamCacheWriteTokens + transferredTokens
      : upstreamCacheWriteTokens

  const billedCacheHitRate = safeDiv(billedCacheReadTokens, promptTokens) * 100

  const preTransferBaseCost =
    upstreamInputTokens * inPrice +
    upstreamCacheReadTokens * readPrice +
    upstreamCacheWriteTokens * writePrice +
    outputTokens * outPrice

  const billedBaseCost =
    billedInputTokens * inPrice +
    billedCacheReadTokens * readPrice +
    billedCacheWriteTokens * writePrice +
    outputTokens * outPrice

  const transferBaseCostDelta = billedBaseCost - preTransferBaseCost
  const upstreamPurchaseCost = preTransferBaseCost * upstreamMul
  const revenue = billedBaseCost * groupMul
  const revenueAtZeroTransfer = preTransferBaseCost * groupMul
  const grossProfit = revenue - upstreamPurchaseCost
  const grossMargin = safeDiv(grossProfit, revenue) * 100
  const profitLiftVsZeroTransfer = revenue - revenueAtZeroTransfer

  return {
    upstreamCacheReadTokens,
    upstreamInputTokens,
    upstreamCacheWriteTokens,
    transferredTokens,
    billedCacheReadTokens,
    billedInputTokens,
    billedCacheWriteTokens,
    billedCacheHitRate,
    preTransferBaseCost,
    billedBaseCost,
    transferBaseCostDelta,
    upstreamPurchaseCost,
    revenue,
    revenueAtZeroTransfer,
    grossProfit,
    grossMargin,
    profitLiftVsZeroTransfer
  }
}

/**
 * Solves required transferRatio (%) to reduce upstreamCacheHitRate (%) down to targetBilledHitRate (%).
 */
export function solveTransferRatioForTargetHitRate(
  upstreamHitRatePct: number,
  targetBilledHitRatePct: number
): number | null {
  const upstream = clamp(upstreamHitRatePct, 0, 100)
  const target = clamp(targetBilledHitRatePct, 0, 100)
  if (upstream <= 0) return null
  if (target >= upstream) return 0
  return Number((((upstream - target) / upstream) * 100).toFixed(2))
}

/**
 * Solves required transferRatio (%) to reach a target gross margin (%).
 * Returns null if unreachable even at 100% transfer (or invalid margin >= 100%).
 */
export function solveTransferRatioForTargetMargin(
  input: CacheSimulationInput,
  targetMarginPct: number
): number | null {
  if (!Number.isFinite(targetMarginPct) || targetMarginPct >= 100) return null
  const atZero = simulateCacheTransfer({ ...input, transferRatio: 0 })
  const atFull = simulateCacheTransfer({ ...input, transferRatio: 100 })

  const targetFrac = targetMarginPct / 100
  const neededRevenue = safeDiv(atZero.upstreamPurchaseCost, 1 - targetFrac)
  if (neededRevenue <= atZero.revenue) return 0
  const revSlope = atFull.revenue - atZero.revenue
  if (revSlope <= 0) return null
  const ratio = ((neededRevenue - atZero.revenue) / revSlope) * 100
  if (ratio > 100) return null
  return Number(clamp(ratio, 0, 100).toFixed(2))
}
