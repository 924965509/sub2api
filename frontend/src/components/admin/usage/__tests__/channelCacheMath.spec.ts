import { describe, it, expect } from 'vitest'
import {
  computeEffectiveCost,
  buildSimulationFromRow,
  simulateCacheTransfer,
  solveTransferRatioForTargetHitRate,
  solveTransferRatioForTargetMargin
} from '../channelCacheMath'
import type { ChannelCacheStatsItem } from '@/api/admin/usage'

const sampleRow: ChannelCacheStatsItem = {
  key: 'account:2272',
  group_by: 'account',
  account_id: 2272,
  account_name: 'zcode-6.3a',
  account_count: 1,
  channel_name: 'z-code.eu.cc',
  channel_host: 'z-code.eu.cc',
  platform: 'openai',
  account_type: 'apikey',
  requests: 5000,
  input_tokens: 300_000,
  output_tokens: 50_000,
  cache_read_tokens: 800_000,
  cache_creation_tokens: 0,
  cache_creation_5m_tokens: 0,
  cache_creation_1h_tokens: 0,
  cache_creation_30m_tokens: 0,
  cache_creation_12h_tokens: 0,
  prompt_tokens: 1_100_000,
  total_tokens: 1_150_000,
  billed_cache_hit_rate: 800_000 / 1_100_000,
  cache_write_ratio: 0,
  transfer_ratio: 20,
  transfer_target: 'input',
  estimated_upstream_cache_read_tokens: 1_000_000,
  estimated_upstream_cache_hit_rate: 1_000_000 / 1_100_000,
  estimated_transferred_tokens: 200_000,
  estimated_transfer_cost_delta: 1.8,
  estimated_pre_transfer_total_cost: 3.2,
  estimated_cache_savings: 7.2,
  input_cost: 3.0,
  output_cost: 1.2,
  cache_read_cost: 0.8,
  cache_creation_cost: 0,
  total_cost: 5.0,
  actual_cost: 7.5,
  account_cost: 5.0,
  gross_profit: 2.5,
  gross_margin: 2.5 / 7.5,
  account_rate_multiplier: 1.0,
  effective_group_multiplier: 1.5,
  effective_account_multiplier: 1.0
}

describe('channelCacheMath', () => {
  it('computes effective cost under pre-transfer and billed baselines with custom purchase multiplier', () => {
    const pre = computeEffectiveCost(sampleRow, 0.5, 'pre_transfer')
    expect(pre.isCustomMultiplier).toBe(true)
    expect(pre.accountCost).toBeCloseTo(1.6, 6)
    expect(pre.grossProfit).toBeCloseTo(5.9, 6)
    expect(pre.grossMargin).toBeCloseTo(5.9 / 7.5, 6)

    const billed = computeEffectiveCost(sampleRow, 0.5, 'billed')
    expect(billed.accountCost).toBeCloseTo(2.5, 6)
    expect(billed.grossProfit).toBeCloseTo(5.0, 6)
  })

  it('simulates cache transfer forward accurately from a real row preset', () => {
    const preset = buildSimulationFromRow(sampleRow, 0.6)
    expect(preset.upstreamCacheHitRate).toBeCloseTo(90.91, 2)
    expect(preset.inputUnitPerMillion).toBeCloseTo(10, 4)
    expect(preset.cacheReadUnitPerMillion).toBeCloseTo(1, 4)
    expect(preset.transferRatio).toBe(20)

    const sim = simulateCacheTransfer(preset)
    expect(sim.billedCacheHitRate).toBeCloseTo(72.73, 1)
    expect(sim.preTransferBaseCost).toBeCloseTo(3.2, 1)
    expect(sim.billedBaseCost).toBeCloseTo(5.0, 1)
    expect(sim.revenue).toBeCloseTo(7.5, 1)
    expect(sim.upstreamPurchaseCost).toBeCloseTo(3.2 * 0.6, 1)
    expect(sim.profitLiftVsZeroTransfer).toBeCloseTo(1.8 * 1.5, 1)
  })

  it('solves transfer ratio for target billed hit rate and target gross margin', () => {
    expect(solveTransferRatioForTargetHitRate(90, 72)).toBeCloseTo(20, 2)
    expect(solveTransferRatioForTargetHitRate(80, 85)).toBe(0)
    expect(solveTransferRatioForTargetHitRate(0, 50)).toBeNull()

    const preset = buildSimulationFromRow(sampleRow, 0.6)
    // At 0% transfer: rev = 3.2 * 1.5 = 4.8, cost = 3.2 * 0.6 = 1.92 -> margin = 60%
    // For target margin 75%: needed rev = 1.92 / 0.25 = 7.68 -> slightly above 20% transfer (rev=7.5)
    const solved = solveTransferRatioForTargetMargin(preset, 75)
    expect(solved).not.toBeNull()
    const verify = simulateCacheTransfer({ ...preset, transferRatio: solved! })
    expect(verify.grossMargin).toBeCloseTo(75, 1)

    // Unreachable margin (99%) returns null
    expect(solveTransferRatioForTargetMargin(preset, 99)).toBeNull()
  })
})
