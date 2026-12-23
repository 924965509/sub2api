<template>
  <div class="space-y-5 p-4 sm:p-5">
    <!-- Top toolbar -->
    <div class="flex flex-wrap items-center justify-between gap-3">
      <div class="flex flex-wrap items-center gap-2">
        <div
          class="inline-flex rounded-lg border border-gray-200 bg-gray-50 p-0.5 dark:border-dark-600 dark:bg-dark-900"
          data-testid="channel-cache-period-filter"
        >
          <button
            v-for="opt in periodOptions"
            :key="opt.value"
            type="button"
            class="rounded-md px-2.5 py-1.5 text-xs font-medium transition-colors"
            :class="selectedPeriod === opt.value
              ? 'bg-white text-primary-600 shadow-sm dark:bg-dark-700 dark:text-primary-400'
              : 'text-gray-600 hover:text-gray-900 dark:text-gray-400 dark:hover:text-gray-200'"
            @click="setPeriod(opt.value)"
          >
            {{ opt.label }}
          </button>
        </div>

        <div class="inline-flex rounded-lg border border-gray-200 bg-gray-50 p-0.5 dark:border-dark-600 dark:bg-dark-900">
          <button
            v-for="opt in groupByOptions"
            :key="opt.value"
            type="button"
            class="rounded-md px-3 py-1.5 text-xs font-medium transition-colors"
            :class="groupBy === opt.value
              ? 'bg-white text-primary-600 shadow-sm dark:bg-dark-700 dark:text-primary-400'
              : 'text-gray-600 hover:text-gray-900 dark:text-gray-400 dark:hover:text-gray-200'"
            @click="setGroupBy(opt.value)"
          >
            {{ opt.label }}
          </button>
        </div>

        <select
          v-model="platformFilter"
          class="input h-8 w-32 py-1 text-xs"
          @change="reload"
        >
          <option value="">全部平台</option>
          <option value="openai">OpenAI</option>
          <option value="anthropic">Anthropic</option>
          <option value="gemini">Gemini</option>
          <option value="zhipu">Zhipu</option>
          <option value="deepseek">DeepSeek</option>
          <option value="grok">Grok</option>
        </select>

        <input
          v-model.trim="searchKeyword"
          type="text"
          class="input h-8 w-44 py-1 text-xs"
          placeholder="搜索账号 / 域名 / 模型..."
        />
      </div>

      <div class="flex flex-wrap items-center gap-2">
        <span
          v-if="effectiveRangeLabel"
          class="text-[11px] text-gray-500 dark:text-gray-400"
        >
          {{ effectiveRangeLabel }}
        </span>
        <div
          class="inline-flex items-center rounded-lg border border-gray-200 bg-gray-50 p-0.5 text-xs dark:border-dark-600 dark:bg-dark-900"
          title="上游真实采购成本按转出前基准或账面基准乘以采购倍率计算"
        >
          <button
            type="button"
            class="rounded-md px-2.5 py-1 font-medium transition-colors"
            :class="costBaseline === 'pre_transfer'
              ? 'bg-white text-primary-600 shadow-sm dark:bg-dark-700 dark:text-primary-400'
              : 'text-gray-600 dark:text-gray-400'"
            @click="costBaseline = 'pre_transfer'"
          >
            成本按转出前基准
          </button>
          <button
            type="button"
            class="rounded-md px-2.5 py-1 font-medium transition-colors"
            :class="costBaseline === 'billed'
              ? 'bg-white text-primary-600 shadow-sm dark:bg-dark-700 dark:text-primary-400'
              : 'text-gray-600 dark:text-gray-400'"
            @click="costBaseline = 'billed'"
          >
            成本按账面基准
          </button>
        </div>

        <button
          v-if="hasCustomMultipliers"
          type="button"
          class="btn btn-secondary h-8 px-2.5 text-xs"
          @click="resetCustomMultipliers"
        >
          重置采购倍率
        </button>

        <button
          type="button"
          class="btn btn-secondary h-8 px-3 text-xs"
          :disabled="loading"
          @click="reload"
        >
          <Icon name="refresh" size="xs" class="mr-1" :class="{ 'animate-spin': loading }" />
          刷新
        </button>
      </div>
    </div>

    <!-- Summary KPI cards -->
    <div class="grid grid-cols-1 gap-3 sm:grid-cols-2 xl:grid-cols-5">
      <div class="rounded-xl border border-gray-200 bg-gray-50/70 p-3.5 dark:border-dark-700 dark:bg-dark-900/50">
        <div class="text-xs text-gray-500 dark:text-gray-400">账面缓存命中率</div>
        <div class="mt-1 flex items-baseline gap-2">
          <span class="text-xl font-bold text-primary-600 dark:text-primary-400">
            {{ formatPct(computedSummary.billedCacheHitRate) }}
          </span>
          <span class="text-xs text-gray-500 dark:text-gray-400">
            写 {{ formatPct(computedSummary.cacheWriteRatio) }}
          </span>
        </div>
        <div class="mt-1 text-[11px] text-gray-500 dark:text-gray-400">
          读 {{ formatTokens(computedSummary.cacheReadTokens) }} / 提示词 {{ formatTokens(computedSummary.promptTokens) }}
        </div>
      </div>

      <div class="rounded-xl border border-gray-200 bg-gray-50/70 p-3.5 dark:border-dark-700 dark:bg-dark-900/50">
        <div class="text-xs text-gray-500 dark:text-gray-400">估算上游真实缓存率</div>
        <div class="mt-1 flex items-baseline gap-2">
          <span class="text-xl font-bold text-emerald-600 dark:text-emerald-400">
            {{ formatPct(computedSummary.estimatedUpstreamHitRate) }}
          </span>
          <span
            v-if="computedSummary.estimatedTransferredTokens > 0"
            class="text-xs font-medium text-amber-600 dark:text-amber-400"
          >
            +{{ formatPct(computedSummary.estimatedUpstreamHitRate - computedSummary.billedCacheHitRate) }}
          </span>
        </div>
        <div class="mt-1 text-[11px] text-gray-500 dark:text-gray-400">
          估算转出 {{ formatTokens(computedSummary.estimatedTransferredTokens) }} tokens
        </div>
      </div>

      <div class="rounded-xl border border-gray-200 bg-gray-50/70 p-3.5 dark:border-dark-700 dark:bg-dark-900/50">
        <div class="text-xs text-gray-500 dark:text-gray-400">实收营收 (actual_cost)</div>
        <div class="mt-1 flex items-baseline gap-2">
          <span class="text-xl font-bold text-gray-900 dark:text-white">
            ${{ formatMoney(computedSummary.actualCost) }}
          </span>
          <span class="text-xs text-gray-500 dark:text-gray-400">
            均倍 {{ computedSummary.effectiveGroupMultiplier.toFixed(2) }}x
          </span>
        </div>
        <div class="mt-1 text-[11px] text-gray-500 dark:text-gray-400">
          {{ computedSummary.totalRequests.toLocaleString() }} 请求 · 基准 ${{ formatMoney(computedSummary.totalCost) }}
        </div>
      </div>

      <div class="rounded-xl border border-gray-200 bg-gray-50/70 p-3.5 dark:border-dark-700 dark:bg-dark-900/50">
        <div class="text-xs text-gray-500 dark:text-gray-400">
          渠道成本 &amp; 估算毛利
        </div>
        <div class="mt-1 flex items-baseline gap-2">
          <span
            class="text-xl font-bold"
            :class="computedSummary.grossProfit >= 0 ? 'text-emerald-600 dark:text-emerald-400' : 'text-red-600 dark:text-red-400'"
          >
            ${{ formatMoney(computedSummary.grossProfit) }}
          </span>
          <span
            class="text-xs font-semibold"
            :class="computedSummary.grossMargin >= 0 ? 'text-emerald-600 dark:text-emerald-400' : 'text-red-600 dark:text-red-400'"
          >
            {{ formatPct(computedSummary.grossMargin) }}
          </span>
        </div>
        <div class="mt-1 text-[11px] text-gray-500 dark:text-gray-400">
          采购成本 ${{ formatMoney(computedSummary.accountCost) }}
        </div>
      </div>

      <div class="rounded-xl border border-gray-200 bg-gray-50/70 p-3.5 dark:border-dark-700 dark:bg-dark-900/50">
        <div class="text-xs text-gray-500 dark:text-gray-400">缓存转出基准增额</div>
        <div class="mt-1 flex items-baseline gap-2">
          <span class="text-xl font-bold text-indigo-600 dark:text-indigo-400">
            +${{ formatMoney(computedSummary.estimatedTransferCostDelta) }}
          </span>
        </div>
        <div class="mt-1 text-[11px] text-gray-500 dark:text-gray-400">
          缓存读共省 ${{ formatMoney(computedSummary.estimatedCacheSavings) }}
        </div>
      </div>
    </div>

    <!-- Error notice -->
    <div
      v-if="errorMessage"
      class="rounded-xl border border-red-200 bg-red-50 px-4 py-3 text-sm text-red-700 dark:border-red-900/50 dark:bg-red-950/40 dark:text-red-300"
    >
      {{ errorMessage }}
    </div>

    <!-- Detail Table -->
    <div class="overflow-x-auto rounded-xl border border-gray-200 dark:border-dark-700">
      <table class="min-w-full divide-y divide-gray-200 text-xs dark:divide-dark-700">
        <thead class="bg-gray-50 text-left text-[11px] font-semibold uppercase tracking-wider text-gray-500 dark:bg-dark-900/80 dark:text-gray-400">
          <tr>
            <th class="px-3 py-2.5">渠道 / 账号</th>
            <th v-if="groupBy === 'model'" class="px-3 py-2.5">模型</th>
            <th class="cursor-pointer px-3 py-2.5 text-right" @click="toggleSort('requests')">
              请求 / Token {{ sortArrow('requests') }}
            </th>
            <th class="cursor-pointer px-3 py-2.5" @click="toggleSort('billed_cache_hit_rate')">
              账面缓存率 {{ sortArrow('billed_cache_hit_rate') }}
            </th>
            <th class="cursor-pointer px-3 py-2.5" @click="toggleSort('estimated_upstream_cache_hit_rate')">
              上游真实缓存率 {{ sortArrow('estimated_upstream_cache_hit_rate') }}
            </th>
            <th class="px-3 py-2.5 text-right">缓存读 / 写</th>
            <th class="cursor-pointer px-3 py-2.5 text-right" @click="toggleSort('actual_cost')">
              实收 / 原价 {{ sortArrow('actual_cost') }}
            </th>
            <th class="px-3 py-2.5 text-right">采购倍率</th>
            <th class="cursor-pointer px-3 py-2.5 text-right" @click="toggleSort('gross_profit')">
              成本 / 毛利 {{ sortArrow('gross_profit') }}
            </th>
            <th class="px-3 py-2.5 text-center">操作</th>
          </tr>
        </thead>
        <tbody class="divide-y divide-gray-100 bg-white dark:divide-dark-800 dark:bg-dark-800">
          <tr v-if="loading && rowsWithMetrics.length === 0">
            <td :colspan="groupBy === 'model' ? 10 : 9" class="px-4 py-10 text-center text-sm text-gray-500 dark:text-gray-400">
              正在聚合计算渠道缓存数据...
            </td>
          </tr>
          <tr v-else-if="rowsWithMetrics.length === 0">
            <td :colspan="groupBy === 'model' ? 10 : 9" class="px-4 py-10 text-center text-sm text-gray-500 dark:text-gray-400">
              所选时间范围内暂无用量记录
            </td>
          </tr>
          <tr
            v-for="row in rowsWithMetrics"
            :key="row.item.key"
            class="transition-colors hover:bg-gray-50/80 dark:hover:bg-dark-700/40"
            :class="{ 'bg-primary-50/40 dark:bg-primary-950/20': selectedSimKey === row.item.key }"
          >
            <td class="px-3 py-2.5">
              <div class="flex items-center gap-1.5">
                <span class="inline-flex rounded bg-gray-100 px-1.5 py-0.5 text-[10px] font-semibold uppercase text-gray-700 dark:bg-dark-700 dark:text-gray-300">
                  {{ row.item.platform || 'unknown' }}
                </span>
                <span class="font-medium text-gray-900 dark:text-white">
                  {{ groupBy === 'channel' ? row.item.channel_name : (row.item.account_name || `#${row.item.account_id}`) }}
                </span>
                <span v-if="groupBy === 'channel' && row.item.account_count > 1" class="text-[11px] text-gray-400">
                  ({{ row.item.account_count }} 账号)
                </span>
              </div>
              <div class="mt-0.5 flex flex-wrap items-center gap-1.5 text-[11px] text-gray-500 dark:text-gray-400">
                <span>{{ row.item.channel_host }}</span>
                <span
                  v-if="row.item.transfer_ratio > 0"
                  class="rounded bg-amber-100 px-1.5 py-0.5 text-[10px] font-medium text-amber-800 dark:bg-amber-900/40 dark:text-amber-300"
                >
                  转出 {{ row.item.transfer_ratio.toFixed(1) }}% → {{ row.item.transfer_target || 'input' }}
                </span>
              </div>
            </td>

            <td v-if="groupBy === 'model'" class="px-3 py-2.5 font-mono text-[11px] text-gray-700 dark:text-gray-300">
              {{ row.item.model }}
            </td>

            <td class="px-3 py-2.5 text-right">
              <div class="font-medium text-gray-900 dark:text-white">{{ row.item.requests.toLocaleString() }}</div>
              <div class="text-[11px] text-gray-500 dark:text-gray-400">
                入 {{ formatTokens(row.item.prompt_tokens) }} / 出 {{ formatTokens(row.item.output_tokens) }}
              </div>
            </td>

            <td class="px-3 py-2.5">
              <div class="flex items-center gap-2">
                <div class="h-1.5 w-16 overflow-hidden rounded-full bg-gray-200 dark:bg-dark-600">
                  <div
                    class="h-full rounded-full bg-primary-500"
                    :style="{ width: `${Math.min(100, row.item.billed_cache_hit_rate * 100)}%` }"
                  />
                </div>
                <span class="font-semibold text-gray-900 dark:text-white">
                  {{ formatPct(row.item.billed_cache_hit_rate) }}
                </span>
              </div>
              <div class="mt-0.5 text-[11px] text-gray-400">
                写占比 {{ formatPct(row.item.cache_write_ratio) }}
              </div>
            </td>

            <td class="px-3 py-2.5">
              <div class="flex items-center gap-2">
                <div class="h-1.5 w-16 overflow-hidden rounded-full bg-gray-200 dark:bg-dark-600">
                  <div
                    class="h-full rounded-full bg-emerald-500"
                    :style="{ width: `${Math.min(100, row.item.estimated_upstream_cache_hit_rate * 100)}%` }"
                  />
                </div>
                <span class="font-semibold text-emerald-700 dark:text-emerald-400">
                  {{ formatPct(row.item.estimated_upstream_cache_hit_rate) }}
                </span>
              </div>
              <div v-if="row.item.estimated_transfer_cost_delta > 0" class="mt-0.5 text-[11px] text-indigo-600 dark:text-indigo-400">
                转出增额 +${{ formatMoney(row.item.estimated_transfer_cost_delta) }}
              </div>
              <div v-else class="mt-0.5 text-[11px] text-gray-400">无转出</div>
            </td>

            <td class="px-3 py-2.5 text-right font-mono text-[11px]">
              <div class="text-gray-800 dark:text-gray-200">读 {{ formatTokens(row.item.cache_read_tokens) }}</div>
              <div class="text-gray-500 dark:text-gray-400">写 {{ formatTokens(row.item.cache_creation_tokens) }}</div>
            </td>

            <td class="px-3 py-2.5 text-right font-mono">
              <div class="font-semibold text-gray-900 dark:text-white">${{ formatMoney(row.item.actual_cost) }}</div>
              <div class="text-[11px] text-gray-500 dark:text-gray-400">
                原 ${{ formatMoney(row.item.total_cost) }} ({{ row.item.effective_group_multiplier.toFixed(2) }}x)
              </div>
            </td>

            <td class="px-3 py-2.5 text-right">
              <input
                type="number"
                step="0.01"
                min="0"
                class="input h-7 w-20 px-2 py-0.5 text-right font-mono text-xs"
                :class="{ 'border-amber-400 bg-amber-50/50 dark:border-amber-500/60 dark:bg-amber-950/30': row.cost.isCustomMultiplier }"
                :value="customMultipliers[row.item.key] ?? Number(row.cost.multiplier.toFixed(4))"
                @change="onMultiplierInput(row.item.key, $event)"
              />
            </td>

            <td class="px-3 py-2.5 text-right font-mono">
              <div class="text-gray-600 dark:text-gray-300">本 ${{ formatMoney(row.cost.accountCost) }}</div>
              <div
                class="font-semibold"
                :class="row.cost.grossProfit >= 0 ? 'text-emerald-600 dark:text-emerald-400' : 'text-red-600 dark:text-red-400'"
              >
                {{ row.cost.grossProfit >= 0 ? '+' : '' }}${{ formatMoney(row.cost.grossProfit) }}
                ({{ formatPct(row.cost.grossMargin) }})
              </div>
            </td>

            <td class="px-3 py-2.5 text-center">
              <button
                type="button"
                class="rounded-md border border-primary-200 bg-primary-50 px-2 py-1 text-[11px] font-medium text-primary-700 transition-colors hover:bg-primary-100 dark:border-primary-800 dark:bg-primary-950/50 dark:text-primary-300 dark:hover:bg-primary-900/50"
                @click="loadRowIntoSimulator(row.item, row.cost.multiplier)"
              >
                带入试算
              </button>
            </td>
          </tr>
        </tbody>
      </table>
    </div>

    <!-- Interactive Cache Transfer & Margin Simulator -->
    <div class="rounded-xl border border-gray-200 bg-gray-50/60 p-4 dark:border-dark-700 dark:bg-dark-900/50">
      <div class="flex flex-wrap items-center justify-between gap-2">
        <div class="flex items-center gap-2">
          <Icon name="calculator" size="sm" class="text-primary-600 dark:text-primary-400" />
          <h4 class="text-sm font-semibold text-gray-900 dark:text-white">
            渠道缓存转出 &amp; 毛利试算器
          </h4>
          <span
            v-if="selectedSimLabel"
            class="rounded-full bg-primary-100 px-2 py-0.5 text-[11px] font-medium text-primary-700 dark:bg-primary-900/40 dark:text-primary-300"
          >
            已代入：{{ selectedSimLabel }}
          </span>
        </div>
        <button
          type="button"
          class="text-xs text-gray-500 hover:text-gray-800 dark:text-gray-400 dark:hover:text-gray-200"
          @click="showSimulator = !showSimulator"
        >
          {{ showSimulator ? '收起试算器' : '展开试算器' }}
        </button>
      </div>

      <div v-if="showSimulator" class="mt-4 space-y-4">
        <div class="grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-6">
          <div>
            <label class="block text-[11px] font-medium text-gray-600 dark:text-gray-400">提示词总 Token</label>
            <input v-model.number="simInput.promptTokens" type="number" min="1" step="100000" class="input mt-1 h-8 text-xs font-mono" />
          </div>
          <div>
            <label class="block text-[11px] font-medium text-gray-600 dark:text-gray-400">输出总 Token</label>
            <input v-model.number="simInput.outputTokens" type="number" min="0" step="10000" class="input mt-1 h-8 text-xs font-mono" />
          </div>
          <div>
            <label class="block text-[11px] font-medium text-gray-600 dark:text-gray-400">上游真实缓存率 (%)</label>
            <input v-model.number="simInput.upstreamCacheHitRate" type="number" min="0" max="100" step="0.5" class="input mt-1 h-8 text-xs font-mono" />
          </div>
          <div>
            <label class="block text-[11px] font-medium text-gray-600 dark:text-gray-400">上游采购倍率 (x)</label>
            <input v-model.number="simInput.upstreamCostMultiplier" type="number" min="0" step="0.05" class="input mt-1 h-8 text-xs font-mono" />
          </div>
          <div>
            <label class="block text-[11px] font-medium text-gray-600 dark:text-gray-400">本站对外倍率 (x)</label>
            <input v-model.number="simInput.groupMultiplier" type="number" min="0" step="0.05" class="input mt-1 h-8 text-xs font-mono" />
          </div>
          <div>
            <label class="block text-[11px] font-medium text-gray-600 dark:text-gray-400">转出目标字段</label>
            <select v-model="simInput.transferTarget" class="input mt-1 h-8 text-xs">
              <option value="input">转为 input</option>
              <option value="cache_creation">转为 cache_creation</option>
            </select>
          </div>
        </div>

        <div class="grid grid-cols-2 gap-3 sm:grid-cols-4">
          <div>
            <label class="block text-[11px] font-medium text-gray-600 dark:text-gray-400">Input 单价 ($/1M)</label>
            <input v-model.number="simInput.inputUnitPerMillion" type="number" min="0" step="0.1" class="input mt-1 h-8 text-xs font-mono" />
          </div>
          <div>
            <label class="block text-[11px] font-medium text-gray-600 dark:text-gray-400">Cache Read 单价 ($/1M)</label>
            <input v-model.number="simInput.cacheReadUnitPerMillion" type="number" min="0" step="0.05" class="input mt-1 h-8 text-xs font-mono" />
          </div>
          <div>
            <label class="block text-[11px] font-medium text-gray-600 dark:text-gray-400">Cache Write 单价 ($/1M)</label>
            <input v-model.number="simInput.cacheWriteUnitPerMillion" type="number" min="0" step="0.1" class="input mt-1 h-8 text-xs font-mono" />
          </div>
          <div>
            <label class="block text-[11px] font-medium text-gray-600 dark:text-gray-400">Output 单价 ($/1M)</label>
            <input v-model.number="simInput.outputUnitPerMillion" type="number" min="0" step="0.5" class="input mt-1 h-8 text-xs font-mono" />
          </div>
        </div>

        <!-- Slider + Reverse solvers -->
        <div class="grid grid-cols-1 gap-3 lg:grid-cols-3">
          <div class="rounded-lg border border-gray-200 bg-white p-3 dark:border-dark-700 dark:bg-dark-800">
            <div class="flex items-center justify-between text-xs">
              <span class="font-medium text-gray-700 dark:text-gray-300">模拟缓存转出比例</span>
              <span class="font-mono font-bold text-primary-600 dark:text-primary-400">{{ simInput.transferRatio }}%</span>
            </div>
            <input
              v-model.number="simInput.transferRatio"
              type="range"
              min="0"
              max="100"
              step="0.5"
              class="mt-2 w-full accent-primary-600"
            />
            <div class="mt-1 flex justify-between text-[10px] text-gray-400">
              <span>0%</span>
              <span>25%</span>
              <span>50%</span>
              <span>75%</span>
              <span>100%</span>
            </div>
          </div>

          <div class="rounded-lg border border-gray-200 bg-white p-3 dark:border-dark-700 dark:bg-dark-800">
            <div class="text-xs font-medium text-gray-700 dark:text-gray-300">反推：按目标对客缓存率 (%)</div>
            <div class="mt-2 flex items-center gap-2">
              <input v-model.number="targetHitRatePct" type="number" min="0" max="100" step="1" class="input h-8 flex-1 text-xs font-mono" />
              <button type="button" class="btn btn-secondary h-8 px-2.5 text-xs" @click="applySolveByHitRate">
                反推转出比
              </button>
            </div>
            <div v-if="solveHint" class="mt-1 text-[11px] text-amber-600 dark:text-amber-400">{{ solveHint }}</div>
          </div>

          <div class="rounded-lg border border-gray-200 bg-white p-3 dark:border-dark-700 dark:bg-dark-800">
            <div class="text-xs font-medium text-gray-700 dark:text-gray-300">反推：按目标毛利率 (%)</div>
            <div class="mt-2 flex items-center gap-2">
              <input v-model.number="targetMarginPct" type="number" min="0" max="99" step="1" class="input h-8 flex-1 text-xs font-mono" />
              <button type="button" class="btn btn-secondary h-8 px-2.5 text-xs" @click="applySolveByMargin">
                反推转出比
              </button>
            </div>
          </div>
        </div>

        <!-- Simulation Output Strip -->
        <div class="grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-6">
          <div class="rounded-lg bg-white p-3 shadow-sm dark:bg-dark-800">
            <div class="text-[11px] text-gray-500 dark:text-gray-400">对客缓存命中率</div>
            <div class="mt-0.5 text-base font-bold text-primary-600 dark:text-primary-400">
              {{ simResult.billedCacheHitRate.toFixed(2) }}%
            </div>
          </div>
          <div class="rounded-lg bg-white p-3 shadow-sm dark:bg-dark-800">
            <div class="text-[11px] text-gray-500 dark:text-gray-400">转出 Token 量</div>
            <div class="mt-0.5 text-base font-bold text-gray-900 dark:text-white">
              {{ formatTokens(simResult.transferredTokens) }}
            </div>
          </div>
          <div class="rounded-lg bg-white p-3 shadow-sm dark:bg-dark-800">
            <div class="text-[11px] text-gray-500 dark:text-gray-400">模拟实收营收</div>
            <div class="mt-0.5 text-base font-bold text-gray-900 dark:text-white">
              ${{ formatMoney(simResult.revenue) }}
            </div>
          </div>
          <div class="rounded-lg bg-white p-3 shadow-sm dark:bg-dark-800">
            <div class="text-[11px] text-gray-500 dark:text-gray-400">上游采购成本</div>
            <div class="mt-0.5 text-base font-bold text-gray-700 dark:text-gray-300">
              ${{ formatMoney(simResult.upstreamPurchaseCost) }}
            </div>
          </div>
          <div class="rounded-lg bg-white p-3 shadow-sm dark:bg-dark-800">
            <div class="text-[11px] text-gray-500 dark:text-gray-400">模拟净毛利 / 毛利率</div>
            <div
              class="mt-0.5 text-base font-bold"
              :class="simResult.grossProfit >= 0 ? 'text-emerald-600 dark:text-emerald-400' : 'text-red-600 dark:text-red-400'"
            >
              ${{ formatMoney(simResult.grossProfit) }} ({{ simResult.grossMargin.toFixed(1) }}%)
            </div>
          </div>
          <div class="rounded-lg bg-white p-3 shadow-sm dark:bg-dark-800">
            <div class="text-[11px] text-gray-500 dark:text-gray-400">对比 0% 转出增利</div>
            <div class="mt-0.5 text-base font-bold text-indigo-600 dark:text-indigo-400">
              +${{ formatMoney(simResult.profitLiftVsZeroTransfer) }}
            </div>
          </div>
        </div>
      </div>
    </div>
  </div>
</template>

<script setup lang="ts">
import { computed, onMounted, reactive, ref, watch } from 'vue'
import Icon from '@/components/icons/Icon.vue'
import {
  adminUsageAPI,
  type ChannelCacheStatsGroupBy,
  type ChannelCacheStatsItem,
  type ChannelCacheStatsPeriod
} from '@/api/admin/usage'
import {
  buildSimulationFromRow,
  computeEffectiveCost,
  simulateCacheTransfer,
  solveTransferRatioForTargetHitRate,
  solveTransferRatioForTargetMargin,
  type CacheSimulationInput,
  type CostBaselineMode
} from './channelCacheMath'

const props = defineProps<{
  startDate?: string
  endDate?: string
  groupId?: number | null
  accountId?: number | null
  model?: string
}>()

const STORAGE_KEY = 'sub2api_channel_cache_custom_multipliers_v1'

const selectedPeriod = ref<ChannelCacheStatsPeriod>('24h')
const effectiveStartTime = ref('')
const effectiveEndTime = ref('')
const groupBy = ref<ChannelCacheStatsGroupBy>('account')
const platformFilter = ref('')
const searchKeyword = ref('')
const costBaseline = ref<CostBaselineMode>('pre_transfer')
const loading = ref(false)
const errorMessage = ref('')
const items = ref<ChannelCacheStatsItem[]>([])

type SortKey = 'actual_cost' | 'requests' | 'billed_cache_hit_rate' | 'estimated_upstream_cache_hit_rate' | 'gross_profit'
const sortKey = ref<SortKey>('actual_cost')
const sortDesc = ref(true)

const customMultipliers = reactive<Record<string, number>>({})
const showSimulator = ref(true)
const selectedSimKey = ref('')
const selectedSimLabel = ref('')
const targetHitRatePct = ref(72)
const targetMarginPct = ref(65)
const solveHint = ref('')

const simInput = reactive<CacheSimulationInput>({
  promptTokens: 100_000_000,
  outputTokens: 5_000_000,
  upstreamCacheHitRate: 85,
  cacheWriteRatio: 0,
  inputUnitPerMillion: 8,
  outputUnitPerMillion: 40,
  cacheReadUnitPerMillion: 0.4,
  cacheWriteUnitPerMillion: 10,
  groupMultiplier: 1.5,
  upstreamCostMultiplier: 0.6,
  transferRatio: 16,
  transferTarget: 'input'
})

const periodOptions: { value: ChannelCacheStatsPeriod; label: string }[] = [
  { value: '1h', label: '近 1 小时' },
  { value: 'today', label: '今天' },
  { value: '24h', label: '近 24 小时' },
  { value: 'week', label: '近 7 天' },
  { value: 'custom', label: '跟随顶部日期' }
]

const groupByOptions: { value: ChannelCacheStatsGroupBy; label: string }[] = [
  { value: 'account', label: '按账号' },
  { value: 'channel', label: '按渠道域名' },
  { value: 'model', label: '按账号 + 模型' }
]

const formatShortTimestamp = (iso: string) => {
  if (!iso) return ''
  const d = new Date(iso)
  if (Number.isNaN(d.getTime())) return ''
  const pad = (n: number) => String(n).padStart(2, '0')
  return `${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}`
}

const effectiveRangeLabel = computed(() => {
  const s = formatShortTimestamp(effectiveStartTime.value)
  const e = formatShortTimestamp(effectiveEndTime.value)
  if (!s || !e) return ''
  return `${s} ~ ${e}`
})

const setPeriod = (val: ChannelCacheStatsPeriod) => {
  if (selectedPeriod.value === val) return
  selectedPeriod.value = val
  void reload()
}

const loadSavedMultipliers = () => {
  try {
    const raw = localStorage.getItem(STORAGE_KEY)
    if (!raw) return
    const parsed = JSON.parse(raw)
    if (parsed && typeof parsed === 'object') {
      for (const [k, v] of Object.entries(parsed)) {
        if (typeof v === 'number' && Number.isFinite(v) && v >= 0) {
          customMultipliers[k] = v
        }
      }
    }
  } catch {
    // ignore storage errors
  }
}

const persistMultipliers = () => {
  try {
    localStorage.setItem(STORAGE_KEY, JSON.stringify(customMultipliers))
  } catch {
    // ignore storage errors
  }
}

const hasCustomMultipliers = computed(() => Object.keys(customMultipliers).length > 0)

const resetCustomMultipliers = () => {
  for (const k of Object.keys(customMultipliers)) {
    delete customMultipliers[k]
  }
  persistMultipliers()
}

const onMultiplierInput = (key: string, event: Event) => {
  const raw = (event.target as HTMLInputElement).value.trim()
  if (raw === '') {
    delete customMultipliers[key]
  } else {
    const num = Number(raw)
    if (Number.isFinite(num) && num >= 0) {
      customMultipliers[key] = num
    }
  }
  persistMultipliers()
}

const reload = async () => {
  loading.value = true
  errorMessage.value = ''
  try {
    const tz = Intl.DateTimeFormat().resolvedOptions().timeZone || 'Asia/Shanghai'
    const res = await adminUsageAPI.getChannelCacheStats({
      period: selectedPeriod.value,
      start_date: selectedPeriod.value === 'custom' ? props.startDate || undefined : undefined,
      end_date: selectedPeriod.value === 'custom' ? props.endDate || undefined : undefined,
      timezone: tz,
      group_by: groupBy.value,
      group_id: props.groupId || undefined,
      account_id: props.accountId || undefined,
      platform: platformFilter.value || undefined,
      model: props.model || undefined
    })
    effectiveStartTime.value = res.start_time || ''
    effectiveEndTime.value = res.end_time || ''
    items.value = res.items || []
    if (items.value.length > 0 && !selectedSimKey.value) {
      const first = items.value[0]
      loadRowIntoSimulator(first, customMultipliers[first.key])
    }
  } catch (err: any) {
    errorMessage.value = err?.message || '加载渠道缓存统计失败'
  } finally {
    loading.value = false
  }
}

const setGroupBy = (val: ChannelCacheStatsGroupBy) => {
  if (groupBy.value === val) return
  groupBy.value = val
  void reload()
}

const filteredItems = computed(() => {
  const kw = searchKeyword.value.toLowerCase()
  if (!kw) return items.value
  return items.value.filter((it) => {
    return (
      (it.account_name || '').toLowerCase().includes(kw) ||
      (it.channel_name || '').toLowerCase().includes(kw) ||
      (it.channel_host || '').toLowerCase().includes(kw) ||
      (it.model || '').toLowerCase().includes(kw) ||
      (it.platform || '').toLowerCase().includes(kw)
    )
  })
})

const rowsWithMetrics = computed(() => {
  const mapped = filteredItems.value.map((item) => ({
    item,
    cost: computeEffectiveCost(item, customMultipliers[item.key], costBaseline.value)
  }))

  const dir = sortDesc.value ? -1 : 1
  mapped.sort((a, b) => {
    const va =
      sortKey.value === 'gross_profit'
        ? a.cost.grossProfit
        : a.item[sortKey.value]
    const vb =
      sortKey.value === 'gross_profit'
        ? b.cost.grossProfit
        : b.item[sortKey.value]
    if (va === vb) return 0
    return va > vb ? dir : -dir
  })
  return mapped
})

const computedSummary = computed(() => {
  let totalRequests = 0
  let promptTokens = 0
  let cacheReadTokens = 0
  let cacheCreationTokens = 0
  let estimatedUpstreamCacheReadTokens = 0
  let estimatedTransferredTokens = 0
  let estimatedTransferCostDelta = 0
  let estimatedCacheSavings = 0
  let totalCost = 0
  let actualCost = 0
  let accountCost = 0

  for (const r of rowsWithMetrics.value) {
    totalRequests += r.item.requests
    promptTokens += r.item.prompt_tokens
    cacheReadTokens += r.item.cache_read_tokens
    cacheCreationTokens += r.item.cache_creation_tokens
    estimatedUpstreamCacheReadTokens += r.item.estimated_upstream_cache_read_tokens
    estimatedTransferredTokens += r.item.estimated_transferred_tokens
    estimatedTransferCostDelta += r.item.estimated_transfer_cost_delta
    estimatedCacheSavings += r.item.estimated_cache_savings
    totalCost += r.item.total_cost
    actualCost += r.item.actual_cost
    accountCost += r.cost.accountCost
  }

  const grossProfit = actualCost - accountCost
  return {
    totalRequests,
    promptTokens,
    cacheReadTokens,
    cacheCreationTokens,
    billedCacheHitRate: promptTokens > 0 ? cacheReadTokens / promptTokens : 0,
    cacheWriteRatio: promptTokens > 0 ? cacheCreationTokens / promptTokens : 0,
    estimatedUpstreamHitRate: promptTokens > 0 ? estimatedUpstreamCacheReadTokens / promptTokens : 0,
    estimatedTransferredTokens,
    estimatedTransferCostDelta,
    estimatedCacheSavings,
    totalCost,
    actualCost,
    accountCost,
    grossProfit,
    grossMargin: actualCost > 0 ? grossProfit / actualCost : 0,
    effectiveGroupMultiplier: totalCost > 0 ? actualCost / totalCost : 0
  }
})

const toggleSort = (key: SortKey) => {
  if (sortKey.value === key) {
    sortDesc.value = !sortDesc.value
  } else {
    sortKey.value = key
    sortDesc.value = true
  }
}

const sortArrow = (key: SortKey) => {
  if (sortKey.value !== key) return ''
  return sortDesc.value ? '↓' : '↑'
}

const loadRowIntoSimulator = (item: ChannelCacheStatsItem, customMul?: number) => {
  selectedSimKey.value = item.key
  selectedSimLabel.value =
    groupBy.value === 'channel'
      ? item.channel_name
      : groupBy.value === 'model'
        ? `${item.account_name || `#${item.account_id}`} · ${item.model}`
        : item.account_name || `#${item.account_id}`
  const preset = buildSimulationFromRow(item, customMul)
  Object.assign(simInput, preset)
  targetHitRatePct.value = Number(Math.max(0, preset.upstreamCacheHitRate - 15).toFixed(1))
  solveHint.value = ''
  showSimulator.value = true
}

const simResult = computed(() => simulateCacheTransfer(simInput))

const applySolveByHitRate = () => {
  const solved = solveTransferRatioForTargetHitRate(simInput.upstreamCacheHitRate, targetHitRatePct.value)
  if (solved === null) {
    solveHint.value = '上游缓存率为 0%，无法反推'
    return
  }
  simInput.transferRatio = solved
  solveHint.value = `建议转出比例：${solved}%`
}

const applySolveByMargin = () => {
  const solved = solveTransferRatioForTargetMargin(simInput, targetMarginPct.value)
  if (solved === null) {
    solveHint.value = '即使 100% 转出仍达不到该目标毛利率，请调高对外倍率或降低采购倍率'
    return
  }
  simInput.transferRatio = solved
  solveHint.value = `建议转出比例：${solved}%`
}

const formatPct = (v: number) => `${(Number.isFinite(v) ? v * 100 : 0).toFixed(2)}%`
const formatMoney = (v: number) => (Number.isFinite(v) ? v.toFixed(4) : '0.0000')
const formatTokens = (n: number) => {
  if (!Number.isFinite(n) || n <= 0) return '0'
  if (n >= 1_000_000_000) return `${(n / 1_000_000_000).toFixed(2)}B`
  if (n >= 1_000_000) return `${(n / 1_000_000).toFixed(2)}M`
  if (n >= 1_000) return `${(n / 1_000).toFixed(1)}K`
  return String(Math.round(n))
}

watch(
  () => [props.groupId, props.accountId, props.model],
  () => {
    void reload()
  }
)

watch(
  () => [props.startDate, props.endDate],
  () => {
    if (selectedPeriod.value === 'custom') {
      void reload()
    }
  }
)

onMounted(() => {
  loadSavedMultipliers()
  void reload()
})

defineExpose({ reload })
</script>
