<template>
  <div class="space-y-4 p-4 sm:p-5">
    <!-- 顶部总开关提示栏 -->
    <div
      class="flex flex-wrap items-center justify-between gap-3 rounded-xl border px-4 py-3 transition-colors"
      :class="snapshot.enabled
        ? 'border-emerald-200 bg-emerald-50/70 dark:border-emerald-800/60 dark:bg-emerald-950/30'
        : 'border-gray-200 bg-gray-100/80 dark:border-dark-600 dark:bg-dark-800/80'"
    >
      <div class="flex items-center gap-2.5">
        <span
          class="inline-block h-2.5 w-2.5 rounded-full"
          :class="snapshot.enabled ? 'bg-emerald-500' : 'bg-gray-400'"
        />
        <div>
          <div class="text-sm font-medium text-gray-900 dark:text-gray-100">
            自动换盐逃逸：{{ snapshot.enabled ? '已开启' : '已手动关闭' }}
          </div>
          <div class="text-xs text-gray-500 dark:text-gray-400">
            {{
              snapshot.enabled
                ? '正在监控所有 OpenAI APIKey 号池账号，异常时自动换盐逃离慢/降智号（持久化保存）'
                : '当前已暂停所有会话换盐改写与自动触发；点击右侧开关可随时恢复'
            }}
          </div>
        </div>
      </div>
      <button
        type="button"
        role="switch"
        :aria-checked="snapshot.enabled"
        :disabled="toggling"
        class="relative inline-flex h-6 w-11 shrink-0 cursor-pointer rounded-full border-2 border-transparent transition-colors duration-200 ease-in-out focus:outline-none focus:ring-2 focus:ring-primary-500 focus:ring-offset-2 disabled:opacity-50 dark:focus:ring-offset-dark-900"
        :class="snapshot.enabled ? 'bg-emerald-500' : 'bg-gray-300 dark:bg-dark-600'"
        @click="handleToggleEnabled"
      >
        <span
          class="pointer-events-none inline-block h-5 w-5 transform rounded-full bg-white shadow ring-0 transition duration-200 ease-in-out"
          :class="snapshot.enabled ? 'translate-x-5' : 'translate-x-0'"
        />
      </button>
    </div>

    <!-- 顶部统计卡 -->
    <div class="grid grid-cols-2 gap-3 lg:grid-cols-4">
      <div class="rounded-xl border border-gray-200 bg-gray-50/70 p-3.5 dark:border-dark-700 dark:bg-dark-800/70">
        <div class="text-xs text-gray-500 dark:text-gray-400">累计触发换盐</div>
        <div class="mt-1 text-2xl font-semibold text-gray-900 dark:text-white">{{ snapshot.total_events }}</div>
        <div class="mt-0.5 text-[11px] text-gray-400">内存保留最新 500 条</div>
      </div>
      <div class="rounded-xl border border-gray-200 bg-gray-50/70 p-3.5 dark:border-dark-700 dark:bg-dark-800/70">
        <div class="text-xs text-gray-500 dark:text-gray-400">活跃换盐会话</div>
        <div class="mt-1 text-2xl font-semibold text-primary-600 dark:text-primary-400">{{ snapshot.active_repinned_sessions }}</div>
        <div class="mt-0.5 text-[11px] text-gray-400">已逃离原号（TTL 2h）</div>
      </div>
      <div class="rounded-xl border border-gray-200 bg-gray-50/70 p-3.5 dark:border-dark-700 dark:bg-dark-800/70">
        <div class="text-xs text-gray-500 dark:text-gray-400">掉缓存 / 慢首字逃逸</div>
        <div class="mt-1 text-2xl font-semibold text-amber-600 dark:text-amber-400">{{ qualityRepinCount }}</div>
        <div class="mt-0.5 text-[11px] text-gray-400">疑似降智或切冷号触发</div>
      </div>
      <div class="rounded-xl border border-gray-200 bg-gray-50/70 p-3.5 dark:border-dark-700 dark:bg-dark-800/70">
        <div class="text-xs text-gray-500 dark:text-gray-400">上游故障 / 手动强切</div>
        <div class="mt-1 text-2xl font-semibold text-rose-600 dark:text-rose-400">{{ errorOrManualCount }}</div>
        <div class="mt-0.5 text-[11px] text-gray-400">502/503/524/429 或 Header</div>
      </div>
    </div>

    <!-- 工具栏：按账号筛选 + 自动刷新 + 手动刷新 + 清空 -->
    <div class="flex flex-wrap items-center justify-between gap-3 border-b border-gray-100 pb-3 dark:border-dark-700/60">
      <div class="flex flex-wrap items-center gap-2">
        <button
          type="button"
          class="rounded-full px-3 py-1 text-xs font-medium transition-colors"
          :class="selectedAccountId === null
            ? 'bg-primary-600 text-white'
            : 'bg-gray-100 text-gray-600 hover:bg-gray-200 dark:bg-dark-700 dark:text-gray-300 dark:hover:bg-dark-600'"
          @click="selectAccount(null)"
        >
          全部渠道
        </button>
        <button
          v-for="acc in snapshot.accounts"
          :key="acc.account_id"
          type="button"
          class="rounded-full px-3 py-1 text-xs font-medium transition-colors"
          :class="selectedAccountId === acc.account_id
            ? 'bg-primary-600 text-white'
            : 'bg-gray-100 text-gray-600 hover:bg-gray-200 dark:bg-dark-700 dark:text-gray-300 dark:hover:bg-dark-600'"
          @click="selectAccount(acc.account_id)"
        >
          {{ acc.account_name || `#${acc.account_id}` }}
          <span class="ml-1 opacity-75">({{ acc.count }})</span>
        </button>
      </div>

      <div class="flex items-center gap-2">
        <label class="inline-flex cursor-pointer items-center gap-1.5 text-xs text-gray-600 dark:text-gray-300">
          <input
            v-model="autoRefresh"
            type="checkbox"
            class="h-3.5 w-3.5 rounded border-gray-300 text-primary-600 focus:ring-primary-500"
          />
          <span>每 10s 自动刷新</span>
        </label>
        <button
          type="button"
          class="btn btn-secondary px-2.5 py-1.5 text-xs"
          :disabled="loading"
          @click="load()"
        >
          <Icon name="refresh" size="xs" :class="{ 'animate-spin': loading }" />
          <span class="ml-1">刷新</span>
        </button>
        <button
          v-if="snapshot.events.length > 0"
          type="button"
          class="btn btn-secondary px-2.5 py-1.5 text-xs text-rose-600 hover:text-rose-700 dark:text-rose-400"
          :disabled="clearing"
          @click="clearHistory"
        >
          清空记录
        </button>
      </div>
    </div>

    <!-- 空状态 -->
    <div
      v-if="!loading && snapshot.events.length === 0"
      class="rounded-xl border border-dashed border-gray-200 py-12 text-center dark:border-dark-700"
    >
      <div class="text-sm font-medium text-gray-700 dark:text-gray-200">暂未触发自动换盐逃逸</div>
      <div class="mx-auto mt-2 max-w-xl text-xs leading-relaxed text-gray-500 dark:text-gray-400">
        当前已对所有 OpenAI APIKey 号池模式账号（如 aico7.cc、shuxin79.top）开启监控：
        当同一会话出现「≥80K 大上下文 0 缓存 + 首字 ≥20s」、或连续 2 轮「首字 ≥25s 且低输出/低 TPS」、或上游 503/502/429 时，将自动改写会话标识逃离降智号并在此展示明细。
      </div>
    </div>

    <!-- 明细表 -->
    <div v-else class="overflow-x-auto">
      <table class="min-w-full divide-y divide-gray-200 text-left text-xs dark:divide-dark-700">
        <thead class="bg-gray-50 text-gray-500 dark:bg-dark-800/80 dark:text-gray-400">
          <tr>
            <th class="whitespace-nowrap px-3 py-2.5 font-medium">触发时间</th>
            <th class="whitespace-nowrap px-3 py-2.5 font-medium">上游渠道</th>
            <th class="whitespace-nowrap px-3 py-2.5 font-medium">API Key / 模型</th>
            <th class="whitespace-nowrap px-3 py-2.5 font-medium">会话代际</th>
            <th class="whitespace-nowrap px-3 py-2.5 font-medium">触发原因</th>
            <th class="whitespace-nowrap px-3 py-2.5 font-medium">触发时现场指标</th>
            <th class="whitespace-nowrap px-3 py-2.5 font-medium">上游请求 ID（可给站长踢号）</th>
          </tr>
        </thead>
        <tbody class="divide-y divide-gray-100 bg-white dark:divide-dark-700/60 dark:bg-dark-900/30">
          <tr
            v-for="ev in snapshot.events"
            :key="ev.id"
            class="hover:bg-gray-50/80 dark:hover:bg-dark-800/50"
          >
            <td class="whitespace-nowrap px-3 py-2.5 font-mono text-gray-700 dark:text-gray-300">
              {{ formatTime(ev.created_at) }}
            </td>
            <td class="whitespace-nowrap px-3 py-2.5">
              <div class="font-medium text-gray-900 dark:text-gray-100">{{ ev.account_name || '-' }}</div>
              <div class="font-mono text-[11px] text-gray-400">#{{ ev.account_id }}</div>
            </td>
            <td class="whitespace-nowrap px-3 py-2.5">
              <div class="font-medium text-gray-800 dark:text-gray-200">
                {{ ev.api_key_name || `Key #${ev.api_key_id}` }}
              </div>
              <div class="font-mono text-[11px] text-gray-500 dark:text-gray-400">{{ ev.model || '-' }}</div>
            </td>
            <td class="whitespace-nowrap px-3 py-2.5">
              <span class="inline-flex items-center rounded-md bg-indigo-50 px-2 py-0.5 font-mono text-[11px] font-medium text-indigo-700 dark:bg-indigo-900/30 dark:text-indigo-300">
                gen {{ Math.max(0, ev.generation - 1) }} → {{ ev.generation }}
              </span>
              <div class="mt-0.5 font-mono text-[11px] text-gray-400" :title="ev.session_hash">
                {{ ev.session_hash ? ev.session_hash.slice(0, 12) : '-' }}
              </div>
            </td>
            <td class="whitespace-nowrap px-3 py-2.5">
              <span
                class="inline-flex items-center rounded-full px-2.5 py-0.5 text-[11px] font-medium"
                :class="reasonBadgeClass(ev.reason)"
              >
                {{ reasonLabel(ev.reason) }}
              </span>
            </td>
            <td class="whitespace-nowrap px-3 py-2.5 font-mono text-[11px] text-gray-600 dark:text-gray-300">
              <template v-if="ev.status_code">
                <span class="text-rose-600 dark:text-rose-400">HTTP {{ ev.status_code }}</span>
              </template>
              <template v-else-if="ev.reason === 'manual_header'">
                <span class="text-gray-400">X-Sub2API-Repin: 1</span>
              </template>
              <template v-else>
                <div>
                  入 {{ formatNum(ev.input_tokens) }} / 缓 {{ formatNum(ev.cache_read_tokens) }} / 出 {{ formatNum(ev.output_tokens) }}
                </div>
                <div class="text-gray-400">
                  首字 {{ formatSec(ev.first_token_ms) }} · 总 {{ formatSec(ev.duration_ms) }}
                </div>
              </template>
            </td>
            <td class="whitespace-nowrap px-3 py-2.5">
              <div v-if="ev.upstream_request_id" class="flex items-center gap-1.5">
                <span
                  class="max-w-[200px] truncate font-mono text-[11px] text-gray-700 dark:text-gray-300"
                  :title="ev.upstream_request_id"
                >
                  {{ ev.upstream_request_id }}
                </span>
                <button
                  type="button"
                  class="rounded bg-gray-100 px-1.5 py-0.5 text-[11px] text-gray-600 hover:bg-gray-200 dark:bg-dark-700 dark:text-gray-300 dark:hover:bg-dark-600"
                  @click="copyId(ev.upstream_request_id)"
                >
                  {{ copiedId === ev.upstream_request_id ? '已复制' : '复制' }}
                </button>
              </div>
              <span v-else class="text-gray-400">-</span>
            </td>
          </tr>
        </tbody>
      </table>
    </div>
  </div>
</template>

<script setup lang="ts">
import { ref, computed, onMounted, onUnmounted, watch } from 'vue'
import { adminUsageAPI } from '@/api/admin/usage'
import type { SessionRepinSnapshot } from '@/api/admin/usage'
import { useAppStore } from '@/stores/app'
import Icon from '@/components/icons/Icon.vue'

const emit = defineEmits<{
  (e: 'update:total', count: number): void
  (e: 'update:enabled', enabled: boolean): void
}>()

const appStore = useAppStore()
const loading = ref(false)
const clearing = ref(false)
const toggling = ref(false)
const autoRefresh = ref(true)
const selectedAccountId = ref<number | null>(null)
const copiedId = ref<string | null>(null)
let refreshTimer: number | null = null

const snapshot = ref<SessionRepinSnapshot>({
  enabled: true,
  total_events: 0,
  active_repinned_sessions: 0,
  reason_counts: {},
  accounts: [],
  events: []
})

const qualityRepinCount = computed(() => {
  const r = snapshot.value.reason_counts || {}
  return (
    (r.big_context_cache_drop_and_slow_ttfb || 0) +
    (r.consecutive_slow_low_output || 0) +
    (r.consecutive_big_context_cache_drop || 0)
  )
})

const errorOrManualCount = computed(() => {
  return Math.max(0, (snapshot.value.total_events || 0) - qualityRepinCount.value)
})

const load = async () => {
  loading.value = true
  try {
    const res = await adminUsageAPI.listSessionRepins({
      account_id: selectedAccountId.value ?? undefined,
      limit: 200
    })
    snapshot.value = {
      enabled: res?.enabled ?? true,
      total_events: res?.total_events ?? 0,
      active_repinned_sessions: res?.active_repinned_sessions ?? 0,
      reason_counts: res?.reason_counts ?? {},
      accounts: res?.accounts ?? [],
      events: res?.events ?? []
    }
    emit('update:enabled', snapshot.value.enabled)
    if (selectedAccountId.value === null) {
      emit('update:total', snapshot.value.total_events)
    }
  } catch (err) {
    console.error('Failed to load session repins:', err)
    appStore.showError('加载自动换盐记录失败')
  } finally {
    loading.value = false
  }
}

const selectAccount = (accountId: number | null) => {
  selectedAccountId.value = accountId
  void load()
}

const handleToggleEnabled = async () => {
  if (toggling.value) return
  const next = !snapshot.value.enabled
  toggling.value = true
  try {
    const res = await adminUsageAPI.toggleSessionRepins(next)
    snapshot.value.enabled = res?.enabled ?? next
    emit('update:enabled', snapshot.value.enabled)
    appStore.showSuccess(
      snapshot.value.enabled ? '已开启自动换盐逃逸' : '已关闭自动换盐逃逸（重启后保持关闭）'
    )
  } catch (err) {
    console.error('Failed to toggle session repins:', err)
    appStore.showError('切换自动换盐开关失败')
  } finally {
    toggling.value = false
  }
}

const clearHistory = async () => {
  clearing.value = true
  try {
    await adminUsageAPI.clearSessionRepins()
    appStore.showSuccess('已清空展示记录（不影响活跃会话逃逸状态）')
    selectedAccountId.value = null
    await load()
  } catch (err) {
    console.error('Failed to clear session repins:', err)
    appStore.showError('清空失败')
  } finally {
    clearing.value = false
  }
}

const copyId = async (text: string) => {
  try {
    await navigator.clipboard.writeText(text)
    copiedId.value = text
    appStore.showSuccess('已复制上游请求 ID')
    window.setTimeout(() => {
      if (copiedId.value === text) copiedId.value = null
    }, 1500)
  } catch {
    appStore.showError('复制失败，请手动选择复制')
  }
}

const reasonLabel = (reason: string): string => {
  switch (reason) {
    case 'big_context_cache_drop_and_slow_ttfb':
      return '掉缓存 + 慢首字'
    case 'consecutive_slow_low_output':
      return '连续慢且低输出'
    case 'consecutive_big_context_cache_drop':
      return '连续大上下文掉缓存'
    case 'upstream_503_serverless_unavailable':
      return '上游 503 路由不可用'
    case 'manual_header':
      return '手动强切'
    default:
      if (reason.startsWith('upstream_http_')) {
        return `上游连续 ${reason.replace('upstream_http_', '')}`
      }
      return reason
  }
}

const reasonBadgeClass = (reason: string): string => {
  switch (reason) {
    case 'big_context_cache_drop_and_slow_ttfb':
      return 'bg-amber-100 text-amber-800 dark:bg-amber-900/40 dark:text-amber-300'
    case 'consecutive_slow_low_output':
    case 'consecutive_big_context_cache_drop':
      return 'bg-orange-100 text-orange-800 dark:bg-orange-900/40 dark:text-orange-300'
    case 'manual_header':
      return 'bg-blue-100 text-blue-800 dark:bg-blue-900/40 dark:text-blue-300'
    default:
      return 'bg-rose-100 text-rose-800 dark:bg-rose-900/40 dark:text-rose-300'
  }
}

const formatTime = (iso: string): string => {
  if (!iso) return '-'
  const d = new Date(iso)
  if (Number.isNaN(d.getTime())) return iso
  const pad = (n: number) => String(n).padStart(2, '0')
  return `${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`
}

const formatNum = (n?: number): string => {
  if (n == null) return '0'
  return n.toLocaleString()
}

const formatSec = (ms?: number): string => {
  if (!ms) return '-'
  return `${(ms / 1000).toFixed(2)}s`
}

const setupAutoRefresh = () => {
  if (refreshTimer !== null) {
    window.clearInterval(refreshTimer)
    refreshTimer = null
  }
  if (autoRefresh.value) {
    refreshTimer = window.setInterval(() => {
      void load()
    }, 10000)
  }
}

watch(autoRefresh, setupAutoRefresh)

onMounted(() => {
  void load()
  setupAutoRefresh()
})

onUnmounted(() => {
  if (refreshTimer !== null) {
    window.clearInterval(refreshTimer)
    refreshTimer = null
  }
})

defineExpose({ reload: load })
</script>
