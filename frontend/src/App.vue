<script setup lang="ts">
import { computed, ref } from 'vue'
import KeyIdentity from './KeyIdentity.vue'
import {
  cleanup,
  type Cleanup,
  restrict,
  save,
  snapshot,
  test,
  type Policy,
  type Rule,
  type Snapshot,
} from './api/modules/guard'
const tabs = ['拦截记录', '规则库', '封禁管理']
const tab = ref(0),
  data = ref<Snapshot>(),
  draft = ref<Policy>(),
  busy = ref(false),
  notice = ref(''),
  error = ref('')
const key = ref(''),
  minutes = ref(30),
  sample = ref(''),
  filter = ref(''),
  transfer = ref(''),
  confirm = ref('')
const previousNames = ref(new Map<string, string>())
const expanded = ref<number>()
const pending = ref<Cleanup>()
const origins: Record<string, string> = {
  dialogue: '普通对话',
  agent: '子 Agent',
  reviewer: '疑似自动审批',
  classifier: '疑似审批分类',
  housekeeper: '疑似审批维护',
  other: '其他请求',
  unknown: '来源不明',
}
const sources: Record<string, string> = {
  input: 'input',
  messages: 'messages',
  contents: 'contents',
  prompt: 'prompt',
  search: '搜索词',
  format: '请求格式',
}
function applyCleanup(action: Cleanup) {
  const ledgerVersion = data.value!.ledgerVersion
  pending.value = undefined
  run(async () => {
    await cleanup(action, ledgerVersion)
    await load()
    notice.value = action === 'clear-events' ? '已清空记录和累计拦截次数' : '已解除全部暂停并清零处罚计数'
  })
}
const kinds = { keyword: '关键词', group: '组合词', regex: '正则' }
const categories = [
  '未成年人保护',
  '暴力极端主义',
  '武器风险',
  '网络滥用',
  '非法交易',
  '欺诈冒用',
  '隐私侵害',
  '自残诱导',
  '非自愿影像',
  '仇恨暴力',
  '安全措施',
  '赌博',
  '其他限制',
]
function category(c: string) {
  return c === 'FORMAT'
    ? '无法检查'
    : /^R(0[1-9]|1[0-3])$/.test(c)
      ? categories[Number(c.slice(1)) - 1]
      : c
}
const dirty = computed(
  () => JSON.stringify(data.value?.policy) !== JSON.stringify(draft.value),
)
const rows = computed(
  () =>
    draft.value?.rules.filter((r) =>
      [r.id, r.category, r.value, category(r.category)]
        .join(' ')
        .toLowerCase()
        .includes(filter.value.toLowerCase()),
    ) ?? [],
)
function keyName(id: string) {
  const names = data.value?.keyNames
  return names && Object.hasOwn(names, id) ? names[id] : undefined
}
function ranking(field: 'category' | 'key') {
  const totals = new Map<string, number>()
  for (const event of data.value?.ledger.events ?? []) {
    const label = field === 'category' ? category(event.category) : event.key
    totals.set(label, (totals.get(label) ?? 0) + 1)
  }
  return [...totals].sort((a, b) => b[1] - a[1]).slice(0, 5)
}
const date = (t: number) =>
  new Date(t * 1000).toLocaleString('zh-CN', { hour12: false })
async function run(fn: () => Promise<void>) {
  if (busy.value) return
  error.value = notice.value = ''
  busy.value = true
  try {
    await fn()
  } catch (e) {
    error.value = e instanceof Error ? e.message : '操作未完成'
  } finally {
    busy.value = false
  }
}
async function load() {
  pending.value = undefined
  const fresh = await snapshot()
  const previous = new Map<string, string>()
  if (!fresh.keyNamesComplete) {
    for (const id of Object.keys(fresh.ledger.bans)) {
      const name = keyName(id) || previousNames.value.get(id)
      if (name && !Object.hasOwn(fresh.keyNames, id)) previous.set(id, name)
    }
  }
  previousNames.value = previous
  expanded.value = undefined
  if (!dirty.value) {
    data.value = fresh
    draft.value = JSON.parse(JSON.stringify(fresh.policy))
  } else if (data.value) {
    Object.assign(data.value, {
      ledgerVersion: fresh.ledgerVersion,
      ledger: fresh.ledger,
      keyNames: fresh.keyNames,
      keyNamesComplete: fresh.keyNamesComplete,
      checked: fresh.checked,
      denied: fresh.denied,
      skipped: fresh.skipped,
    })
  }
}
function update() {
  run(async () => {
    const result = await save(draft.value!, data.value!.version)
    data.value!.version = result.version
    data.value!.policy = JSON.parse(JSON.stringify(draft.value))
    notice.value = '规则已保存，后续请求使用新版本'
  })
}
function preview() {
  run(async () => {
    const { hit } = await test(draft.value!, sample.value)
    notice.value = hit ? '命中规则 ' + hit : '未命中当前草稿'
  })
}
function action(id: string, duration: number) {
  run(async () => {
    await restrict(id, duration)
    key.value = ''
    confirm.value = ''
    await load()
    notice.value = duration ? '已暂停该 Key' : '已解除限制，计数已清零'
  })
}
function add() {
  filter.value = ''
  draft.value!.rules.unshift({
    id: 'L' + Date.now(),
    category: '自定义',
    kind: 'keyword',
    value: '',
    enabled: true,
  })
}
function remove(r: Rule) {
  const rules = draft.value!.rules
  rules.splice(rules.indexOf(r), 1)
}
function importRules() {
  run(async () => {
    const rules: Rule[] = JSON.parse(transfer.value)
    if (!Array.isArray(rules)) throw new Error('请粘贴 JSON 规则数组')
    const candidate = { ...draft.value!, rules }
    await test(candidate, '')
    draft.value = candidate
    filter.value = ''
    notice.value = '已替换草稿，保存后生效'
  })
}
run(load)
</script>

<template>
  <div class="bar">
    <nav aria-label="内容安全">
      <button
        v-for="(t, i) in tabs"
        :key="t"
        :aria-pressed="tab === i"
        @click="() => {
          pending = undefined
          expanded = undefined
          tab = i
          notice = error = confirm = ''
        }"
      >
        {{ t }}
      </button>
    </nav>
    <button :disabled="busy" @click="run(load)">
      {{ busy ? '处理中…' : '刷新' }}
    </button>
  </div>
  <p v-if="error" role="alert">{{ error }}</p>
  <p v-if="notice" role="status">{{ notice }}</p>
  <fieldset v-if="data && draft" :disabled="busy">
    <template v-if="tab === 0">
      <div class="metrics">
        <div
          v-for="(v, k) in {
            本进程检查: data.checked,
            本进程拒绝: data.denied,
            累计拦截事件: data.ledger.total,
            '暂停中的 Key': Object.keys(data.ledger.bans).length,
          }"
          :key="k"
        >
          {{ k }}<strong>{{ v.toLocaleString() }}</strong>
        </div>
      </div>
      <p v-if="data.skipped" role="alert">
        本进程有 {{ data.skipped }} 次因插件异常跳过检查并转发，请检查插件状态和存储
      </p>
      <div class="bar">
        <h2>最近拦截</h2>
        <span>最多 128 条 · 本地时间</span>
        <button v-if="data.ledger.total && !pending" @click="pending = 'clear-events'">清空拦截记录</button>
      </div>
      <div v-if="pending === 'clear-events'" class="line">
        <span>将删除所有 Key 的拦截记录并清零累计次数，保留处罚和进程统计</span>
        <button @click="pending = undefined">取消</button>
        <button @click="applyCleanup('clear-events')">确认清空记录</button>
      </div>
      <div v-if="data.ledger.events.length" class="summary">
        <div v-for="field of ['category', 'key'] as const" :key="field">
          <b
            >{{ field === 'category' ? '类别分布' : '拦截次数最多的 Key' }} · 前
            5 项</b
          >
          <div class="rank" v-for="[name, count] of ranking(field)" :key="name">
            <KeyIdentity v-if="field === 'key'" :id="name" :name="keyName(name)" />
            <span v-else>{{ name }}</span>
            <meter
              :value="count"
              :max="data.ledger.events.length"
              :aria-label="name"
            />{{ count }}
          </div>
        </div>
      </div>
      <div v-if="data.ledger.events.length" class="table">
        <table>
          <thead>
            <tr>
              <th>时间</th>
              <th>Key 名称 / ID</th>
              <th>模型</th>
              <th>类别 / 编号</th>
              <th>命中内容</th>
              <th>请求来源 / 命中字段</th>
              <th>处罚计数</th>
              <th>操作</th>
            </tr>
          </thead>
          <tbody>
            <template v-for="(e, i) in data.ledger.events" :key="i">
              <tr>
                <td>{{ date(e.at) }}</td>
                <td><KeyIdentity :id="e.key" :name="keyName(e.key)" /></td>
                <td>{{ e.model || '—' }}</td>
                <td>{{ category(e.category) }} · {{ e.rule }}</td>
                <td class="hit">
                  <template v-if="e.detail">
                    <small v-if="e.detail.kind !== 'keyword'">{{ kinds[e.detail.kind] }} · </small>{{ e.detail.value }}
                  </template>
                  <small v-else>{{ e.source === 'format' ? '格式异常' : '未保存' }}</small>
                </td>
                <td>
                  {{ e.origin ? origins[e.origin] ?? '来源不明' : '旧记录' }}
                  <div v-if="e.source"><small>{{ sources[e.source] ?? e.source }}</small></div>
                </td>
                <td>{{ e.counted ? '已计入' : '未计入' }}</td>
                <td>
                  <button
                    class="details-toggle"
                    :aria-expanded="expanded === i"
                    @click="expanded = expanded === i ? undefined : i"
                  >{{ expanded === i ? '收起' : '详情' }}</button>
                  <button
                    @click="() => {
                      expanded = undefined
                      key = e.key
                      tab = 2
                    }"
                  >
                    管理
                  </button>
                </td>
              </tr>
              <tr v-if="expanded === i">
                <td colspan="8" class="hit-detail">
                  <template v-if="e.detail">
                    <b>{{ kinds[e.detail.kind] }} · {{ e.rule }}</b>
                    <div>{{ e.detail.value }}</div>
                    <small v-if="e.detail.kind === 'group'">所有词均命中，片段仅定位第一项</small>
                    <template v-if="e.detail.context">
                      <small>命中上下文（规范化后）</small>
                      <div>{{ e.detail.context.before }}<mark>{{ e.detail.context.matched }}</mark>{{ e.detail.context.after }}</div>
                    </template>
                    <small v-else>这次拦截未保存上下文</small>
                  </template>
                  <template v-else>{{ e.source === 'format' ? '无法解析请求格式，没有命中词' : '此记录未保留详情，无法还原命中内容' }}</template>
                </td>
              </tr>
            </template>
          </tbody>
        </table>
      </div>
      <p v-else class="empty">暂无拦截记录</p>
    </template>
    <template v-else-if="tab === 1">
      <div class="bar">
        <h2>自动暂停</h2>
        <button
          v-if="dirty"
          @click="() => {
            draft = JSON.parse(JSON.stringify(data!.policy))
            notice = error = ''
          }"
        >
          撤销草稿</button
        ><button class="primary" :disabled="!dirty" @click="update">
          保存全部规则
        </button>
      </div>
      <div class="line limits">
        <label
          >窗口（分钟）<input
            type="number"
            v-model.number="draft.window"
            min="1"
            max="1440"
        /></label>
        <label
          >不同输入命中次数<input
            type="number"
            v-model.number="draft.threshold"
            min="1"
            max="20"
        /></label>
        <label
          >暂停（分钟）<input
            type="number"
            v-model.number="draft.duration"
            min="1"
            max="43200"
        /></label>
      </div>
      <div class="line">
        <label><input type="checkbox" v-model="draft.captureContext" aria-describedby="capture-hint" /> 保存命中上下文</label>
        <small id="capture-hint">命中部分最多 80 字，前后各 50 字，可能包含敏感信息。关闭后停止记录新片段，清空拦截记录可删除已有片段</small>
      </div>
      <div class="line">
        <input
          aria-label="测试文本"
          placeholder="在本地测试草稿，不记录输入"
          v-model="sample"
          @input="notice = ''"
        /><button :disabled="!sample" @click="preview">测试规则</button>
      </div>
      <details>
        <summary>批量导入 / 导出</summary>
        <textarea
          aria-label="规则 JSON"
          v-model="transfer"
          placeholder="粘贴 JSON 数组，导入将替换全部草稿"
          rows="5"
        />
        <div class="line">
          <button @click="transfer = JSON.stringify(draft.rules, null, 2)">
            生成可复制的 JSON</button
          ><button :disabled="!transfer" @click="importRules">
            导入并替换草稿
          </button>
        </div>
      </details>
      <div class="bar">
        <h2>规则库 · {{ rows.length }} 条{{ dirty ? '（未保存）' : '' }}</h2>
        <button @click="add">＋ 新增规则</button>
      </div>
      <input
        aria-label="搜索规则"
        v-model="filter"
        placeholder="按编号、分类或内容搜索"
      />
      <p>
        内置词条为示例，需按业务补充。组合词用 |
        分隔，各词同时出现时拦截。正则使用 Rust 语法
      </p>
      <datalist id="categories">
        <option
          v-for="(_, i) in categories"
          :key="i"
          :value="'R' + String(i + 1).padStart(2, '0')"
        >
          {{ categories[i] }}
        </option>
      </datalist>
      <div class="rule" v-for="(r, i) in rows" :key="i">
        <label><input type="checkbox" v-model="r.enabled" />启用</label>
        <input aria-label="规则编号" v-model="r.id" maxlength="48" />
        <label
          ><input
            aria-label="分类"
            v-model="r.category"
            list="categories"
          /><small v-if="category(r.category) !== r.category">{{
            category(r.category)
          }}</small></label
        >
        <select aria-label="匹配方式" v-model="r.kind">
          <option v-for="(label, value) in kinds" :key="value" :value="value">
            {{ label }}
          </option>
        </select>
        <input aria-label="规则内容" v-model="r.value" @input="notice = ''" />
        <button @click="remove(r)">移除</button>
      </div>
    </template>
    <template v-else>
      <h2>暂停 Key</h2>
      <b v-if="keyName(key)" class="selected-key">{{ keyName(key) }}</b>
      <p>仅限制本插件覆盖的请求。共用该 Key 的用户都会受到影响</p>
      <div class="line pause-form">
        <label>
          Key ID
          <input
            placeholder="输入 Client Key ID，不要填写密钥"
            v-model.trim="key"
          />
        </label>
        <label
          >暂停（分钟）
          <input type="number" v-model.number="minutes" min="1" max="43200"
        /></label>
        <button
          class="primary"
          :disabled="!key || !minutes"
          @click="action(key, minutes)"
        >
          暂停使用
        </button>
      </div>
      <div class="bar">
        <h2>暂停清单</h2>
        <button v-if="!pending" @click="pending = 'reset-penalties'">重置全部处罚</button>
      </div>
      <div v-if="pending === 'reset-penalties'" class="line">
        <span>将解除所有 Key 的手动和自动暂停，清零违规计数，保留拦截记录</span>
        <button @click="pending = undefined">取消</button>
        <button @click="applyCleanup('reset-penalties')">确认重置处罚</button>
      </div>
      <div class="bar" v-for="(until, id) in data.ledger.bans" :key="id">
        <div>
          <KeyIdentity :id="String(id)" :name="keyName(String(id)) || previousNames.get(String(id))" />
          <small v-if="!keyName(String(id))">
            {{ previousNames.has(String(id)) ? '上次查询的名称' : data.keyNamesComplete ? '未命名或已删除' : '名称查询失败，请刷新' }}
          </small>
        </div>
        <span>{{ date(until) }} 恢复</span>
        <button
          @click="
            confirm === id ? action(String(id), 0) : (confirm = String(id))
          "
        >
          {{ confirm === id ? '确认解除并清零计数' : '解除限制' }}
        </button>
      </div>
      <p v-if="!Object.keys(data.ledger.bans).length" class="empty">
        当前无暂停中的 Key
      </p>
    </template>
  </fieldset>
</template>
