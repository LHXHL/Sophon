<script setup lang="ts">
import { computed, onMounted, onUnmounted, reactive, ref } from 'vue'

import { apiDelete, apiDownload, apiGet, apiPost, apiPut } from '../api/client'
import DataPagination from '../components/DataPagination.vue'
import PageTitleRobot from '../components/PageTitleRobot.vue'
import { useI18n } from '../i18n'
import { useAuthStore } from '../stores/auth'

const { t } = useI18n()
const auth = useAuthStore()

interface FingerprintDefinition {
  name: string
  rules: string[]
  enabled: boolean
  priority: number
  category: string
  version: string
  updatedAt: string
}

interface ListResponse {
  items: FingerprintDefinition[]
  total: number
  page: number
  pageSize: number
  totalPages: number
  categories?: string[]
}

interface RematchState {
  running: boolean
  projectId?: string
  total: number
  processed: number
  matched: number
  requeued: number
  error?: string
  startedAt?: string
  finishedAt?: string
}

interface FingerprintEditor {
  originalName: string
  name: string
  rulesText: string
  enabled: boolean
  priority: number
  category: string
}

interface FingerprintObservation {
  title: string
  header: string
  body: string
  server: string
  status_code: number
  content_type: string
  protocol: string
  path: string
  port: number
  body_hash: string
  icon_hash: string
  cert: string
  banner: string
  technologiesText: string
}

const items = ref<FingerprintDefinition[]>([])
const loading = ref(false)
const saving = ref(false)
const error = ref('')
const notice = ref('')
const categoryOptions = ref<string[]>([])
const editor = ref<FingerprintEditor | null>(null)
const importOpen = ref(false)
const importYAML = ref('')
const importReplace = ref(false)
const deleteTarget = ref<FingerprintDefinition | null>(null)
const testOpen = ref(false)
const testResult = ref<{ matched: boolean; fields: string[] } | null>(null)
const rematch = ref<RematchState | null>(null)
let rematchTimer: number | undefined

const observation = reactive<FingerprintObservation>({
  title: '',
  header: '',
  body: '',
  server: '',
  status_code: 200,
  content_type: 'text/html',
  protocol: 'https',
  path: '/',
  port: 443,
  body_hash: '',
  icon_hash: '',
  cert: '',
  banner: '',
  technologiesText: '',
})

const filters = reactive({
  query: '',
  category: '',
  enabled: '',
})

const pagination = reactive({
  page: 1,
  pageSize: 20,
  total: 0,
  totalPages: 1,
})

const canWrite = computed(() => auth.hasPermission('asset:write'))
const canDelete = computed(() => auth.hasPermission('asset:delete'))
const rematchLabel = computed(() => {
  const state = rematch.value
  if (!state) {
    return ''
  }
  if (state.error) {
    return t('fingerprint.rematchFailed')
  }
  if (state.running) {
    return t('fingerprint.rematchRunning')
  }
  if (state.finishedAt) {
    return t('fingerprint.rematchComplete')
  }
  return t('fingerprint.rematchStarted')
})

function formatTime(value: string) {
  return value ? new Date(value).toLocaleString('zh-CN', { hour12: false }) : '-'
}

function rulesForEditor(item: FingerprintDefinition) {
  return item.rules.join('\n')
}

function openCreate() {
  editor.value = {
    originalName: '',
    name: '',
    rulesText: '',
    enabled: true,
    priority: 50,
    category: '',
  }
  testResult.value = null
}

function openEdit(item: FingerprintDefinition) {
  editor.value = {
    originalName: item.name,
    name: item.name,
    rulesText: rulesForEditor(item),
    enabled: item.enabled,
    priority: item.priority,
    category: item.category,
  }
  testResult.value = null
}

function closeEditor() {
  if (!saving.value) {
    editor.value = null
    testOpen.value = false
    testResult.value = null
  }
}

function editorRules() {
  return (editor.value?.rulesText ?? '')
    .split('\n')
    .map((line) => line.trim())
    .filter(Boolean)
}

async function load(resetPage = false) {
  if (resetPage) {
    pagination.page = 1
  }
  loading.value = true
  error.value = ''
  try {
    const query = new URLSearchParams({
      page: String(pagination.page),
      page_size: String(pagination.pageSize),
      query: filters.query.trim(),
      category: filters.category,
      enabled: filters.enabled,
    })
    const response = await apiGet<ListResponse>(`/fingerprints?${query.toString()}`)
    items.value = response.items ?? []
    categoryOptions.value = response.categories ?? []
    pagination.total = response.total ?? 0
    pagination.totalPages = response.totalPages ?? 1
    if (pagination.page > pagination.totalPages) {
      pagination.page = pagination.totalPages
      await load()
    }
  } catch (err) {
    error.value = err instanceof Error ? err.message : t('fingerprint.loadFailed')
  } finally {
    loading.value = false
  }
}

async function save() {
  const current = editor.value
  if (!current || saving.value) {
    return
  }
  const name = current.name.trim()
  const rules = editorRules()
  if (!name || !rules.length) {
    error.value = t('fingerprint.nameRulesRequired')
    return
  }
  saving.value = true
  error.value = ''
  notice.value = ''
  try {
    const payload = {
      name,
      rules,
      enabled: current.enabled,
      priority: Number(current.priority) || 50,
      category: current.category.trim(),
    }
    if (current.originalName) {
      await apiPut(`/fingerprints/${encodeURIComponent(current.originalName)}`, payload)
    } else {
      await apiPost('/fingerprints', payload)
    }
    notice.value = t('fingerprint.saved')
    editor.value = null
    await load(Boolean(current.originalName === ''))
    await loadRematchStatus()
  } catch (err) {
    error.value = err instanceof Error ? err.message : t('message.operationFailed')
  } finally {
    saving.value = false
  }
}

async function remove() {
  if (!deleteTarget.value || !canDelete.value) {
    return
  }
  const target = deleteTarget.value
  error.value = ''
  try {
    await apiDelete(`/fingerprints/${encodeURIComponent(target.name)}`)
    deleteTarget.value = null
    notice.value = t('fingerprint.deleted')
    await load()
  } catch (err) {
    error.value = err instanceof Error ? err.message : t('message.operationFailed')
  }
}

async function doImport() {
  if (!importYAML.value.trim()) {
    error.value = t('fingerprint.yamlRequired')
    return
  }
  saving.value = true
  error.value = ''
  try {
    const response = await apiPost<{ imported: number; skippedRules: number }>('/fingerprints/import', {
      yaml: importYAML.value,
      replace: importReplace.value,
    })
    importOpen.value = false
    importYAML.value = ''
    importReplace.value = false
    notice.value = [
      t('fingerprint.importDone', { count: response.imported }),
      response.skippedRules
        ? t('fingerprint.importSkipped', { count: response.skippedRules })
        : '',
    ].filter(Boolean).join(' ')
    await load(true)
    await loadRematchStatus()
  } catch (err) {
    error.value = err instanceof Error ? err.message : t('message.operationFailed')
  } finally {
    saving.value = false
  }
}

async function doExport() {
  error.value = ''
  try {
    const result = await apiDownload('/fingerprints/export')
    const link = document.createElement('a')
    link.href = URL.createObjectURL(result.blob)
    link.download = result.filename || 'finger.yaml'
    document.body.appendChild(link)
    link.click()
    link.remove()
    URL.revokeObjectURL(link.href)
  } catch (err) {
    error.value = err instanceof Error ? err.message : t('message.operationFailed')
  }
}

async function runTest() {
  const current = editor.value
  if (!current) {
    return
  }
  error.value = ''
  testResult.value = null
  try {
    const response = await apiPost<{
      matched: boolean
      match?: { matchedFields?: string[] }
    }>('/fingerprints/test', {
      name: current.originalName || current.name,
      rules: editorRules(),
      enabled: current.enabled,
      priority: current.priority,
      category: current.category,
      observation: {
        ...observation,
        technologies: observation.technologiesText
          .split(',')
          .map((value) => value.trim())
          .filter(Boolean),
      },
    })
    testResult.value = {
      matched: response.matched,
      fields: response.match?.matchedFields ?? [],
    }
  } catch (err) {
    error.value = err instanceof Error ? err.message : t('message.operationFailed')
  }
}

async function loadRematchStatus() {
  try {
    rematch.value = await apiGet<RematchState | null>('/fingerprints/rematch')
    if (rematch.value?.running && !rematchTimer) {
      rematchTimer = window.setInterval(() => void loadRematchStatus(), 2000)
    } else if (!rematch.value?.running && rematchTimer) {
      window.clearInterval(rematchTimer)
      rematchTimer = undefined
    }
  } catch {
    // Status polling must not hide the main page.
  }
}

async function startRematch() {
  error.value = ''
  try {
    rematch.value = await apiPost<RematchState>('/fingerprints/rematch', {})
    notice.value = t('fingerprint.rematchStarted')
    await loadRematchStatus()
  } catch (err) {
    error.value = err instanceof Error ? err.message : t('message.operationFailed')
  }
}

function applyFilters() {
  void load(true)
}

function resetFilters() {
  filters.query = ''
  filters.category = ''
  filters.enabled = ''
  void load(true)
}

function changePage(page: number) {
  pagination.page = page
  void load()
}

function changePageSize(pageSize: number) {
  pagination.pageSize = pageSize
  pagination.page = 1
  void load()
}

onMounted(() => {
  void load()
  void loadRematchStatus()
})

onUnmounted(() => {
  if (rematchTimer) {
    window.clearInterval(rematchTimer)
  }
})
</script>

<template>
  <section class="page fingerprint-page factory-page">
    <header class="page-header fingerprint-header">
      <div class="page-heading-with-robot">
        <PageTitleRobot tone="mint" />
        <div>
          <p class="eyebrow">HTTP FINGERPRINT REGISTRY</p>
          <h1>{{ t('fingerprint.title') }}</h1>
          <p class="fingerprint-subtitle">{{ t('fingerprint.subtitle') }}</p>
        </div>
      </div>
      <div class="fingerprint-header-actions">
        <button class="button" type="button" @click="importOpen = true">{{ t('fingerprint.import') }}</button>
        <button class="button" type="button" @click="doExport">{{ t('fingerprint.export') }}</button>
        <button class="button" type="button" :disabled="!canWrite || rematch?.running" @click="startRematch">
          {{ rematch?.running ? t('fingerprint.rematchRunning') : t('fingerprint.rematch') }}
        </button>
        <button v-if="canWrite" class="button fingerprint-primary" type="button" @click="openCreate">
          {{ t('fingerprint.create') }}
        </button>
      </div>
    </header>

    <div v-if="error" class="alert error">{{ error }}</div>
    <div v-if="notice" class="alert ok">{{ notice }}</div>
    <div v-if="rematch" class="fingerprint-rematch-strip">
      <span>{{ rematchLabel }}</span>
      <b>{{ t('fingerprint.progress', {
        processed: rematch.processed,
        total: rematch.total,
        matched: rematch.matched,
        requeued: rematch.requeued,
      }) }}</b>
      <small v-if="rematch.error">{{ rematch.error }}</small>
    </div>

    <section class="fingerprint-filter-bar">
      <label>
        <svg viewBox="0 0 24 24" aria-hidden="true"><circle cx="11" cy="11" r="6" /><path d="m16 16 4 4" /></svg>
        <input v-model="filters.query" type="search" :placeholder="t('fingerprint.searchPlaceholder')" @keyup.enter="applyFilters" />
      </label>
      <select v-model="filters.category" :aria-label="t('fingerprint.category')" @change="applyFilters">
        <option value="">{{ t('fingerprint.allCategories') }}</option>
        <option v-for="category in categoryOptions" :key="category" :value="category">{{ category }}</option>
      </select>
      <select v-model="filters.enabled" :aria-label="t('fingerprint.status')" @change="applyFilters">
        <option value="">{{ t('fingerprint.allStatus') }}</option>
        <option value="true">{{ t('fingerprint.enabled') }}</option>
        <option value="false">{{ t('fingerprint.disabled') }}</option>
      </select>
      <button class="button" type="button" @click="applyFilters">{{ t('common.query') }}</button>
      <button class="button compact" type="button" @click="resetFilters">{{ t('common.reset') }}</button>
    </section>

    <section class="fingerprint-table-section">
      <div v-if="loading && !items.length" class="fingerprint-empty">{{ t('common.loading') }}</div>
      <div v-else-if="!items.length" class="fingerprint-empty">{{ t('fingerprint.empty') }}</div>
      <div v-else class="fingerprint-table-wrap">
        <table class="fingerprint-table">
          <thead>
            <tr>
              <th>{{ t('fingerprint.name') }}</th>
              <th>{{ t('fingerprint.category') }}</th>
              <th>{{ t('fingerprint.rules') }}</th>
              <th>{{ t('fingerprint.priority') }}</th>
              <th>{{ t('fingerprint.status') }}</th>
              <th>{{ t('fingerprint.updatedAt') }}</th>
              <th>{{ t('fingerprint.actions') }}</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="item in items" :key="item.name">
              <td>
                <strong>{{ item.name }}</strong>
                <small>{{ item.version.slice(0, 12) }}</small>
              </td>
              <td><span class="fingerprint-category">{{ item.category || '-' }}</span></td>
              <td>
                <div class="fingerprint-rule-list">
                  <code v-for="rule in item.rules.slice(0, 2)" :key="rule">{{ rule }}</code>
                  <small v-if="item.rules.length > 2">+{{ item.rules.length - 2 }}</small>
                </div>
              </td>
              <td><span class="fingerprint-priority">{{ item.priority }}</span></td>
              <td>
                <span class="fingerprint-state" :class="{ enabled: item.enabled }">
                  {{ item.enabled ? t('fingerprint.enabled') : t('fingerprint.disabled') }}
                </span>
              </td>
              <td class="fingerprint-time">{{ formatTime(item.updatedAt) }}</td>
              <td>
                <div class="fingerprint-row-actions">
                  <button v-if="canWrite" class="button compact" type="button" @click="openEdit(item)">{{ t('common.edit') }}</button>
                  <button v-if="canDelete" class="button compact danger" type="button" @click="deleteTarget = item">{{ t('common.delete') }}</button>
                </div>
              </td>
            </tr>
          </tbody>
        </table>
      </div>
      <DataPagination
        :total="pagination.total"
        :page="pagination.page"
        :page-size="pagination.pageSize"
        :total-pages="pagination.totalPages"
        :disabled="loading"
        @page-change="changePage"
        @page-size-change="changePageSize"
      />
    </section>

    <Teleport to="body">
      <div v-if="editor" class="fingerprint-layer" @click.self="closeEditor">
        <aside class="fingerprint-dialog fingerprint-editor-dialog" role="dialog" aria-modal="true">
          <header>
            <div>
              <span class="fingerprint-code">RULE COMPOSER</span>
              <h2>{{ editor.originalName ? t('fingerprint.editTitle') : t('fingerprint.createTitle') }}</h2>
            </div>
            <button type="button" @click="closeEditor"><svg viewBox="0 0 24 24"><path d="m6 6 12 12M18 6 6 18" /></svg></button>
          </header>
          <div class="fingerprint-form">
            <label class="fingerprint-field-wide">
              <span>{{ t('fingerprint.name') }}</span>
              <input v-model="editor.name" :disabled="Boolean(editor.originalName)" :placeholder="t('fingerprint.namePlaceholder')" />
            </label>
            <label>
              <span>{{ t('fingerprint.category') }}</span>
              <input v-model="editor.category" :placeholder="t('fingerprint.categoryPlaceholder')" />
            </label>
            <label>
              <span>{{ t('fingerprint.priority') }}</span>
              <input v-model.number="editor.priority" type="number" min="1" max="100" />
            </label>
            <label class="fingerprint-inline-toggle">
              <input v-model="editor.enabled" type="checkbox" />
              <span>{{ t('fingerprint.enabled') }}</span>
            </label>
            <label class="fingerprint-field-wide">
              <span>{{ t('fingerprint.rules') }}</span>
              <textarea v-model="editor.rulesText" rows="7" spellcheck="false" :placeholder="t('fingerprint.rulePlaceholder')"></textarea>
              <small>{{ t('fingerprint.ruleHint') }}</small>
            </label>
          </div>
          <footer>
            <button class="button compact" type="button" @click="testOpen = true">{{ t('fingerprint.test') }}</button>
            <button class="button compact" type="button" @click="closeEditor">{{ t('common.cancel') }}</button>
            <button class="button fingerprint-primary" type="button" :disabled="saving" @click="save">{{ t('common.save') }}</button>
          </footer>
        </aside>
      </div>
    </Teleport>

    <Teleport to="body">
      <div v-if="testOpen && editor" class="fingerprint-layer" @click.self="testOpen = false">
        <aside class="fingerprint-dialog fingerprint-test-dialog" role="dialog" aria-modal="true">
          <header>
            <div><span class="fingerprint-code">RULE LAB</span><h2>{{ t('fingerprint.testTitle') }}</h2></div>
            <button type="button" @click="testOpen = false"><svg viewBox="0 0 24 24"><path d="m6 6 12 12M18 6 6 18" /></svg></button>
          </header>
          <div class="fingerprint-test-grid">
            <label><span>{{ t('fingerprint.testTitleInput') }}</span><input v-model="observation.title" /></label>
            <label><span>{{ t('fingerprint.testServer') }}</span><input v-model="observation.server" /></label>
            <label class="wide"><span>{{ t('fingerprint.testHeader') }}</span><textarea v-model="observation.header" rows="4" spellcheck="false"></textarea></label>
            <label class="wide"><span>{{ t('fingerprint.testBody') }}</span><textarea v-model="observation.body" rows="5" spellcheck="false"></textarea></label>
            <label><span>{{ t('fingerprint.testStatus') }}</span><input v-model.number="observation.status_code" type="number" /></label>
            <label><span>{{ t('fingerprint.testProtocol') }}</span><input v-model="observation.protocol" /></label>
            <label><span>{{ t('fingerprint.testPath') }}</span><input v-model="observation.path" /></label>
            <label><span>{{ t('fingerprint.testPort') }}</span><input v-model.number="observation.port" type="number" /></label>
            <label><span>{{ t('fingerprint.testBodyHash') }}</span><input v-model="observation.body_hash" /></label>
            <label><span>{{ t('fingerprint.testIconHash') }}</span><input v-model="observation.icon_hash" /></label>
            <label class="wide"><span>{{ t('fingerprint.testCert') }}</span><input v-model="observation.cert" /></label>
            <label class="wide"><span>{{ t('fingerprint.testBanner') }}</span><input v-model="observation.banner" /></label>
            <label class="wide"><span>{{ t('fingerprint.testTech') }}</span><input v-model="observation.technologiesText" /></label>
          </div>
          <div v-if="testResult" class="fingerprint-test-result" :class="{ matched: testResult.matched }">
            <strong>{{ testResult.matched ? t('fingerprint.testMatched') : t('fingerprint.testNotMatched') }}</strong>
            <span>{{ testResult.fields.join(', ') || '-' }}</span>
          </div>
          <footer>
            <button class="button compact" type="button" @click="testOpen = false">{{ t('common.close') }}</button>
            <button class="button fingerprint-primary" type="button" @click="runTest">{{ t('fingerprint.test') }}</button>
          </footer>
        </aside>
      </div>
    </Teleport>

    <Teleport to="body">
      <div v-if="importOpen" class="fingerprint-layer" @click.self="importOpen = false">
        <aside class="fingerprint-dialog fingerprint-import-dialog" role="dialog" aria-modal="true">
          <header>
            <div><span class="fingerprint-code">YAML IMPORT</span><h2>{{ t('fingerprint.importTitle') }}</h2></div>
            <button type="button" @click="importOpen = false"><svg viewBox="0 0 24 24"><path d="m6 6 12 12M18 6 6 18" /></svg></button>
          </header>
          <p>{{ t('fingerprint.importHint') }}</p>
          <textarea v-model="importYAML" rows="16" spellcheck="false" placeholder="Fortinet-sslvpn:&#10;  - 'body=&quot;fgt_lang&quot; &amp;&amp; body=&quot;/sslvpn/portal.html&quot;'"></textarea>
          <label class="fingerprint-inline-toggle"><input v-model="importReplace" type="checkbox" /><span>{{ t('fingerprint.importReplace') }}</span></label>
          <footer>
            <button class="button compact" type="button" @click="importOpen = false">{{ t('common.cancel') }}</button>
            <button class="button fingerprint-primary" type="button" :disabled="saving" @click="doImport">{{ t('common.save') }}</button>
          </footer>
        </aside>
      </div>
    </Teleport>

    <Teleport to="body">
      <div v-if="deleteTarget" class="fingerprint-layer" @click.self="deleteTarget = null">
        <aside class="fingerprint-dialog fingerprint-delete-dialog" role="dialog" aria-modal="true">
          <header><div><span class="fingerprint-code">RULE REMOVAL</span><h2>{{ t('common.delete') }}</h2></div></header>
          <p>{{ t('fingerprint.deleteHint', { name: deleteTarget.name }) }}</p>
          <footer>
            <button class="button compact" type="button" @click="deleteTarget = null">{{ t('common.cancel') }}</button>
            <button class="button compact danger" type="button" @click="remove">{{ t('common.delete') }}</button>
          </footer>
        </aside>
      </div>
    </Teleport>
  </section>
</template>

<style scoped>
.fingerprint-page {
  display: grid;
  gap: 14px;
}

.fingerprint-header {
  align-items: flex-start;
}

.fingerprint-subtitle {
  max-width: 620px;
  margin: 5px 0 0;
  color: var(--text-muted);
  font-size: 12px;
}

.fingerprint-header-actions {
  display: flex;
  flex-wrap: wrap;
  justify-content: flex-end;
  gap: 7px;
}

.fingerprint-primary {
  border-color: color-mix(in srgb, var(--asset-mint) 55%, var(--border));
  color: var(--asset-mint);
}

.fingerprint-rematch-strip {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px 16px;
  padding: 9px 11px;
  border: 1px solid color-mix(in srgb, var(--asset-mint) 35%, var(--border));
  background: color-mix(in srgb, var(--asset-mint) 5%, var(--surface));
  color: var(--text-muted);
  font-size: 11px;
}

.fingerprint-rematch-strip span {
  color: var(--asset-mint);
  font-family: var(--mono);
}

.fingerprint-rematch-strip b {
  color: var(--text-secondary);
  font-weight: 400;
}

.fingerprint-rematch-strip small {
  color: var(--danger);
}

.fingerprint-filter-bar {
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
  align-items: center;
  padding: 10px;
  border: 1px solid var(--border);
  background: var(--surface);
}

.fingerprint-filter-bar label {
  display: flex;
  flex: 1 1 300px;
  min-width: 240px;
  align-items: center;
  gap: 7px;
  padding: 0 9px;
  border: 1px solid var(--border);
  background: var(--field-bg);
}

.fingerprint-filter-bar label svg {
  width: 15px;
  height: 15px;
  fill: none;
  stroke: var(--text-muted);
  stroke-width: 1.7;
}

.fingerprint-filter-bar label input {
  min-width: 0;
  flex: 1;
  border: 0;
  background: transparent;
}

.fingerprint-filter-bar select {
  min-width: 150px;
}

.fingerprint-table-section,
.fingerprint-table-wrap {
  border: 1px solid var(--border);
  background: var(--surface);
}

.fingerprint-table {
  width: 100%;
  border-collapse: collapse;
}

.fingerprint-table th,
.fingerprint-table td {
  padding: 9px 10px;
  border-bottom: 1px solid var(--border);
  text-align: left;
  vertical-align: middle;
}

.fingerprint-table th {
  color: var(--text-muted);
  font-family: var(--mono);
  font-size: 9px;
  font-weight: 500;
  text-transform: uppercase;
}

.fingerprint-table tbody tr:hover {
  background: var(--surface-soft);
}

.fingerprint-table td > strong {
  display: block;
  color: var(--text-primary);
  font-size: 11px;
}

.fingerprint-table td > small {
  display: block;
  margin-top: 3px;
  color: var(--text-muted);
  font-family: var(--mono);
  font-size: 8px;
}

.fingerprint-category,
.fingerprint-priority {
  color: var(--text-secondary);
  font-family: var(--mono);
  font-size: 9px;
}

.fingerprint-rule-list {
  display: grid;
  max-width: 480px;
  gap: 3px;
}

.fingerprint-rule-list code {
  overflow: hidden;
  color: var(--text-secondary);
  font-family: var(--mono);
  font-size: 8px;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.fingerprint-rule-list small {
  color: var(--text-muted);
  font-family: var(--mono);
  font-size: 8px;
}

.fingerprint-state {
  display: inline-flex;
  min-width: 50px;
  justify-content: center;
  padding: 2px 6px;
  border: 1px solid var(--border);
  border-radius: 2px;
  color: var(--text-muted);
  font-family: var(--mono);
  font-size: 8px;
}

.fingerprint-state.enabled {
  border-color: color-mix(in srgb, var(--asset-mint) 42%, var(--border));
  color: var(--asset-mint);
}

.fingerprint-time {
  color: var(--text-muted);
  font-family: var(--mono);
  font-size: 8px;
  white-space: nowrap;
}

.fingerprint-row-actions {
  display: flex;
  gap: 5px;
}

.fingerprint-empty {
  padding: 42px 20px;
  color: var(--text-muted);
  text-align: center;
}

.fingerprint-table-section :deep(.data-pagination) {
  margin: 0;
  padding: 9px 10px;
}

.fingerprint-layer {
  position: fixed;
  z-index: 1200;
  inset: 0;
  display: flex;
  align-items: center;
  justify-content: center;
  padding: 18px;
  background: rgba(4, 8, 10, 0.65);
  backdrop-filter: blur(5px);
}

.fingerprint-dialog {
  width: min(680px, calc(100vw - 28px));
  max-height: calc(100vh - 28px);
  overflow: auto;
  padding: 16px;
  border: 1px solid var(--border);
  border-radius: 5px;
  background: var(--surface);
  box-shadow: 0 24px 72px rgba(0, 0, 0, 0.45);
}

.fingerprint-dialog > header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 16px;
}

.fingerprint-dialog h2 {
  margin: 3px 0 0;
  font-size: 16px;
}

.fingerprint-dialog > header button {
  display: grid;
  width: 28px;
  height: 28px;
  border: 1px solid var(--border);
  border-radius: 3px;
  background: transparent;
  place-items: center;
}

.fingerprint-dialog > header svg {
  width: 14px;
  fill: none;
  stroke: var(--text-muted);
  stroke-width: 1.8;
}

.fingerprint-code {
  color: var(--asset-mint);
  font-family: var(--mono);
  font-size: 8px;
  letter-spacing: 0.12em;
}

.fingerprint-form,
.fingerprint-test-grid {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 10px;
  margin-top: 16px;
}

.fingerprint-form label,
.fingerprint-test-grid label {
  display: grid;
  gap: 5px;
  color: var(--text-muted);
  font-size: 9px;
}

.fingerprint-form .fingerprint-field-wide,
.fingerprint-test-grid .wide {
  grid-column: 1 / -1;
}

.fingerprint-form input,
.fingerprint-form textarea,
.fingerprint-test-grid input,
.fingerprint-test-grid textarea,
.fingerprint-import-dialog textarea {
  width: 100%;
  padding: 8px 9px;
  border: 1px solid var(--border);
  border-radius: 3px;
  color: var(--text-primary);
  background: var(--field-bg);
  font: inherit;
}

.fingerprint-form textarea,
.fingerprint-test-grid textarea,
.fingerprint-import-dialog textarea {
  resize: vertical;
  font-family: var(--mono);
  font-size: 10px;
}

.fingerprint-form label > small {
  color: var(--text-muted);
  font-size: 8px;
}

.fingerprint-inline-toggle {
  display: flex !important;
  align-items: center;
  align-self: end;
  gap: 7px !important;
  min-height: 32px;
}

.fingerprint-inline-toggle input {
  width: auto;
}

.fingerprint-dialog > footer {
  display: flex;
  justify-content: flex-end;
  gap: 7px;
  margin-top: 14px;
}

.fingerprint-test-dialog {
  width: min(760px, calc(100vw - 28px));
}

.fingerprint-test-result {
  display: flex;
  justify-content: space-between;
  gap: 12px;
  margin-top: 12px;
  padding: 9px;
  border: 1px solid color-mix(in srgb, var(--asset-coral) 42%, var(--border));
  color: var(--asset-coral);
  font-size: 10px;
}

.fingerprint-test-result.matched {
  border-color: color-mix(in srgb, var(--asset-mint) 42%, var(--border));
  color: var(--asset-mint);
}

.fingerprint-import-dialog > p,
.fingerprint-delete-dialog > p {
  margin: 12px 0;
  color: var(--text-secondary);
  font-size: 11px;
  line-height: 1.55;
}

.fingerprint-import-dialog textarea {
  min-height: 280px;
}

.fingerprint-delete-dialog {
  width: min(460px, calc(100vw - 28px));
}

@media (max-width: 900px) {
  .fingerprint-header {
    flex-direction: column;
  }

  .fingerprint-header-actions {
    justify-content: flex-start;
  }

  .fingerprint-table-wrap {
    overflow-x: auto;
  }

  .fingerprint-table {
    min-width: 920px;
  }
}

@media (max-width: 640px) {
  .fingerprint-filter-bar {
    align-items: stretch;
    flex-direction: column;
  }

  .fingerprint-filter-bar label,
  .fingerprint-filter-bar select,
  .fingerprint-filter-bar button {
    width: 100%;
    min-width: 0;
  }

  .fingerprint-form,
  .fingerprint-test-grid {
    grid-template-columns: 1fr;
  }

  .fingerprint-form .fingerprint-field-wide,
  .fingerprint-test-grid .wide {
    grid-column: auto;
  }
}
</style>
