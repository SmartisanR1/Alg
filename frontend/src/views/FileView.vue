<template>
  <PageLayout title="文件加解密" subtitle="AES-256-GCM / SM4-GCM 文件加密 · SHA256/SM3 文件哈希 · 拖拽支持"
              icon-bg="bg-indigo-500/20">
    <template #icon>
      <FileIcon class="w-4 h-4 text-indigo-400" />
    </template>

    <template #actions>
      <Button variant="secondary" size="sm" @click="showPrinciple = true">
        <InfoIcon class="w-3.5 h-3.5" /> 算法原理
      </Button>
    </template>

    <!-- Algorithm Principle Drawer -->
    <AlgorithmDrawer
      :is-open="showPrinciple"
      :title="currentPrinciple.title"
      :icon="ShieldCheckIcon"
      @close="showPrinciple = false"
    >
      <div v-for="(section, idx) in parsedPrinciples" :key="idx">
        <h4>{{ section.title }}</h4>
        <p v-for="(line, lIdx) in section.content" :key="lIdx" class="principle-line">
          {{ line }}
        </p>
      </div>
    </AlgorithmDrawer>

    <div class="grid grid-cols-2 gap-4">
      <!-- File Hash -->
      <div class="space-y-3 sym-main">
        <Card title="文件哈希计算">
          <div class="border-2 border-dashed rounded-lg p-6 text-center transition-all"
               :class="[isDark ? 'border-dark-border hover:border-dark-accent/50' : 'border-light-border hover:border-light-accent/50',
                        hashDrag ? (isDark ? 'border-dark-accent bg-dark-accent/5' : 'border-light-accent bg-light-accent/5') : '']"
               @dragover.prevent="hashDrag = true"
               @dragleave="hashDrag = false"
               @drop.prevent="onHashFileDrop">
            <FileIcon class="w-8 h-8 mx-auto mb-2" :class="isDark ? 'text-dark-muted' : 'text-light-muted'" />
            <p class="text-sm" :class="isDark ? 'text-dark-muted' : 'text-light-muted'">
              {{ hashFile ? hashFile.name : '拖拽文件到此处' }}
            </p>
            <p class="text-sm mt-1" :class="isDark ? 'text-dark-muted' : 'text-light-muted'">或</p>
            <Button variant="secondary" class="mt-2 cursor-pointer inline-flex" @click="handleSelectFile">
              <FolderOpenIcon class="w-3.5 h-3.5" /> 选择文件
            </Button>
          </div>
          <div class="mt-3">
            <label class="input-label">哈希算法 (可多选)</label>
            <div class="flex flex-wrap gap-1.5">
              <button v-for="a in fileHashAlgos" :key="a"
                      class="px-2 py-1 text-xs rounded-md border transition-all"
                      :class="selectedFileAlgos.includes(a)
                        ? (isDark ? 'bg-violet-500/20 border-violet-500 text-violet-300' : 'bg-violet-100 border-violet-300 text-violet-700')
                        : (isDark ? 'border-dark-border text-dark-muted hover:border-dark-accent/50' : 'border-light-border text-light-muted hover:border-light-accent/50')"
                      @click="toggleFileAlgo(a)">
                {{ a }}
              </button>
            </div>
          </div>
          <Button variant="primary" block @click="computeFileHash" :disabled="!hashFile" class="mt-3">
            <HashIcon class="w-3.5 h-3.5" /> 计算文件哈希
          </Button>
        </Card>

        <!-- Hash results -->
        <div v-if="fileHashResults.length > 0" class="card space-y-2">
          <p class="card-title">哈希结果</p>
          <div v-for="r in fileHashResults" :key="r.algo" class="flex items-center justify-between">
            <span class="badge font-mono text-[11px] w-16">{{ r.algo }}</span>
            <div class="flex-1 mx-2 font-mono text-xs truncate" :class="isDark ? 'text-dark-text' : 'text-light-text'">
              {{ r.data || r.error }}
            </div>
            <button class="ck-copy-btn" @click="copy(r.data)"><CopyIcon class="w-3 h-3" /> 复制</button>
          </div>
        </div>
      </div>

      <!-- File Encrypt/Decrypt -->
      <div class="space-y-3">
        <Card title="文件加解密" class="space-y-3">
          <p class="text-sm" :class="isDark ? 'text-dark-muted' : 'text-light-muted'">
            {{ fileEnc.algorithm }} 认证加密，随机生成 Nonce，提供完整性保护。解密时请使用相同算法。
          </p>

          <div>
            <label class="input-label">加密算法</label>
            <Dropdown v-model="fileEnc.algorithm" :options="fileEncryptAlgorithms" />
          </div>

          <!-- Input file -->
          <div>
            <label class="input-label">输入文件</label>
            <div class="flex gap-2 items-center">
              <Button variant="tool" @click="selectEncryptInput">
                <FolderOpenIcon class="w-3.5 h-3.5" /> 选择文件
              </Button>
              <span v-if="fileEnc.inputPath" class="text-xs text-muted truncate flex-1 font-mono">{{ fileEnc.inputPath.split(/[\\/]/).pop() }}</span>
            </div>
          </div>

          <!-- Output file -->
          <div>
            <label class="input-label">输出文件 (留空则在同目录生成新文件)</label>
            <div class="flex gap-2 items-center">
              <Button variant="tool" @click="selectEncryptOutput">
                <FolderOpenIcon class="w-3.5 h-3.5" /> 选择路径
              </Button>
              <span v-if="fileEnc.outputPath" class="text-xs text-muted truncate flex-1 font-mono">{{ fileEnc.outputPath.split(/[\\/]/).pop() }}</span>
            </div>
          </div>

          <!-- Key -->
          <div>
            <div class="flex justify-between mb-1">
              <label class="input-label !mb-0">加密密钥 (hex, {{ fileEncKeyBytes }}字节)</label>
              <Button variant="tool" size="sm" @click="genEncKey">
                <ZapIcon class="w-3.5 h-3.5" /> 生成
              </Button>
            </div>
            <Input v-model="fileEnc.key" show-bytes class="font-mono text-xs"
                   :placeholder="`${fileEncKeyBytes * 2}位hex...`" />
          </div>

          <div class="flex gap-2">
            <Button variant="success" class="flex-1 justify-center" @click="encryptFile" :disabled="!fileEnc.inputPath || !fileEnc.key">
              <LockIcon class="w-3.5 h-3.5" /> 加密文件
            </Button>
            <Button variant="warning" class="flex-1 justify-center" @click="decryptFile" :disabled="!fileEnc.inputPath || !fileEnc.key">
              <UnlockIcon class="w-3.5 h-3.5" /> 解密文件
            </Button>
          </div>
        </Card>

        <Card title="操作结果">
          <ResultArea
            :modelValue="fileEncResult.data"
            :error="fileEncResult.error"
            :success="fileEncResult.success"
            label="操作结果"
          />
        </Card>

        <Card title="加密格式说明">
          <div class="text-sm space-y-1" :class="isDark ? 'text-dark-muted' : 'text-light-muted'">
            <p class="text-[13px]">📦 输出格式: [12字节Nonce][密文+16字节GCM Tag]</p>
            <p class="text-[13px]">🔒 算法: AES-256-GCM 或 SM4-GCM (AEAD认证加密)</p>
            <p class="text-[13px]">✅ 提供: 机密性 + 完整性 + 认证</p>
            <p class="text-[13px]">🔑 AES-256 密钥: 32字节；SM4 密钥: 16字节</p>
            <p class="text-[13px]">📁 默认输出: 加密添加 .enc；解密移除 .enc，否则添加 .decrypted</p>
          </div>
        </Card>
      </div>
    </div>
  </PageLayout>
</template>

<script setup>
import { ref, reactive, computed } from 'vue'
import { storeToRefs } from 'pinia'
import { FileIcon, FolderOpenIcon, HashIcon, LockIcon, UnlockIcon, CopyIcon, ShieldCheckIcon, InfoIcon, XIcon, ZapIcon } from '@lucide/vue'
import Card from '../components/Card.vue'
import Input from '../components/Input.vue'
import Button from '../components/Button.vue'
import ResultArea from '../components/ResultArea.vue'
import PageLayout from '../components/PageLayout.vue'
import AlgorithmDrawer from '../components/AlgorithmDrawer.vue'
import Dropdown from '../components/Dropdown.vue'
import { HashFile, EncryptFile, DecryptFile, SelectFile } from '../../wailsjs/go/main/App'
import { useAppStore } from '../stores/app'
import { copyToClipboard } from '../utils/clipboard'

const store = useAppStore()
const { isDark } = storeToRefs(store)

const fileHashAlgos = ['MD5', 'SHA1', 'SHA256', 'SHA512', 'SM3', 'BLAKE3']
const selectedFileAlgos = ref(['SHA256', 'SM3'])
const hashFile = ref(null)
const hashFilePath = ref('')
const hashDrag = ref(false)
const fileHashResults = ref([])
const showPrinciple = ref(false)

const principles = {
  'file': {
    title: '文件加解密原理',
    content: '文件哈希: 对整个文件计算固定长度的摘要值，用于完整性校验和唯一标识。\n常见算法:\n• MD5: 128位摘要，已不安全，仅用于校验。\n• SHA-1: 160位摘要，逐步淘汰。\n• SHA-256/SHA-512: 安全的哈希标准。\n• SM3: 国密哈希算法标准。\n• BLAKE3: 高性能现代哈希算法。\n文件加密: 支持AES-256-GCM和SM4-GCM认证加密。\n安全特性:\n• 机密性: AES-256或SM4加密保护文件内容。\n• 完整性: GCM模式提供认证标签，检测篡改。\n• 随机Nonce: 每次加密使用唯一Nonce，防止重放攻击。\n应用场景: 文件传输保护、敏感数据存储、合规性加密。'
  }
}
const currentPrinciple = computed(() => principles['file'] || { title: '', content: '' })
const parsedPrinciples = computed(() => {
  if (!currentPrinciple.value) return []
  const lines = currentPrinciple.value.content.split('\n')
  const sections = []
  let currentSection = null

  lines.forEach(line => {
    if (line.includes(':') && !line.startsWith('•')) {
      const [title, ...rest] = line.split(':')
      currentSection = { title: title.trim(), content: [rest.join(':').trim()] }
      sections.push(currentSection)
    } else if (currentSection) {
      if (line.trim()) currentSection.content.push(line.trim())
    }
  })

  if (sections.length === 0) {
    return [{ title: '详细说明', content: lines.filter(l => l.trim()) }]
  }
  return sections
})

function toggleFileAlgo(a) {
  const idx = selectedFileAlgos.value.indexOf(a)
  if (idx >= 0) selectedFileAlgos.value.splice(idx, 1)
  else selectedFileAlgos.value.push(a)
}

function onHashFileDrop(e) {
  hashDrag.value = false
  const file = e.dataTransfer.files[0]
  if (file) {
    hashFile.value = file
    hashFilePath.value = file.path || ''
  }
}

async function handleSelectFile() {
  const path = await SelectFile()
  if (path) {
    hashFilePath.value = path
    hashFile.value = { name: path.split(/[\\/]/).pop() }
  }
}

async function computeFileHash() {
  if (!hashFilePath.value) return
  fileHashResults.value = []
  for (const algo of selectedFileAlgos.value) {
    try {
      const r = await HashFile({ filePath: hashFilePath.value, algorithm: algo })
      fileHashResults.value.push({ algo, data: r.data, error: r.error })
    } catch (e) {
      fileHashResults.value.push({ algo, error: String(e) })
    }
  }
}

async function selectEncryptInput() {
  const path = await SelectFile()
  if (path) fileEnc.inputPath = path
}

async function selectEncryptOutput() {
  const path = await SelectFile()
  if (path) fileEnc.outputPath = path
}

const fileEncryptAlgorithms = [
  { value: 'AES-256-GCM', label: 'AES-256-GCM' },
  { value: 'SM4-GCM', label: 'SM4-GCM' }
]
const fileEnc = reactive({ inputPath: '', outputPath: '', key: '', algorithm: 'AES-256-GCM' })
const fileEncKeyBytes = computed(() => fileEnc.algorithm === 'SM4-GCM' ? 16 : 32)
const fileEncResult = reactive({ data: '', error: '', success: null })

async function encryptFile() {
  fileEncResult.data = ''; fileEncResult.error = ''; fileEncResult.success = null
  try {
    const r = await EncryptFile({
      key: fileEnc.key,
      algorithm: fileEnc.algorithm,
      inputPath: fileEnc.inputPath,
      outputPath: fileEnc.outputPath
    })
    fileEncResult.data = r.data; fileEncResult.error = r.error; fileEncResult.success = r.success
  } catch (e) { fileEncResult.error = String(e); fileEncResult.success = false }
}

async function decryptFile() {
  fileEncResult.data = ''; fileEncResult.error = ''; fileEncResult.success = null
  try {
    const r = await DecryptFile({
      key: fileEnc.key,
      algorithm: fileEnc.algorithm,
      inputPath: fileEnc.inputPath,
      outputPath: fileEnc.outputPath
    })
    fileEncResult.data = r.data; fileEncResult.error = r.error; fileEncResult.success = r.success
  } catch (e) { fileEncResult.error = String(e); fileEncResult.success = false }
}

function genEncKey() {
  const b = new Uint8Array(fileEncKeyBytes.value); crypto.getRandomValues(b)
  fileEnc.key = Array.from(b).map(x => x.toString(16).padStart(2,'0')).join('').toUpperCase()
}

const copy = (t) => copyToClipboard(t)
</script>
