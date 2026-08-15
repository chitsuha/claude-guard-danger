#!/usr/bin/env node
// install.mjs — 在任意机器上为 Claude Code 安装 guard-danger 高危操作拦截钩子
// 用法：node install.mjs
// 行为：
//   1. 将 guard-danger.mjs 复制到 ~/.claude/hooks/
//   2. 读取/创建 ~/.claude/settings.json，合并 hooks 配置（保留原有设置）
//   3. 备份原 settings.json 到 settings.json.bak.<时间戳>
//   4. 运行测试验证

import { homedir, platform } from 'node:os';
import { existsSync, copyFileSync, readFileSync, writeFileSync, mkdirSync, renameSync } from 'node:fs';
import { join } from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { dirname } from 'node:path';

const __filename = fileURLToPath(import.meta.url);
const __dirname = dirname(__filename);

const HOME = homedir();
const CLAUDE_DIR = join(HOME, '.claude');
const HOOKS_DIR = join(CLAUDE_DIR, 'hooks');
const SETTINGS_PATH = join(CLAUDE_DIR, 'settings.json');
const HOOK_DEST = join(HOOKS_DIR, 'guard-danger.mjs');
const HOOK_SRC = join(__dirname, 'guard-danger.mjs');

if (!existsSync(HOOK_SRC)) {
  console.error('错误：当前目录下找不到 guard-danger.mjs，请确保本脚本与 guard-danger.mjs 在同一目录。');
  process.exit(1);
}

// 1. 确保 hooks 目录存在
mkdirSync(HOOKS_DIR, { recursive: true });

// 2. 复制钩子（强制覆盖，因为迁移通常意味着要更新到本目录版本）
copyFileSync(HOOK_SRC, HOOK_DEST);
console.log(`✅ 钩子已复制到 ${HOOK_DEST}`);

// 3. 读取或初始化 settings.json
let settings = {};
if (existsSync(SETTINGS_PATH)) {
  const raw = readFileSync(SETTINGS_PATH, 'utf8');
  try {
    settings = JSON.parse(raw);
  } catch (e) {
    console.error(`错误：${SETTINGS_PATH} 不是合法 JSON，请手动修复后再运行。`);
    process.exit(1);
  }
}

// 4. 备份原 settings.json
if (existsSync(SETTINGS_PATH)) {
  const ts = new Date().toISOString().replace(/[:.]/g, '-');
  const backup = `${SETTINGS_PATH}.bak.${ts}`;
  copyFileSync(SETTINGS_PATH, backup);
  console.log(`📦 原配置已备份到 ${backup}`);
}

// 5. 合并 hooks 配置（不覆盖用户的其他 hooks，只确保 guard-danger 这个 matcher 存在）
settings.hooks = settings.hooks || {};
settings.hooks.PreToolUse = settings.hooks.PreToolUse || [];

const matcherStr = 'Bash|PowerShell';
const existingIdx = settings.hooks.PreToolUse.findIndex(
  (h) => h.matcher === matcherStr || (Array.isArray(h.matcher) && h.matcher.join('|') === matcherStr)
);

const guardHook = {
  matcher: 'Bash|PowerShell',
  hooks: [
    {
      type: 'command',
      command: `node "${HOOK_DEST.replace(/\\/g, '/')}"`,
      statusMessage: '检查高危操作…',
    },
  ],
};

if (existingIdx >= 0) {
  settings.hooks.PreToolUse[existingIdx] = guardHook;
  console.log('📝 已更新现有 Bash|PowerShell PreToolUse 钩子。');
} else {
  settings.hooks.PreToolUse.push(guardHook);
  console.log('📝 已新增 Bash|PowerShell PreToolUse 钩子。');
}

// 6. 写入 settings.json
writeFileSync(SETTINGS_PATH, JSON.stringify(settings, null, 2) + '\n', 'utf8');
console.log(`✅ 配置已写入 ${SETTINGS_PATH}`);

// 7. 运行测试
console.log('\n🧪 运行测试…');
try {
  const testPath = join(__dirname, 'test-guard-danger.mjs');
  execFileSync('node', [testPath], { stdio: 'inherit' });
  console.log('\n🎉 安装完成。请重启 Claude Code 或执行 /hooks 命令重载配置。');
} catch (e) {
  console.error('\n⚠️ 安装后的测试未全部通过，请检查上方输出。');
  process.exit(1);
}
