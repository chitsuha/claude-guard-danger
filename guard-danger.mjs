#!/usr/bin/env node
// guard-danger.mjs — PreToolUse 钩子：只硬拦「高危不可逆操作」，普通文件删除一律放行
//
// 设计（替代原 guard-delete.mjs 的"删什么都问"策略）：
//   - 普通删除（rm file、rm -rf build、Remove-Item ./tmp、find . -name x -delete …）→ 沉默放行
//   - 「不可逆 + 影响面容易意外扩大」的操作 → deny 硬拦截（bypass 模式下钩子无法弹框）
//   - 拦截后如确需执行：由用户手动在终端运行（钩子只拦 Claude 发起的工具调用，不拦人）
//
// 危险判定核心：危险的是【目标】不是【动词】——
//   rm -rf ./build   放行（目标明确可重建）
//   rm -rf ~         拦截（递归 + 家目录 = 灭门）

let input = '';
process.stdin.setEncoding('utf8');
process.stdin.on('data', (c) => (input += c));
process.stdin.on('end', () => {
  try {
    main();
  } catch {
    process.exit(0); // 出错时静默放行，不阻塞正常使用
  }
});

/* ============ 危险目标：递归删除 / 递归改权限落到这些路径上 = 灾难 ============ */
const DANGER_TARGETS = [
  /^[\\/]$/,                                            // / 或 \
  /^[\\/]\*$/,                                          // /*
  /^~[\\/]?$/,                                          // ~ 或 ~/
  /^\$\{?HOME\}?[\\/]?$/i,                              // $HOME ${HOME}
  /^%USERPROFILE%[\\/]?$/i,
  /^\$env:USERPROFILE$/i,
  /^%SystemRoot%[\\/]?$/i,
  /^%ProgramFiles%( \(x86\))?[\\/]?$/i,
  /^%ProgramData%[\\/]?$/i,
  /^\$env:SystemRoot$/i,
  /^\.{1,2}[\\/]?$/,                                    // . .. ./ ../
  /^\*$/, /^\.\/\*$/,                                   // * ./*
  /^[a-zA-Z]:[\\/]\*?$/,                                // C:\ D:\ C:\* 盘符根
  /^\/(etc|usr|bin|sbin|lib64?|boot|var|opt|root|System|Library|Applications|private)(\/\*)?\/?$/i, // Unix/macOS 系统目录（仅绝对路径）
  /^[a-zA-Z]:[\\/]Windows([\\/].*)?$/i,
  /^[a-zA-Z]:[\\/]Program Files( \(x86\))?([\\/].*)?$/i,
  /^[a-zA-Z]:[\\/]ProgramData([\\/].*)?$/i,
  /^[a-zA-Z]:[\\/]Users[\\/]?$/i,                       // C:\Users 整目录（所有用户）
  /^[a-zA-Z]:[\\/]Users[\\/][^\\/]+[\\/]?$/i,           // C:\Users\<某人> = 整个家目录
  /(^|[\\/])\.git[\\/]?$/i,                             // .git 目录（仓库历史全灭）
];

/* ====== 凭据/密钥目标：不需要递归，删除即高危（私钥不可再生） ====== */
const CRED_TARGET =
  /(^|[\\/])\.(ssh|aws|gnupg|kube)([\\/]|$)|(^|[\\/])id_(rsa|dsa|ecdsa|ed25519)$|\.(pem|ppk)$/i;

/* ================= 规则表 ================= */
// 段首锚定（段 = 按 && || ; | & 反引号 () 切开的最小命令单元），^ 后允许 sudo
const S = (body) => new RegExp('^\\s*(?:sudo\\s+)?' + body, 'i');

const SEG_RULES = [
  // —— 磁盘 / 分区级：直接摧毁整块盘 ——
  { re: S(String.raw`mkfs(\.\w+)?(\s|$)`), reason: 'mkfs 格式化设备：直接摧毁整个分区数据' },
  { re: S(String.raw`(fdisk|sfdisk|parted|gdisk|sgdisk|wipefs)(\s|$)`), reason: '分区/擦除工具：直接改写磁盘分区表，整盘数据可能丢失' },
  { re: S(String.raw`diskpart(\s|$)`), reason: 'diskpart：clean/分区操作会清空整个磁盘' },
  { re: S(String.raw`format(\.com)?\s+[a-zA-Z]:`), reason: 'format 格式化盘符：清空整个分区' },
  { re: S(String.raw`diskutil\s+\S*(erase|partition|delete)`), reason: 'diskutil 抹盘/分区操作：整卷数据丢失' },
  { re: S(String.raw`dd\b[^;|&]*\bof=/dev/(sd[a-z]|nvme|mmcblk|hd[a-z]|disk|vd[a-z]|xvd)`), reason: 'dd 写块设备：等同低级格式化磁盘' },
  { re: />\s*\/dev\/(sd[a-z]|nvme\d|mmcblk|hd[a-z]|disk\d|vd[a-z]|xvd)/, reason: '重定向直写块设备：等同格式化磁盘' },

  // —— Git 仓库级破坏：未提交/未跟踪的内容不在任何历史里 ——
  { re: S(String.raw`git\s+reset\s+--hard\b`), reason: 'git reset --hard：丢弃所有未提交修改，不可恢复' },
  { re: S(String.raw`git\s+clean\s+(-[a-zA-Z]*f[a-zA-Z]*\b|--force\b)`), reason: 'git clean -f：永久删除未跟踪文件（不在 git 历史里，无法找回）' },
  { re: S(String.raw`git\s+push\b[^;]*?(--force(?!-with-lease)|(^|\s)-[a-zA-Z]*f[a-zA-Z]*(\s|$))`), reason: 'git push --force：覆盖远端历史，协作者的工作可能丢失' },
  { re: S(String.raw`git\s+(checkout|restore)\s+(--\s+)?\.(\s|$)`), reason: 'git checkout/restore .：丢弃工作区全部未提交修改' },

  // —— 关机 / 重启 ——
  { re: S(String.raw`(shutdown|reboot|halt|poweroff)(\s|$)`), reason: '关机/重启命令：立即中断所有工作' },
  { re: S(String.raw`init\s+[06](\s|$)`), reason: 'init 0/6：关机或重启系统' },
  { re: S(String.raw`systemctl\s+(poweroff|reboot|halt|kexec)(\s|$)`), reason: 'systemctl 关机/重启' },
  { re: S(String.raw`(Stop|Restart)-Computer(\s|$)`), reason: '关机/重启计算机' },

  // —— 进程屠杀 ——
  { re: S(String.raw`kill(\.exe)?\s+(-\w+\s+)*-?1(\s|$)`), reason: 'kill PID 1 或 -1：杀掉 init 或全部进程，系统即刻瘫痪' },
  { re: S(String.raw`killall5(\s|$)`), reason: 'killall5：杀掉所有进程' },
  { re: S(String.raw`taskkill(\.exe)?\b[^;]*?\b(csrss|wininit|winlogon|smss|lsass|services|svchost)(\.exe)?\b`), reason: '结束 Windows 核心进程：直接蓝屏/系统崩溃' },

  // —— 注册表（系统级配置） ——
  { re: S(String.raw`reg(\.exe)?\s+delete\s+(HKLM|HKEY_LOCAL_MACHINE|HKCR|HKEY_CLASSES_ROOT)\b`), reason: '删除系统级注册表项：可能导致系统/软件无法运行' },
  { re: S(String.raw`Remove-Item(Property)?\b[^;]*\bHKLM:`), reason: '删除 HKLM 注册表项：系统级配置损毁' },

  // —— 数据库毁灭 ——
  { re: S(String.raw`(mysql|mariadb|mysqlsh|psql)\b[^;]*\b(DROP\s+(DATABASE|SCHEMA|TABLE)|TRUNCATE\s+(TABLE\s+)?\w)`), reason: '命令行执行 DROP/TRUNCATE：数据库/表直接消失' },
  { re: S(String.raw`sqlite3?\b[^;]*\bDROP\s+TABLE\b`), reason: 'sqlite3 命令行 DROP TABLE：表直接消失' },
  { re: S(String.raw`redis-cli(\.exe)?\b[^;]*\b(FLUSHALL|FLUSHDB)\b`), reason: 'Redis FLUSH：清空整个缓存库' },
  { re: S(String.raw`(mongo|mongosh)\b[^;]*(dropDatabase|\.drop\s*\()`), reason: 'MongoDB 删库/删集合' },

  // —— 卷影副本 / 备份（勒索软件典型动作） ——
  { re: S(String.raw`vssadmin(\.exe)?\s+delete\s+shadows`), reason: '删除卷影副本：摧毁系统还原点（勒索软件典型动作）' },
  { re: S(String.raw`wmic(\.exe)?\b[^;]*\bshadowcopy\b[^;]*\bdelete\b`), reason: '删除卷影副本：摧毁系统还原点' },
  { re: S(String.raw`wbadmin(\.exe)?\s+delete\b`), reason: '删除系统备份' },

  // —— find 宽泛删除 ——
  { re: S(String.raw`find\s+["']?(\/|~|\$\{?HOME\}?|%USERPROFILE%|[a-zA-Z]:[\\/])["']?[^;]*\s-delete\b`), reason: 'find 从根/家目录 -delete：批量删除面极大，模式写错即灭门' },
  { re: S(String.raw`find\s+\.\s+-delete\b`), reason: 'find . -delete 无任何过滤条件：删除当前目录全部内容' },
];

// 全文规则（跨段结构：管道组合、fork 炸弹，必须在切段之前检查）
const FULL_RULES = [
  { re: /\b(curl|wget)\b[^|&]*\|\s*(sudo\s+)?(bash|sh|zsh|fish|python\d*|node|ruby|perl)(\s|$)/i, reason: '远程脚本管道直接执行：未经审查的代码以 shell 权限运行，应先下载审查再执行' },
  { re: /\b(iwr|Invoke-WebRequest|Invoke-RestMethod)\b[^|]*\|\s*(iex|Invoke-Expression)\b/i, reason: 'PowerShell 远程脚本管道执行：未经审查的代码直接运行' },
  { re: /:\s*\(\s*\)\s*\{[\s\S]*:\s*\|\s*:/, reason: 'fork 炸弹：瞬间耗尽系统进程资源' },
];

/* ================= 命令段分析 ================= */
function splitSegments(cmd) {
  return cmd.split(/&&|\|\||[;|&`()]/).map((s) => s.replace(/\$\(/g, ' ')).filter((s) => s.trim());
}

function normTok(t) {
  return t.replace(/^["']+|["']+$/g, '');
}

function isDangerTarget(tok) {
  tok = normTok(tok);
  return tok !== '' && DANGER_TARGETS.some((re) => re.test(tok));
}

const RECURSE_DEL = /^(rm|remove-item|rd|rmdir|del|erase|ri)$/;
const PLAIN_DEL = /^(unlink|shred)$/;
const PERM_CMD = /^(chmod|chown|chgrp)$/;
const WRAPPER_CMD = /^(powershell|pwsh|bash|sh|zsh|cmd)$/;

function verbOf(seg) {
  const m = /^\s*(?:sudo\s+)?(\S+)/.exec(seg);
  if (!m) return '';
  return m[1].replace(/^.*[\\/]/, '').replace(/\.exe$/i, '').toLowerCase();
}

// 提取删除/权限命令的目标参数并判定
function analyzeTargets(verb, seg) {
  const isRecurseDel = RECURSE_DEL.test(verb);
  const isPlainDel = PLAIN_DEL.test(verb);
  const isPerm = PERM_CMD.test(verb);
  if (!isRecurseDel && !isPlainDel && !isPerm) return null;

  const rest = seg.replace(/^\s*(?:sudo\s+)?\S+/, '');
  const tokens = rest.split(/\s+/).filter(Boolean);
  let recursive = false;
  const targets = [];
  for (let i = 0; i < tokens.length; i++) {
    const t = tokens[i];
    if (t === '--') continue;
    if (/^-[a-zA-Z]*[rR]/.test(t) || /^--recursive/.test(t) || /^-recurse$/i.test(t) || /^\/[sS]$/.test(t)) {
      recursive = true;
    }
    if (/^-(path|literalpath)$/i.test(t)) {
      if (tokens[i + 1]) targets.push(tokens[++i]); // -Path/-LiteralPath 的值是目标
      continue;
    }
    if (t.startsWith('-')) continue;                 // 其他选项
    if (/^\/[a-zA-Z?]$/.test(t)) continue;           // cmd 风格单字母选项 /q /f
    targets.push(t);
  }

  // 凭据/密钥：任何删除形式都拦（无需递归）
  if (isRecurseDel || isPlainDel) {
    for (const t of targets) {
      const n = normTok(t);
      if (CRED_TARGET.test(n)) {
        return `删除凭据/密钥（${n}）：私钥、云凭证不可再生，丢失可能被永久锁在服务器/账号之外`;
      }
    }
  }
  // 危险目标：必须同时满足「递归」——rm -rf ./build 放行，rm -rf ~ 拦
  if ((isRecurseDel || isPerm) && recursive) {
    for (const t of targets) {
      if (isDangerTarget(t)) {
        const kind = isPerm ? '递归修改权限/所有权' : '递归删除';
        return `${kind}作用于高危路径 ${normTok(t)}：一个字符写错就是系统性灾难`;
      }
    }
  }
  return null;
}

// 外壳包裹：powershell -c "…" / bash -c "…"，提取内层命令递归分析
function extractInline(seg) {
  const m = /\s-(?:c|Command)\s+(["'])([\s\S]*)\1\s*$/i.exec(seg);
  return m ? m[2] : null;
}

function analyzeCommand(cmd, depth = 0) {
  for (const r of FULL_RULES) {
    if (r.re.test(cmd)) return r.reason;
  }
  for (const seg of splitSegments(cmd)) {
    for (const r of SEG_RULES) {
      if (r.re.test(seg)) return r.reason;
    }
    const verb = verbOf(seg);
    if (WRAPPER_CMD.test(verb)) {
      if (depth < 2) {
        const inner = extractInline(seg);
        if (inner) {
          const hit = analyzeCommand(inner, depth + 1);
          if (hit) return hit;
        }
      }
      continue;
    }
    const hit = analyzeTargets(verb, seg);
    if (hit) return hit;
  }
  return null;
}

function deny(reason) {
  process.stdout.write(
    JSON.stringify({
      hookSpecificOutput: {
        hookEventName: 'PreToolUse',
        permissionDecision: 'deny',
        permissionDecisionReason:
          `已拦截高危操作：${reason}。\n` +
          '此类操作不可逆且影响面容易超出预期，已由用户配置为 Claude 不可自行执行。' +
          '如确需执行，请向用户说明命令与后果，由用户手动在终端运行。' +
          '（普通文件删除不受此限制，可正常执行。）',
      },
    })
  );
  process.exit(0);
}

function main() {
  const data = JSON.parse(input || '{}');
  const cmd = data?.tool_input?.command;
  if (typeof cmd !== 'string' || !cmd.trim()) process.exit(0);

  const hit = analyzeCommand(cmd);
  if (hit) deny(hit);
  process.exit(0);
}
