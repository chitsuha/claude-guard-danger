# Claude Code 高危操作拦截配置

> 目标：**普通文件删除完全放开**（不弹框、不审核），只对「不可逆 + 影响面容易意外扩大」的高危操作硬拦截。
>
> 本文档替代原《Claude-Code-删除命令拦截配置.md》（2026-08-15 重写）。原方案"删什么都问"的根源是**按命令动词拦截**——`rm -rf node_modules` 和 `rm -rf ~` 被一视同仁。新方案改为**按目标危险度拦截**。

---

## 1. 拦截哲学：危险的是目标，不是动词

| 对比 | 判定 | 理由 |
|------|------|------|
| `rm -rf ./build` vs `rm -rf .` | 放行 / **拦截** | 目标明确可重建 vs 当前目录全灭 |
| `rm -rf ~/tmp` vs `rm -rf ~` | 放行 / **拦截** | 家目录下具体目录 vs 整个家目录 |
| `git checkout -- file.js` vs `git checkout -- .` | 放行 / **拦截** | 丢一个文件 vs 丢全部未提交修改 |
| `kill -9 12345` vs `kill -9 -1` | 放行 / **拦截** | 杀一个进程 vs 杀所有进程 |

## 2. 拦截清单（六大类 + 两个特殊形态）

| 类别 | 典型命令 |
|------|---------|
| **宽泛目标递归删除** | `rm -rf /`、`rm -rf ~`、`rm -rf *`、`rm -rf .`、`rd /s C:\`、`Remove-Item -Recurse C:\Windows`、删 `.git` 目录、`rm -rf C:\Users\<某人>`（整个家目录） |
| **凭据/密钥**（无需递归，删除即拦） | `rm ~/.ssh/id_rsa`、`rm -rf ~/.aws`、`~/.gnupg`、`~/.kube`、`*.pem`、`*.ppk`、`id_*` 私钥 |
| **磁盘/分区级** | `mkfs.*`、`fdisk/parted/wipefs`、`diskpart`、`format C:`、`diskutil erase*`、`dd of=/dev/...`、`> /dev/sdX` |
| **Git 仓库级破坏** | `git reset --hard`、`git clean -fd`、`git push --force`（`--force-with-lease` 放行）、`git checkout/restore .` |
| **系统/环境级** | `shutdown/reboot/halt/poweroff`、`init 0/6`、`systemctl poweroff|reboot`、`Stop/Restart-Computer`、`kill PID 1/-1`、`killall5`、`taskkill` 核心进程（svchost/csrss/lsass 等）、`chmod -R / chown -R` 到危险目标、`reg delete HKLM/HKCR`、`Remove-Item HKLM:` |
| **数据库毁灭** | `mysql/psql ... DROP DATABASE/TABLE、TRUNCATE`、`sqlite3 ... DROP TABLE`、`redis-cli FLUSHALL/FLUSHDB`、`mongo/mongosh dropDatabase/.drop()` |
| **备份/还原点** | `vssadmin delete shadows`、`wmic shadowcopy delete`、`wbadmin delete`（勒索软件典型动作） |
| **find 宽泛删除** | `find /`、`find ~`、`find 盘符` 配 `-delete`；`find . -delete`（无过滤条件时） |
| **特殊形态** | `curl/wget ... \| sh/bash/python...`、`iwr ... \| iex`（远程脚本未经审查直接执行）；`:(){ :|:& };:`（fork 炸弹） |

**放行的日常操作**：`rm`/`del`/`Remove-Item`（含 `-rf` 删具体目录如 build/dist/node_modules）、`find . -name "*.tmp" -delete`、`xargs rm`、`git clean -n`、`pkill`、`chmod -R` 普通目录、`shred` 单文件等。

## 3. 架构：单层钩子，不再有 ask 规则

```
Bash / PowerShell 命令
   │
   ▼
PreToolUse 钩子 guard-danger.mjs
   ├─ 命中高危规则 → deny 硬拦截（附原因，提示用户手动执行）
   └─ 其他一切     → 沉默放行
```

- 原方案的两层（`permissions.ask` 弹框 + 钩子 deny 兜底）已简化为**只有钩子**。
- `settings.json` 的 `permissions.ask` 26 条删除规则已全部移除——普通删除不再弹框。
- 高危操作用 `deny` 而非弹框：这类操作本来就不该由 Claude 自作主张执行，用户要做就手动跑，钩子只拦工具调用不拦人。

## 4. 钩子实现要点（guard-danger.mjs）

1. **全文规则**（切段前）：`curl | sh` 管道组合、fork 炸弹——管道符切开后会丢失组合关系。
2. **切段分析**：按 `&& || ; | & \` () $(` 切成最小命令单元，逐段检查——`cd /tmp && rm -rf /` 里的高危段逃不掉，`echo "rm -rf /"` 的文本字样不误伤。
3. **段首规则表**：磁盘工具、Git、关机等动词型规则，锚定段首（允许 `sudo` 前缀）。
4. **删除命令目标分析**：提取目标参数（跳过 `-rf`、`/s /q` 等选项，识别 `-Path <值>`），分两级：
   - 命中凭据目标（.ssh/.aws/.pem…）→ 任何删除形式都拦；
   - 命中危险目标（/、~、盘符根、系统目录、.git…）→ **必须同时带递归标志**才拦（`-r/-R/-Recurse//s`）。
5. **外壳包裹展开**：`powershell -c "…"`、`bash -c "…"` 提取内层命令递归分析（最多 2 层）。

## 5. 配置（settings.json 当前状态）

```json
"hooks": {
  "PreToolUse": [
    {
      "matcher": "Bash|PowerShell",
      "hooks": [
        { "type": "command",
          "command": "node \"C:/Users/<用户>/.claude/hooks/guard-danger.mjs\"",
          "statusMessage": "检查高危操作…" }
      ]
    }
  ]
}
```

`permissions` 块已整个移除。matcher 仍需同时覆盖 `Bash|PowerShell` 两个工具（Windows 双 shell 的坑，见原文档 §7）。

## 6. 测试

```bash
node test-guard-danger.mjs
```

91 个用例（30 放行 + 61 拦截），含误伤检查（`echo "rm -rf /"` 放行）、包裹穿透（`bash -c "rm -rf ~"` 拦截）、复合段（`cd /tmp && rm -rf /` 拦截）。

## 7. 维护

- **调整危险目标清单**：改钩子里 `DANGER_TARGETS` / `CRED_TARGET`。
- **调整规则**：`SEG_RULES`（段首）、`FULL_RULES`（全文）。
- **临时全局关闭**：`settings.json` 设 `"disableAllHooks": true`。
- **改完不生效**：打开一次 `/hooks`（重载配置）或重启 Claude Code。
- **已知边界**：变量拼接出的高危命令（`rm -rf $X`）无法静态判定；`killall <名字>`、`git push --force-with-lease` 按设计放行。

---

*配置为用户级（全局），对所有项目生效。*
