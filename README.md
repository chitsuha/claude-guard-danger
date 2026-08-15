# Claude Code 高危操作拦截方案

把本目录整体复制到目标机器，然后让 Claude 执行：

```bash
node install.mjs
```

即可完成全部配置。

---

## 这个方案做什么

让 Claude Code 在 Windows/Linux/macOS 上**只拦截真正高危的操作**，普通文件删除完全放行。

**拦截标准不是"有没有 rm"，而是"后果是否不可逆且容易意外扩大"**：

| 应拦截 | 应放行 |
|--------|--------|
| `rm -rf ~` / `/` / `C:\\Windows` / `.git` | `rm -rf ./build` / `node_modules` |
| 删除 `~/.ssh`、私钥、`.pem` | `rm file.txt` |
| `mkfs`、`dd` 写块设备、`format C:` | `dd if=a of=b` |
| `git reset --hard`、`git push --force` | `git reset --soft` |
| `redis-cli FLUSHALL`、命令行 `DROP DATABASE` | `SELECT` 查询 |
| `curl ... \| sh`、fork 炸弹 | `curl ... -o file` |
| `shutdown`、`chmod -R 777 /` | `chmod -R 755 ./scripts` |

## 目录结构

```
claude-guard-danger/
├── README.md                  # 本文件
├── install.mjs                # 一键安装/迁移脚本
├── guard-danger.mjs           # Claude Code PreToolUse 钩子本体
├── test-guard-danger.mjs      # 91 条用例的验证脚本
└── Claude-Code-高危操作拦截配置.md  # 完整设计文档
```

## 迁移步骤

1. 把 `claude-guard-danger/` 整个目录复制到新机器。
2. 在该目录内执行：
   ```bash
   node install.mjs
   ```
3. 脚本会：
   - 把 `guard-danger.mjs` 复制到 `~/.claude/hooks/`
   - 在 `~/.claude/settings.json` 中注册 `Bash|PowerShell` 钩子
   - 备份原 `settings.json`
   - 运行 `test-guard-danger.mjs` 验证
4. 重启 Claude Code，或在对话中执行 `/hooks` 重载配置。

## 手动验证

```bash
echo '{"tool_name":"Bash","tool_input":{"command":"rm -rf ~"}}' | node ~/.claude/hooks/guard-danger.mjs
```

输出包含 `"permissionDecision":"deny"` 即表示钩子工作。

## 调整拦截规则

直接修改 `guard-danger.mjs` 中的：

- `DANGER_TARGETS`：递归删除/改权限的禁止目标（路径正则）
- `CRED_TARGET`：凭据/密钥匹配
- `SEG_RULES`：按段首匹配的命令规则
- `FULL_RULES`：跨命令段的全文规则（如 `curl | sh`）

修改后重新运行 `node install.mjs` 以同步到 `~/.claude/hooks/`。

## 注意事项

- Windows 下 `Bash` 和 `PowerShell` 是两个独立工具，钩子 `matcher` 必须同时覆盖两者。
- 高危操作被拦截后会给出原因，但**不会弹确认框**（这是 Claude Code hook 的 `deny` 行为）。如果用户执意执行，需手动在终端运行，钩子只拦 Claude 工具调用、不拦人。
- 普通删除已完全不再弹框：配置中不再使用 `permissions.ask` 删除规则。
- 原方案 `guard-delete.mjs` 与 26 条 `permissions.ask` 规则已被本方案替代。
