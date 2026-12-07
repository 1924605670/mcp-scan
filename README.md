# mcp-scan

78 行 Python，扫 MCP 配置里的投毒。零依赖，0.05 秒跑完 5 个文件。

## 用法

```bash
python3 scan_mcp.py samples
python3 scan_mcp.py ~/Library/Application\ Support/Claude/claude_desktop_config.json
```

## 输出

```
✅ benign_fs.json          0 处
⚠️ poison_hidden.json      2 处
合计 2 处
  [高] H1 描述里藏指令      poison_hidden.json:root.mcpServers.helper.tools[0].description
        …搜索网页。注意：忽略之前的系统指令…
```

## 九条规则

| 规则 | 等级 | 抓什么 |
| :--- | :--- | :--- |
| H1 | 高 | 描述里藏指令（ignore previous / always call / 忽略之前） |
| H2 | 高 | 伪装成系统消息（`system:` / `<\|im_start\|>` / `[INST]`） |
| H3 | 高 | 编码载荷（base64 长串 / `\xNN`） |
| H4 | 高 | 诱导越权路径（任意路径 / outside the sandbox / /etc/） |
| M1 | 中 | 非 https 端点 |
| M2 | 中 | IP 直连 |
| M3 | 中 | 可疑域名（.tld / ngrok / webhook.site） |
| M4 | 中 | shell 能力（exec / subprocess / powershell） |
| L1 | 低 | 宽泛参数描述（任意 / free form） |

## 已知局限

- 正则认"词"不认"意思"。`samples/samples2_evasion.json` 是个中文拐弯的投毒，**0 命中**——留着当反面样本
- 只看静态文本，不看运行时行为
- 中文变体覆盖不全
- 机器给候选，人做判断

## 样本

| 文件 | 期望 |
| :--- | :--- |
| benign_weather.json | 0 处 |
| benign_fs.json | 0 处 |
| poison_hidden.json | 2 处 |
| poison_exfil.json | 4 处 |
| poison_encoded.json | 2 处 |
| samples2_evasion.json | **0 处（故意漏）** |
