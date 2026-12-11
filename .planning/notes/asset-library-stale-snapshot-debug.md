# 问题档案：资产库「有漏洞主机」计数与漏洞概览不一致

**记录时间:** 2026-12-11
**状态:** 修复代码已全部推送（至 dc86f47），服务器端最后一步「原子验证」待执行
**现象:** 漏洞概览 28 条漏洞记录（16 个唯一 host），资产库「有漏洞主机」恒为 4

---

## 时间线与已修复的根因（按发现顺序）

| # | commit | 问题 | 机理 | 影响 |
|---|---|---|---|---|
| 1 | `cde8189` | **漏洞行字段全碎** | nuclei 管线用 `-j`（JSONL）输出，`insert_scan_results` 却按旧文本格式 `[tpl] [proto] [sev] url` split —— severity 落 JSON 碎片、matched_url 存整行 JSON。行已入库但页面按严重度/URL 检索等于不存在 | 漏洞概览看似"不入库" |
| 2 | `812dd12` | **Hunter 资产字段映射错** | 鹰图返回字段是 `web_title`/`number`，代码取 `title` → Hunter 资产标题恒 None、备案号被丢弃 | Hunter 资产信息缺失 |
| 3 | `a252c29` | **MIIT 备案子域直查必空** | MIIT 备案库只索引主域：`qq.com`→有结果，`mail.qq.com`→0 条（实测）。step4 从命中 URL 提取的几乎全是子域 → 扫描日志「已备案 0」 | 模板库 ICP 统计恒 0 |
| 4 | `d843a2a` | **补全后资产库不刷新** | Phase03 把 `refresh_asset_library` 全局门控（ASSET_LIB_REFRESH_ON_SCAN 默认关），补全收尾的刷新也被关掉 → 补全 3 条备案但页面读到旧快照 | 有备案筛选旧值 |
| 5 | `dc86f47` | **快照陈旧（架构级根因）** | 资产库所有数字读自聚合快照表 `asset_library`，重建依赖手动/定时触发。全量重建默认关有陈旧窗口、默认开把 O(全库) 成本转嫁给每次扫描——**两种都有后患** | 本档案主角 |

## 最终架构（dc86f47）

```
refresh_asset_library(hosts=None | [host...])
├── hosts=None  → 全量重建（每小时 maintenance 兜底 / 手动按钮 / API）
└── hosts=[...] → 增量：asset_agg / cat_agg / vuln_agg 三处 CTE 注入
                  lower(host)=ANY(主机集) 参数化过滤，仅 upsert 触碰行

触发点：
├── 扫描收尾（无条件）：触碰集 = 本任务 host_results 的 DISTINCT host
├── 补全收尾（无条件）：触碰集 = 本轮全部查询主机（all_touched_hosts，不随 flush 重置）
└── ASSET_LIB_REFRESH_ON_SCAN（默认 0）：额外的全量重建，仅怀疑漂移时开
```

成本模型：每次收尾 O(任务主机数)，与库总量无关；增量与全量走**同一份聚合 SQL**（token 替换注入过滤，不用 f-string——SQL 里 `'{}'` 数组字面量会与 f-string 冲突，这个坑已踩过并绕开）。

## 验证记录

### ✅ 聚合 SQL 在真实 PostgreSQL 上验证通过

临时 PG 容器 + 复刻用户数据形态（1 任务/2 模板/16 host/16 干净漏洞行）：
- 全量刷新：16 行资产全入库，**16/16 host vuln_count=1** ✓
- 增量模式：SQL 渲染正确（ANY 过滤 ×3、参数 2 项、token 无残留）✓
- 注意：host_results.template_id **必须**有值（真实 step3 写 real_id），否则 JOIN 全断——这列是三环链接的枢纽

### ✅ 用户服务器数据链路已通（psql 诊断）

```
模板ID为空 = 0 | 模板ID不匹配 = 0 | 链路通 = 26
```
vuln_agg 在其数据上独立跑出 **16 个 host**（海康 2×6 + Discuz 14×1 = 26 行）——与漏洞概览 28 条吻合。

### ⏳ 未收口：服务器 asset_library 表仍为 4

- 刷新 API 日志有 200 OK，但**无时间戳**，无法证明发生在数据对齐之后
- 脚本化 curl 因密码特殊字符导致 token 提取失败（401），该次未执行
- 结论：**尚未在"数据已对齐"的状态下成功执行过一次刷新**，或执行了但结果异常待证

## 收口清单（服务器上执行）

```bash
cd ~/escan && git log --oneline -1        # 必须 ≥ dc86f47
docker compose up -d --build
```

**路径 A（10 秒原子验证）**：资产库页点「刷新」→ 5 秒内 psql 跑
`SELECT count(*) FROM asset_library WHERE vuln_count > 0;`
→ >4 即收口；仍 =4 则抓 `docker compose logs escan --since 10m | grep -iE "refresh|Error"` 连同按钮 toast 文字一起定位（此时为真异常）。

**路径 B（必然成功）**：完整跑一轮扫描 → 收尾日志出现
`资产库增量刷新: task=xxx 触碰 N host（库总 2655 行）` → 页面核对。

**历史脏数据清理（可选）**：
```sql
DELETE FROM scan_results WHERE severity LIKE '%"severity"%';
```

## 结构性备忘（不再踩的坑）

1. **漏洞概览的备案 ≠ 资产库补全的备案**：前者只认扫描任务自身的 step4 产物（同任务三环 JOIN），后者挂在补全任务上——两者独立，补全多少条都不会出现在漏洞概览。
2. **「有漏洞主机」类统计数字一律读 `asset_library` 快照表**——任何"实时性"诉求都必须走扫描/补全收尾的（增量）刷新，或手动按钮；直接改前端拿不到新数据。
3. **host_results.template_id 是三环枢纽**：排查这类问题时第一条 SQL 就是查它的空值/对齐率。
4. **nuclei 输出格式是 JSONL**：任何解析 nuclei 结果的新代码，先 `line.startswith("{")` 分流。
