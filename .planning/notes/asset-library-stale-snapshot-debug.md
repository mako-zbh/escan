# 问题档案：资产库「有漏洞主机」计数与漏洞概览不一致

**记录时间:** 2026-12-11
**状态:** 原子验证已执行（刷新链路正常）；真正根因 = 聚合输入缺口 + 增量刷新隐性崩溃，修复已完成待部署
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

1. **漏洞概览的备案 ≠ 资产库补全的备案**（已废止，2026-12-11）：原口径只认扫描任务自身的
   step4 产物（同任务三环 JOIN），导致「有备案」筛选项恒为空（实测 18 对命中 0）。
   现已统一为**全库 host 口径**（ip 相等 / 域名相等 / 子域回退，与资产库 icp_dedup 同语义），
   补全任务写入的备案同样在漏洞概览生效（详见 `dao/results.py::_VULN_ICP_*`）。
2. **「有漏洞主机」类统计数字一律读 `asset_library` 快照表**——任何"实时性"诉求都必须走扫描/补全收尾的（增量）刷新，或手动按钮；直接改前端拿不到新数据。
3. **host_results.template_id 是三环枢纽**：排查这类问题时第一条 SQL 就是查它的空值/对齐率。
4. **nuclei 输出格式是 JSONL**：任何解析 nuclei 结果的新代码，先 `line.startswith("{")` 分流。

---

## 2026-12-11 原子验证结果与第二层根因（续）

### ✅ 原子验证已执行（st 服务器，脚本 `scripts/verify_asset_lib.sh`）

- 服务器 HEAD 拉到 635d1e9（含 dc86f47），容器 healthy，容器内代码已确认含增量刷新
- 刷新 API 真实执行：`{'rows': 2655, 'elapsed_ms': 451}`，容器内 python 登录（密码特殊字符免疫）
- **结果：vuln>0 仍 = 4** → 刷新链路无问题，问题在聚合输入（下方）

### 三环诊断（psql 实测）

```
vuln_agg 口径 = 28 行 / 16 host（与漏洞概览吻合，链路通）
16 host 中仅 4 个在 discovered_assets 有行；12 个孤儿 host 的资产行根本不存在
scan_results 28 行 severity 全 NULL；raw_line 全为纯 URL 文本（0 JSON / 0 severity）
```

- **孤儿 host 机理**：`--resume` / 增量缓存（24h NUCLEI_RESULTS）会把**历史结果行回灌**
  `scan_results`（纯 URL 行），这些 host 从未走过当前版 step1 的资产采集 →
  discovered_assets 无行 → asset_agg 驱动的聚合把它们漏掉。**这是活功能的固有产物，会复发**
- **severity 不可恢复**：raw_line 里没有任何 severity 信息；页面这 28 行 severity 为空是预期
- 4 个任务的 discovered_assets 本身健康（6591 行，无 NULL host/port），保留策略未删数据

### 新发现的隐性 bug：增量刷新一直崩溃（已修复）

聚合 SQL 的 icp 子域回退用了 `host LIKE '%.' || i.host` —— psycopg2 带参执行时
裸 `%` 被当格式化字符（`argument formats can't be mixed`）→ **增量刷新（扫描/补全收尾触发）
自引入以来每次都崩**，被 `_refresh_asset_library_if_enabled` 的 warning 吞掉；
档案里"增量模式验证通过"只是 SQL 渲染层面，从未真正带参执行过。

### 修复内容（本地 escan/database/dao/asset_library.py，待提交部署）

1. `vuln_hits`/`vuln_agg`：port/scheme 从 matched_url 解析（默认端口按 scheme 回退）
2. 主查询驱动 = `asset_agg ∪ vuln_agg`：有漏洞但缺资产行的 host 也进快照（vuln-only 行）
3. 清理 DELETE 豁免 vuln 行；增量模式下删除范围限缩到触碰主机
4. icp 子域回退 `LIKE` → `RIGHT()`（修复增量刷新带参崩溃）
5. SQL 内不得出现裸 `%`（含注释）——psycopg2 带参模式硬约束，RIGHT() 等价实现

### 验证记录

- 本地临时 PG 端到端（复刻 16 host / 12 孤儿 / icp / 旧格式行形态）：6 断言全过
  （全量 16/16 host、孤儿行含 ICP、https:8443 解析、severity、增量不误删、增量保 icp/vuln）
- `pytest tests/` 375 passed；ruff / mypy 干净

### 新收口清单

```bash
# 本地：提交 + 推送（asset_library.py 修复 + 本档案更新）
# 服务器（SSH host st，免密已配置）：
cd ~/escan && git pull && docker compose up -d --build   # 必须重建，SKIP_BUILD=1 不够
SKIP_BUILD=0 bash scripts/verify_asset_lib.sh            # 预期：vuln>0 = 16（4 → 16）
```
