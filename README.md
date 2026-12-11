# eScan — 漏洞扫描工具链

基于 **FOFA/Hunter** + **Nuclei** + **MIIT ICP** + **DeepSeek AI** 的漏洞扫描工具链，提供 **React SPA Web Dashboard** 实时监控。

---

## 🚀 快速开始

### 方式一：Docker（推荐）

```bash
# 1. 配置环境变量
cp .env .env.local
# 编辑 .env.local 填入 FOFA_KEY / HUNTER_API_KEY / DB_PASSWORD 等
# 远程访问务必设置 ADMIN_PASSWORD（否则仅限 127.0.0.1 使用）

# 2. 一键构建 + 启动（含 PostgreSQL）
./scripts/docker-build.sh

# 浏览器打开 http://localhost:5050
```

其他命令：
```bash
./scripts/docker-build.sh --build-only   # 仅构建镜像
./scripts/docker-build.sh --stop         # 停止服务
./scripts/docker-build.sh --logs         # 查看实时日志
./scripts/docker-build.sh --restart      # 重建并重启
```

### 方式二：本地开发（uv 管理）

```bash
git clone <repo> && cd escan

# 安装依赖（Python 3.11+，由 uv 管理）
uv sync
cp .env .env.local   # 编辑 .env.local 填入真实值

# 前端
cd frontend && npm install && cd ..

# 初始化数据库（首次使用；PostgreSQL 需已启动）
uv run python scripts/init_db.py --create

# 启动（FastAPI :5050 + Vite 开发服务器 :5173）
uv run escan server

# 或仅后端
uv run uvicorn escan.web.app:app --host 127.0.0.1 --port 5050
```

浏览器打开 `http://localhost:5050`。

> 🔒 默认仅监听本机（`127.0.0.1`）。如需局域网访问：先设置 `ADMIN_PASSWORD`（启用登录认证），
> 再将 `HOST=0.0.0.0` 写入 `.env.local`。**不要在未设置 `ADMIN_PASSWORD` 的情况下对外监听**——
> 认证未启用时任何网络可达者都能完全管理服务（启动日志会告警）。

---

## ✨ 核心特性

| 特性 | 说明 |
|------|------|
| 🔍 **多引擎资产收集** | FOFA / Hunter 双引擎，地域筛选 |
| ⚡ **Nuclei 漏洞扫描** | 每个模板独立扫描专属资产，避免交叉扫描 |
| 📋 **ICP 备案查询** | IP 反查走 ip138，备案查询走内置 icp_query（工信部官方，滑块验证码自动识别），爱站作为备用；域名直查自动回退根域 |
| 🗂️ **资产库** | 资产按通用系统类型（指纹）、ICP 备案省份分类检索；一键 ICP 补全（默认只补有漏洞且无备案的资产，查过即标记不再重复，支持断点续跑） |
| 🤖 **AI 模板生成** | DeepSeek AI 从漏洞描述生成 Nuclei YAML 模板，含 OCR + 4 级查重 |
| 📡 **漏洞情报接入** | `escan intel` 多源统一接入（官方 nuclei-templates / Awesome-POC / 本地 MD·xray 归档）→ 六步清洗 → 自建库；缺查询 AI 兜底回填，待审队列人工审阅 |
| 🖥️ **Web Dashboard** | React + TypeScript + Vite（shadcn/ui 深色主题），实时日志 SSE 推送 |
| 🔄 **断点续扫** | `--resume` 从上次中断位置继续 |
| 🧠 **增量扫描** | 24h 缓存命中跳过，仅查询新模板 |
| 🌐 **全局代理池** | 轮询/随机策略，各组件独立开关，批量验证添加 |
| ⚙️ **配置热生效** | 修改 `.env` / `.env.local` 自动监听重载；前端设置页固定表单，保存即生效无需重启 |
| 🐳 **Docker 一键部署** | docker-compose：PostgreSQL + eScan 单端口运行 |

---

## 🏗️ 架构

```
┌─ CLI ──────────────────────────────────────────────────┐
│  escan agent convert|batch|check     AI 模板生成     │
│  escan pipeline categorized|icp-enrich  扫描流水线    │
│  escan server                         Web 服务启动    │
└────────────────────────────────────────────────────────┘

┌─ Web Dashboard (:5050) ───────────────────────────────┐
│  React + TypeScript + Vite（shadcn/ui）                │
│  仪表盘 · 模板库 · 扫描任务 · 漏洞总览 · 资产库 · ICP    │
│  情报源 · 代理池管理 · 设置（保存即生效） · 实时日志 SSE  │
└────────────────────────────────────────────────────────┘
                           ↕ HTTP
┌─ FastAPI (:5050) ─────────────────────────────────────┐
│  REST API + PostgreSQL 14 表 + 内置 MIIT ICP           │
│  SSE 事件流：进度 + 日志 + 实时推送                      │
└────────────────────────────────────────────────────────┘

┌─ Pipeline ─────────────────────────────────────────────┐
│  Step 1: FOFA/Hunter 资产收集（可配资产数 1-10000）     │
│  Step 2: Nuclei 模板扫描（每模板只扫专属资产）           │
│  Step 3: Host/IP 提取                                   │
│  Step 4: ICP 备案查询（内置 icp_query + ip138 + 爱站）   │
└────────────────────────────────────────────────────────┘
```

---

## 🔧 配置

加载优先级：**环境变量 > .env.local > .env > 默认值**。配置文件被 mtime 监听，修改后自动重载（3 秒节流，无需重启），也可 `curl -X POST http://localhost:5050/api/config/reload` 手动触发。

> 💡 前端「设置」页为固定表单（43 项、7 个分组），修改后点击保存立即生效，无需重启服务。

### 搜索引擎

| 环境变量 | 说明 |
|---|---|
| `FOFA_KEY` | FOFA 官方 API Key（推荐，优先级高于代理）|
| `FOFA_API` | FOFA 代理接口地址 |
| `FOFA_PROXY_COOKIE` | FOFA 代理 Cookie |
| `FOFA_SIZE` | 每模板查询资产数（默认 `100`） |
| `FOFA_DELAY` | FOFA 查询最小间隔秒数（默认 `2.5`，含随机抖动；代理反爬抑制，`0` 关闭） |
| `FOFA_COOLDOWN` | 连续连接失败后的熔断冷却秒数（默认 `300`；WAF 封禁窗口内停止连打） |
| `HUNTER_API_KEY` | Hunter 官方 API Key（推荐） |
| `HUNTER_API` | Hunter 官方 API（默认 `https://hunter.qianxin.com/openApi/search`） |
| `HUNTER_SIZE` | 每模板查询资产数（默认 `100`） |
| `HUNTER_DELAY` | Hunter 查询全局最小间隔秒数（默认 `3.0`，含随机抖动；官方 API 配额保护，`0` 关闭） |
| `HUNTER_RETRY_DELAY` | Hunter 429 限流重试基础等待秒数（默认 `10`，指数退避） |
| `SEARCH_ENGINE` | 默认引擎 `hunter`（主力引擎） |

### 数据库

| 环境变量 | 默认值 | 说明 |
|---|---|---|
| `DB_HOST` | `localhost` | PostgreSQL 主机 |
| `DB_PORT` | `5432` | 端口 |
| `DB_NAME` | `escan` | 数据库名 |
| `DB_USER` | `escan` | 用户名 |
| `DB_PASSWORD` | （空） | 密码，未配置时 DB 功能跳过 |
| `DATA_RETENTION_DAYS` | `0`（关闭） | 数据保留天数：>0 时后台治理定期清理该天数前的扫描任务及全部子表（日志/资产/漏洞/备案等，按任务级联删除） |

### 数据备份

迁移为 forward-only（无 down 迁移），回滚手段 = 备份恢复：

```bash
# 手动备份（保留 14 天，产物在 backups/）
./scripts/backup_db.sh 14

# 定时备份（crontab -e，每天 03:10）
10 3 * * * cd /path/to/escan && ./scripts/backup_db.sh 14 >> backups/backup.log 2>&1

# 恢复
gunzip -c backups/escan-xxx.sql.gz | docker compose exec -T db psql -U escan -d escan
```

### 代理池

| 环境变量 | 默认值 | 说明 |
|---|---|---|
| `PROXY_FILE` | `proxies.txt` | 代理列表文件 |
| `PROXY_STRATEGY` | `round_robin` | 策略：`round_robin` / `random` |
| `PROXY_COOLDOWN` | `60` | 失败冷却秒数 |
| `PROXY_MAX_FAILURES` | `3` | 连续失败阈值 |
| `PROXY_ENABLED_FOFA` | `0` | FOFA 启用代理 |
| `PROXY_ENABLED_HUNTER` | `0` | Hunter 启用代理 |
| `PROXY_ENABLED_NUCLEI` | `0` | Nuclei 启用代理 |
| `PROXY_ENABLED_ICP` | `0` | ICP 查询启用代理 |
| `PROXY_ENABLED_DEEPSEEK` | `0` | DeepSeek 启用代理 |

### 其他

| 环境变量 | 默认值 | 说明 |
|---|---|---|
| `DEEPSEEK_API_KEY` | — | DeepSeek API 密钥（agent 命令必填） |
| `DEEPSEEK_MODEL` | `deepseek-v4-flash` | AI 模型 |
| `LOG_LEVEL` | `INFO` | 日志级别 |
| `AGENT_CONCURRENCY` | `3` | 批量转换并发数 |
| `ICP_THREADS` | `2` | ICP 查询并发数 |
| `SCAN_MAX_CONCURRENT` | `2` | Web 同时运行的 nuclei 扫描任务数上限（超限 429） |
| `INTEL_MAX_CONCURRENT` | `1` | ICP 补全/情报同步任务并发上限（超限 429） |
| `AIZHAN_COOKIE` | — | 爱站 Cookie（ICP 备用查询源） |
| `HOST` | `127.0.0.1` | Web 监听地址；无 `ADMIN_PASSWORD` 时请勿对外监听（Docker 容器内固定 `0.0.0.0`） |
| `ADMIN_USERNAME` | `admin` | 管理员用户名 |
| `ADMIN_PASSWORD` | （空） | 非空即启用 JWT 登录认证（推荐对外部署必设） |

### 漏洞情报

| 环境变量 | 默认值 | 说明 |
|---|---|---|
| `INTEL_GITHUB_TOKEN` | （空） | GitHub API token（可选，提高下载/API 限额） |
| `INTEL_MD_DIR` | `intel-md` | 本地 MD 漏洞文章归档目录（相对项目根） |
| `INTEL_XRAY_DIR` | `intel-xray` | 本地 xray poc 归档目录（如 PeiQi 镜像） |
| `INTEL_CACHE_DIR` | `.intel-cache` | GitHub tarball 下载缓存 + 待审条目原始内容 |

---

## 📖 命令参考

### Agent — AI 模板生成

```bash
escan agent convert <md>              # 单文件转换
escan agent convert <md> --force      # 强制重新生成（忽略查重）
escan agent check <md|dir>            # 查重检测（不生成 POC）
escan agent batch <dir>               # 批量转换（仅新增，自动查重）
escan agent batch <dir> --force       # 强制全量生成
```

**查重引擎（四级匹配）：**

| 级别 | 条件 | 动作 |
|---|---|---|
| L1-CVE | CVE 编号一致 | 跳过 |
| L2-FOFA+Path | FOFA + 请求路径一致 | 跳过 |
| L3-FOFA | FOFA 语法一致 | 跳过 |
| L4-Title | 标题相似度 > 80% | 仅警告 |

L1-L3 命中自动跳过 API 调用，`--force` 忽略查重。

**转换流程：** 解析 MD → OCR 截图 → 查重检测 → DeepSeek API 生成 YAML → nuclei 校验 → 原子写入。

### Pipeline — 扫描流水线

```bash
# 基础用法
escan pipeline categorized [poc_dir]              # 全量分类扫描
escan pipeline categorized-incremental [poc_dir]   # 增量扫描（24h 缓存）
escan pipeline categorized --resume                 # 从断点恢复
escan pipeline search <query>                       # 单条资产查询
escan pipeline status                               # 扫描状态概览

# 地域筛选（可选，留空查全部）
escan pipeline categorized --region CN              # 仅查中国资产
escan pipeline categorized --region 北京            # 仅查北京

# Web UI 中还可指定每模板资产数（默认 100，最大 10000）
```

**4 步流水线：** 资产收集 → Nuclei 扫描 → Host 提取 → ICP 备案查询

### Pipeline — 资产库 ICP 补全

```bash
escan pipeline icp-enrich                    # 补全备案（默认：有漏洞且无备案的资产）
escan pipeline icp-enrich --all              # 重查全部主机（不限定无备案）
escan pipeline icp-enrich --no-vuln-only     # 包含无漏洞的资产
escan pipeline icp-enrich --category 中间件  # 仅补全指定系统类型
escan pipeline icp-enrich --province 北京    # 仅补全指定备案省份
escan pipeline icp-enrich --limit 500        # 最多处理 500 个主机
escan pipeline icp-enrich --resume           # 从断点续跑（范围参数自动恢复）
```

查询策略：IPv4 先用 **ip138** 反查域名，再对每个域名走内置 **icp_query**（工信部官方）；域名资产直接查；子域名无结果自动回退根域；全部失败用**爱站**兜底。
查询过的主机（无论是否查到备案）会写入 `icp_checked_at` 标记，下次补全自动过滤，不再重复消耗查询额度；`--all` 可强制重查。

### Intel — 漏洞情报统一接入

```bash
# 同步（默认 official + md-dir；awesome-poc / xray-dir 需显式 --source）
escan intel sync                                # 增量同步，幂等可重跑
escan intel sync --source awesome-poc --limit 100
escan intel sync --dry-run                      # 只清洗预览，不落库
escan intel sync --backfill-ai                  # 缺查询时 DeepSeek 兜底生成
escan intel sync --auto-approve                 # 无查询的模板也入库
escan intel list --status pending               # 查看审阅队列
escan intel backfill-fofa --dry-run             # AI 批量补全无查询模板（先抽查）

# 本地归档目录：把公众号/先知 MD 放进 intel-md/，xray poc 放进 intel-xray/
```

**来源与清洗：** 多源适配器（GitHub 仓库 / 本地归档）→ 归一化 → 指纹提取 →
查询解析（来源自带 metadata > fofa_queries.yaml 命中 > AI 兜底）→ 系统分类 →
4/5 级跨源查重 → nuclei 校验 → 自建库。每条来源条目记入 `intel_entries`
（pending/imported/duplicate/invalid/rejected），支持 Web 审阅队列与断点增量。

### Server — Web 服务

```bash
# 启动器（后端 + Vite 开发服务器）
uv run escan server

# 仅后端
uvicorn escan.web.app:app --host 0.0.0.0 --port 5050
```

---

## 🖥️ Web Dashboard

前端基于 **React + TypeScript + Vite**（Tailwind v4 + shadcn/ui，深色主题），后端 FastAPI 单端口托管。

| 模块 | 说明 |
|---|---|
| **仪表盘** | 统计概览：任务数、漏洞数、资产数 |
| **模板库** | 浏览/筛选/搜索 Nuclei 模板，查看资产、命中、ICP 统计与详情 |
| **扫描任务** | 启动扫描（类型/引擎/地域/资产数）、实时日志 SSE 推送、停止/继续、进度显示 |
| **漏洞总览** | 跨模板漏洞表，ICP 备案关联，CSV 导出 |
| **资产库** | 按系统类型 / 备案省份 / 是否有备案 / 是否有漏洞筛选；主机端口明细；ICP 补全任务 |
| **情报源** | 漏洞来源同步（官方模板库/文章库/本地归档）、清洗统计、待审队列入库/丢弃 |
| **ICP 查询** | 输入域名或单位名，调用内置 icp_query（工信部官方） |
| **代理池管理** | 添加/删除/测试代理，批量验证添加，各组件独立开关 |
| **设置** | 固定表单（43 项 7 分组），保存即生效 |
| **实时日志** | 扫描过程中各步骤实时推送至浏览器 |

---

## 🐳 Docker 部署

### 跨服务器部署（全新机器，推荐）

目标服务器只需 Docker + compose 插件：

```bash
git clone <repo> && cd escan
./scripts/deploy.sh                  # 一键：生成 .env.local（含随机管理员密码，仅显示一次）
                                     #       补齐挂载点 → 构建 → 启动 → 健康检查
# 或预设密码：ADMIN_PASSWORD=你的密码 ./scripts/deploy.sh
```

部署完成后在设置页填 FOFA/HUNTER/DEEPSEEK key（或编辑 .env.local 后 `docker compose restart escan`），均热重载生效。

安全护栏：容器内 HOST 固定 0.0.0.0，若 ADMIN_PASSWORD 为空 entrypoint **拒绝启动**（免认证禁止对外监听）；确要放行设 `ALLOW_NO_AUTH=1`（自担风险）。

配置优先级：容器 env > `.env.local` > `.env`（均热重载）。compose 只钉死基础设施项（DB 连接/HOST），业务参数（并发度、保留策略、导出上限、FOFA_SIZE 等）走挂载的 env 文件，settings 页可直接改。

已有数据迁移到新服务器：旧机 `./scripts/backup_db.sh` → scp 备份文件与 `nuclei-poc/` → 新机部署后 `gunzip -c 备份.sql.gz | docker compose exec -T db psql -U <DB_USER> -d <DB_NAME>`。

#### 国内服务器加速（镜像拉取/构建慢时）

拉取基础镜像慢（Docker Hub 限流）→ 改服务器 `/etc/docker/daemon.json` 后重启 docker：

```json
{ "registry-mirrors": ["https://docker.1ms.run", "https://docker.m.daocloud.io"] }
```

```bash
sudo systemctl restart docker && docker compose pull   # 镜像可用性时常变化，可换其他可用源
```

构建阶段（npm ci / pip install）慢 → 宿主 `.env` 设（compose 已接通）：

```bash
NPM_REGISTRY=https://registry.npmmirror.com
PIP_INDEX_URL=https://pypi.tuna.tsinghua.edu.cn/simple
```

nuclei 二进制与模板下载已内置 ghfast.top 镜像回退，无需配置。

### 文件结构

```
├── Dockerfile                  # 多阶段构建（frontend-builder → python 运行时）
├── docker-compose.yml          # PostgreSQL + eScan 服务编排
├── .dockerignore
└── scripts/
    ├── deploy.sh               # 全新服务器一键部署引导（幂等）
    ├── docker-build.sh         # 一键构建启动脚本
    ├── docker-entrypoint.sh    # 容器入口（nuclei 下载 → DB 等待 → 迁移 → 安全护栏 → 启动）
    └── download_nuclei.sh      # nuclei 运行时下载
```

### 挂载卷

| 路径 | 类型 | 用途 |
|------|------|------|
| `output/` | 命名卷 | 扫描输出结果 |
| `logs/` | 命名卷 | 运行时日志 |
| `nuclei-poc/` | 绑定挂载 | Nuclei POC 模板 |
| `proxies.txt` | 绑定挂载 | 代理列表 |
| `.env` / `.env.local` | 绑定挂载 | 配置文件 |

### 架构

```
docker-compose.yml
├── db (postgres:16-alpine, 5432)
│   └── pgdata 卷
└── escan (escan:latest, 5050)
    ├── output 卷
    ├── logs 卷
    ├── ./nuclei-poc → /app/nuclei-poc
    ├── ./proxies.txt → /app/proxies.txt
    ├── ./.env → /app/.env
    └── ./.env.local → /app/.env.local
```

---

## 🗄️ 数据库

### Schema 迁移（v0 → v10）

| v | 内容 |
|---|------|
| 1 | 8 张核心表：模板、任务、资产、结果、ICP、缓存、去重、版本 |
| 2 | scan_results/host_results/icp_results 去重约束 |
| 3 | checkpoint_snapshots 断点续扫 |
| 4 | template_scan_coverage、icp_stats、URL 注册表、物化视图 |
| 5 | scan_logs 实时日志 |
| 6 | icp_results 增加 template_id + asset_id 直接关联 |
| 7 | dedup query 索引优化 |
| 8 | 热查询路径组合索引 |
| 9 | 资产库：asset_library 表 + category / icp_province 分类字段 |
| 10 | 移除无消费方的物化视图（大表连接爆炸） |
| 11 | 漏洞情报接入：intel_entries（审阅队列/幂等）+ intel_sync_state（增量游标） |
| 12 | 资产库 icp_checked_at：ICP 已查标记（查过无备案的不再反复查询） |

### 初始化

```bash
# 查看当前状态
uv run python scripts/init_db.py --status

# 首次初始化
uv run python scripts/init_db.py --create

# 删除重建
uv run python scripts/init_db.py --drop
```

### 表结构

16 张表（物化视图已全部移除）：

```
poc_templates ──── 模板库
scan_tasks ─────── 扫描任务
discovered_assets  发现资产
scan_results ───── Nuclei 命中
host_results ───── 提取的主机/域名
icp_results ────── ICP 备案
asset_library ──── 资产库（聚合视图，host+port+scheme 唯一）
intel_entries ──── 情报条目（来源记账 + 审阅队列）
intel_sync_state ─ 情报来源增量游标
query_cache ────── 查询缓存
dedup_index ────── AI 去重索引
scan_logs ──────── 扫描实时日志
checkpoint_snapshots  断点续扫
template_scan_coverage 模板覆盖
template_icp_stats ── ICP 统计
global_url_registry ─  URL 注册表
```

---

## 🛟 运维

### 数据库备份

`scripts/backup_db.sh` 是 pg_dump 的包装：自动从 `.env.local`（优先）/ `.env` 读取 `DB_*` 连接配置，输出 gzip 压缩的纯 SQL 到 `backups/db-YYYYmmdd-HHMMSS.sql.gz`。

```bash
# 默认输出 backups/db-<时间戳>.sql.gz
./scripts/backup_db.sh

# 指定输出路径
./scripts/backup_db.sh --output /tmp/vulnscan.sql.gz
```

建议 crontab 每日备份：

```bash
0 3 * * * cd /path/to/escan && ./scripts/backup_db.sh >> logs/backup.log 2>&1
```

### 迁移仅前进，无回滚

Schema 迁移（`MIGRATIONS`，见上表）**只向前推进，不提供降级脚本**：删列/改类型类变更无法安全映射回旧结构，强行回滚会丢数据。

- 需要"回滚"时，唯一安全手段是**恢复备份**：

  ```bash
  gunzip -c backups/db-<时间戳>.sql.gz | psql -h <host> -U <user> <dbname>
  ```

- 升级 / 执行新迁移前，先跑一次 `./scripts/backup_db.sh`。

---

## 📁 项目结构

```
escan/
├── escan/
│   ├── config.py              # 集中配置（热重载支持）
│   ├── cli.py                 # CLI 入口
│   ├── agent/                 # AI 模板生成
│   │   ├── converter.py       # MD→YAML 核心转换器
│   │   ├── prompts.py         # 7 种漏洞类型 Prompt
│   │   ├── ocr.py             # GLM-OCR 图片识别
│   │   ├── validator.py       # YAML 校验 + 自动重试
│   │   └── dedup.py           # 4 级查重引擎
│   ├── pipeline/              # 扫描流水线
│   │   ├── orchestrator.py    # 流水线编排器
│   │   ├── fofa.py            # FOFA 查询
│   │   ├── hunter.py          # Hunter 查询
│   │   ├── nuclei.py          # Nuclei 扫描调用
│   │   ├── icp.py             # ip138 反查 + 爱站兜底
│   │   ├── icp_enrich.py      # 资产库 ICP 补全（断点续跑）
│   │   ├── icp_query/         # 内置 ICP 查询引擎（ymicp，工信部官方）
│   │   ├── miit_icp.py        # MIIT 官方 ICP 封装
│   │   ├── cache.py           # 增量缓存
│   │   └── checkpoint.py      # 断点续扫
│   ├── intel/                 # 漏洞情报统一接入
│   │   ├── models.py          # RawIntel 归一化模型 + 状态常量
│   │   ├── sources/           # 来源适配器（GitHub 仓库 / MD / xray 归档）
│   │   ├── clean.py           # 六步清洗管道（指纹/查询/分类/查重/校验）
│   │   ├── ai_backfill.py     # AI 兜底生成 FOFA 查询 + backfill-fofa
│   │   ├── store.py           # 落库（文件 + fofa store + DB 记账）
│   │   ├── review.py          # 审阅 approve/reject
│   │   └── sync.py            # 同步编排（CLI / Web 后台线程共用）
│   ├── database/              # 数据访问层
│   │   ├── models.py          # DDL + 10 版迁移
│   │   ├── dao.py             # CRUD 操作
│   │   └── connection.py      # 连接池（自愈）
│   ├── utils/
│   │   ├── network.py         # IP/YAML/FOFA 解析
│   │   ├── proxy.py           # 代理池
│   │   └── retry.py           # 指数退避重试
│   └── web/                   # FastAPI
│       ├── app.py             # 应用入口 + 前端静态托管
│       ├── routes/            # REST + SSE 路由（按域拆分：scans/assets/
│       │                      #   intel/config/proxy/settings/templates/...）
│       ├── models.py          # Pydantic 模型
│       ├── auth.py            # JWT 认证
│       ├── sse.py             # SSE 事件流管理器
│       ├── settings_fields.py # 设置页固定表单字段定义
│       └── launcher.py        # 启动器
├── frontend/                  # React + TypeScript + Vite
│   ├── src/
│   │   ├── pages/             # Dashboard / Templates / Scan / Vulnerabilities /
│   │   │                      # AssetLibrary / AssetDetail / Intel / Proxy / Settings / Login
│   │   ├── components/        # shadcn/ui 复用组件
│   │   ├── hooks/             # queries.ts（TanStack Query 集中层）/
│   │   │                      # useSSE / useSSELogs / useSSEStream（实时流）
│   │   ├── services/api.ts    # API 调用（唯一 fetch 层）
│   │   └── types/index.ts     # TypeScript 类型定义
│   └── package.json
├── Dockerfile                 # 多阶段构建
├── docker-compose.yml         # 服务编排
├── scripts/
│   ├── docker-build.sh        # 构建启动脚本
│   ├── docker-entrypoint.sh   # 容器入口
│   └── init_db.py             # 数据库初始化
├── .env                       # 配置模板
├── .env.local                 # 本地配置（不提交 Git）
└── pyproject.toml
```

---

## 🔌 API 概览

| 方法 | 路径 | 说明 |
|------|------|------|
| `GET` | `/api/stats` | 仪表盘统计 |
| `GET` | `/api/templates` | 模板列表 |
| `GET` | `/api/templates/{id}` | 模板详情（含 urls/domains/icp/vulns 子资源） |
| `GET` | `/api/tasks` | 扫描任务列表 |
| `POST` | `/api/scans` | 触发扫描 |
| `POST` | `/api/scans/{id}/stop` | 停止任务 |
| `POST` | `/api/scans/{id}/resume` | 继续已停止的任务（ICP 补全走断点续跑） |
| `GET` | `/api/scans/{id}/stream` | SSE 进度流 |
| `GET` | `/api/scans/{id}/logs/stream` | SSE 日志流 |
| `GET` | `/api/scans/{id}/logs` | 历史日志 |
| `POST` | `/api/icp/query` | 域名/单位名 ICP 查询（内置 icp_query） |
| `POST` | `/api/icp/enrich` | 启动资产库 ICP 补全（默认仅无备案 + 有漏洞，支持分类/省份/数量过滤） |
| `GET` | `/api/intel/stats` | 情报条目状态统计 |
| `GET` | `/api/intel/entries` | 情报条目列表（审阅队列） |
| `POST` | `/api/intel/sync` | 启动情报同步（后台任务） |
| `GET` | `/api/intel/sync/{task_id}` | 情报同步状态 + 日志 |
| `POST` | `/api/intel/entries/{id}/review` | 审阅：approve 入库 / reject 丢弃 |
| `GET` | `/api/assets` | 资产库列表（分类/省份/备案/漏洞筛选） |
| `GET` | `/api/assets/stats` | 资产库统计 |
| `GET` | `/api/assets/export` | 资产库 CSV 导出 |
| `POST` | `/api/assets/refresh` | 重建资产库聚合 |
| `GET` | `/api/vulnerabilities` | 漏洞列表（ICP 关联） |
| `GET` | `/api/vulnerabilities/export` | 漏洞 CSV 导出 |
| `GET` | `/api/settings/meta` | 设置页字段元数据（固定表单） |
| `GET` / `PUT` | `/api/settings` | 读取 / 保存设置（保存即生效） |
| `GET` / `PUT` | `/api/config?source=env\|local` | 配置文件原始读写（脱敏） |
| `POST` | `/api/config/reload` | 手动热重载配置 |
| `GET` | `/api/proxy/status` | 代理池状态 |
| `POST` | `/api/proxy/add` | 添加代理 |
| `POST` | `/api/proxy/test` | 测试代理 |
| `POST` | `/api/proxy/batch-test` | 批量测试代理 |
| `POST` | `/api/proxy/batch-add` | 批量添加代理 |
| `PUT` | `/api/proxy/toggle` | 组件代理开关 |
| `GET` | `/api/docs` | Swagger 文档 |

---

## 📄 License

MIT
