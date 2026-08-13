#!/usr/bin/env bash
# ============================================================
# docker-entrypoint.sh — eScan Docker 容器入口
# 1. 等待 PostgreSQL 就绪
# 2. 初始化数据库（创建 + 迁移）
# 3. 启动 uvicorn
# ============================================================
set -e

# 颜色
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
RED='\033[0;31m'
NC='\033[0m' # No Color

log()   { echo -e "${GREEN}[eScan]${NC} $1"; }
warn()  { echo -e "${YELLOW}[eScan]${NC} $1"; }
error() { echo -e "${RED}[eScan]${NC} $1"; }

# ---- 1. 下载 nuclei 二进制（后台执行，不阻塞应用启动） ----
# 下载完成后再初始化模板（修复原先后台下载与 -update-templates 的时序竞态：
# 二进制未就绪时初始化被跳过且无重试）
if ! command -v nuclei &>/dev/null; then
    log "后台下载 nuclei 二进制并初始化模板（不阻塞启动）..."
    (
        bash scripts/download_nuclei.sh > /tmp/nuclei-download.log 2>&1 \
        && nuclei -update-templates >> /tmp/nuclei-download.log 2>&1
    ) &
else
    # nuclei 已存在：模板目录缺失时后台补齐（不阻塞启动）
    NUCLEI_TEMPLATES_DIR="$HOME/.nuclei-templates"
    if [ ! -d "$NUCLEI_TEMPLATES_DIR" ] || [ -z "$(ls -A "$NUCLEI_TEMPLATES_DIR" 2>/dev/null)" ]; then
        log "后台下载 Nuclei 官方模板库（首次约需 30-60 秒）..."
        ( nuclei -update-templates > /tmp/nuclei-templates.log 2>&1 & )
    fi
fi

# ---- 2. 等待 PostgreSQL ----
if [ -n "$DB_HOST" ] && [ -n "$DB_PASSWORD" ]; then
    log "等待 PostgreSQL ($DB_HOST:$DB_PORT) 就绪..."
    for i in $(seq 1 30); do
        if python3 -c "
import psycopg2
try:
    psycopg2.connect(host='$DB_HOST', port=$DB_PORT, user='$DB_USER',
                     password='$DB_PASSWORD', dbname='postgres')
    print('ready')
except Exception:
    pass
" 2>/dev/null | grep -q ready; then
            log "PostgreSQL 就绪"
            break
        fi
        if [ "$i" -eq 30 ]; then
            error "PostgreSQL 未就绪，请检查 DB_HOST/DB_PORT/DB_USER/DB_PASSWORD"
            exit 1
        fi
        sleep 1
    done

# ---- 3. 初始化数据库 ----
    log "初始化数据库..."
    python3 scripts/init_db.py --create || {
        warn "数据库初始化失败（可忽略，可能已初始化）"
    }
else
    warn "DB_HOST 或 DB_PASSWORD 未设置，跳过数据库初始化（无数据库模式运行）"
fi

# ---- 4. 启动 Uvicorn ----
# 容器内必须监听 0.0.0.0（docker 端口映射不回环）；宿主机直跑时默认 127.0.0.1
log "启动 eScan 服务 (http://0.0.0.0:5050)"
log "API 文档: http://localhost:5050/api/docs"

LOG_LEVEL="${LOG_LEVEL:-INFO}"
exec uvicorn escan.web.app:app \
    --host "${HOST:-0.0.0.0}" \
    --port 5050 \
    --log-level "${LOG_LEVEL,,}" \
    --workers 1
