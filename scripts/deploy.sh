#!/usr/bin/env bash
# ============================================================
# deploy.sh — eScan 全新服务器 Docker 一键部署引导
#
# 在目标服务器上（已装 Docker + compose 插件）：
#   git clone <repo> && cd escan && ./scripts/deploy.sh
#
# 做的事（全部幂等，可重复执行）：
#   1. 检查 docker / compose 插件
#   2. .env.local 不存在时从 .env 复制生成，并自动注入：
#      - JWT_SECRET（openssl rand -hex 32）
#      - ADMIN_PASSWORD（可用环境变量传入：ADMIN_PASSWORD=xxx ./scripts/deploy.sh）
#   3. 补齐 bind-mount 挂载点：nuclei-poc/ 目录、proxies.txt 空文件
#      （否则 compose 会把它们创建成「目录」导致容器内读取异常）
#   4. docker compose up -d --build
#   5. 等待健康检查通过，打印访问地址
#
# 部署后补配置（二选一，热重载生效）：
#   - Web 设置页（登录后右上角设置）填 FOFA/HUNTER/DEEPSEEK 等 key
#   - 或编辑 .env.local 后 docker compose restart escan
# ============================================================
set -euo pipefail

GREEN='\033[0;32m'; YELLOW='\033[1;33m'; RED='\033[0;31m'; NC='\033[0m'
log()   { echo -e "${GREEN}[deploy]${NC} $1"; }
warn()  { echo -e "${YELLOW}[deploy]${NC} $1"; }
error() { echo -e "${RED}[deploy]${NC} $1"; }

cd "$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

# ---- 1. 前置检查 ----
command -v docker >/dev/null || { error "未安装 docker（https://docs.docker.com/engine/install/）"; exit 1; }
docker compose version >/dev/null 2>&1 || { error "缺少 compose 插件（docker-compose-plugin）"; exit 1; }
log "docker / compose 插件就绪: $(docker --version | head -c 30)..."

# ---- 2. 生成 .env.local（保留用户已有的） ----
FRESH_ENV_LOCAL=0
if [ ! -f .env.local ]; then
    cp .env .env.local
    FRESH_ENV_LOCAL=1
    log "已从 .env 模板生成 .env.local"

    # JWT_SECRET：自动生成并启用（重启不掉登录态）
    if command -v openssl >/dev/null; then
        JWT=$(openssl rand -hex 32)
    else
        JWT=$(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')
    fi
    printf '\nJWT_SECRET=%s\n' "$JWT" >> .env.local
    log "已自动生成 JWT_SECRET 写入 .env.local"

    # ADMIN_PASSWORD：优先取环境变量，否则随机生成
    if [ -n "${ADMIN_PASSWORD:-}" ]; then
        printf 'ADMIN_PASSWORD=%s\n' "$ADMIN_PASSWORD" >> .env.local
        log "已使用环境变量传入的 ADMIN_PASSWORD"
    else
        GEN_PW=$(head -c 12 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | head -c 14)
        printf 'ADMIN_PASSWORD=%s\n' "$GEN_PW" >> .env.local
        log "=========================================================="
        log "  自动生成的管理员密码（请立即记录，仅显示这一次）:"
        log  "  ${GEN_PW}"
        log "=========================================================="
    fi
else
    log ".env.local 已存在，跳过生成（密钥不会被覆盖）"
    grep -q "^ADMIN_PASSWORD=..*" .env.local || \
        warn "提醒：.env.local 未设置 ADMIN_PASSWORD，容器将拒绝启动（护栏）"
fi

# ---- 3. 补齐 bind-mount 挂载点 ----
mkdir -p nuclei-poc
[ -f proxies.txt ] || : > proxies.txt
log "挂载点就绪: nuclei-poc/ proxies.txt"

# ---- 4. 构建并启动 ----
log "docker compose up -d --build（首次构建含前端 npm ci，需数分钟）..."
docker compose up -d --build

# ---- 5. 等待健康检查 ----
# 宿主端口：环境变量 ESCAN_PORT > .env 中 ESCAN_PORT > 默认 5050
PORT="${ESCAN_PORT:-$(grep -oE '^ESCAN_PORT=[0-9]+' .env 2>/dev/null | cut -d= -f2)}"
PORT=${PORT:-5050}
log "等待服务健康（最长 120s，首次启动含 nuclei 下载）..."
for i in $(seq 1 60); do
    if curl -fsS "http://127.0.0.1:${PORT}/api/health" >/dev/null 2>&1; then
        log "=========================================================="
        log "  eScan 部署完成 ✓"
        log  "  访问: http://<服务器IP>:${PORT}  （API 文档: /api/docs）"
        log  "  日志: docker compose logs -f escan"
        [ "$FRESH_ENV_LOCAL" = "1" ] && \
            log "  下一步: 登录后在设置页填入 FOFA/HUNTER/DEEPSEEK key"
        log "=========================================================="
        exit 0
    fi
    # 容器若因护栏退出，提前报错而不是干等
    STATE=$(docker compose ps escan --format '{{.State}}' 2>/dev/null || echo unknown)
    if [ "$STATE" = "exited" ]; then
        error "容器已退出（常见原因: ADMIN_PASSWORD 未设置被安全护栏拦截）。查看: docker compose logs escan"
        exit 1
    fi
    sleep 2
done
error "120s 内健康检查未通过，查看日志: docker compose logs escan"
exit 1
