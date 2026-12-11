#!/usr/bin/env bash
# ============================================================
# backup_db.sh — PostgreSQL 数据库备份（pg_dump 包装）
#
# 从 .env.local（优先）/ .env 读取 DB_* 连接配置，
# 输出 gzip 压缩的纯 SQL 备份到 backups/db-YYYYmmdd-HHMMSS.sql.gz。
#
# 用法:
#   ./scripts/backup_db.sh                    # 默认输出 backups/db-<时间戳>.sql.gz
#   ./scripts/backup_db.sh --output /tmp/dump.sql.gz
#
# 建议 crontab（每日 03:00 备份，保留近期文件自行清理）:
#   0 3 * * * cd /path/to/escan && ./scripts/backup_db.sh >> logs/backup.log 2>&1
#
# 注意：数据库迁移仅前进、无回滚（见 README「运维」）。
#       回滚 = 用本脚本生成的备份恢复，请定期验证备份可用。
# ============================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(dirname "$SCRIPT_DIR")"

OUTPUT=""
while [[ $# -gt 0 ]]; do
    case "$1" in
        --output)
            [[ $# -ge 2 ]] || { echo "错误: --output 需要一个参数" >&2; exit 1; }
            OUTPUT="$2"; shift 2 ;;
        -h|--help)
            grep '^#' "$0" | head -20; exit 0 ;;
        *)
            echo "未知参数: $1（支持 --output <路径>）" >&2; exit 1 ;;
    esac
done

# --- 读取 .env.local（优先）/ .env 的 DB_* 配置 ---
# 优先级与 escan/config.py 一致：env var > .env.local > .env > default
load_env() {
    local file="$1" key="$2"
    # 仅取未注释的 KEY=VALUE 行，不覆盖已有值（保证 .env.local 优先）
    local val
    val="$(grep -E "^${key}=" "$file" 2>/dev/null | tail -1 | cut -d= -f2- || true)"
    if [[ -n "$val" && -z "${!key:-}" ]]; then
        export "$key=$val"
    fi
}

for envfile in "$PROJECT_ROOT/.env.local" "$PROJECT_ROOT/.env"; do
    [[ -f "$envfile" ]] || continue
    for key in DB_HOST DB_PORT DB_NAME DB_USER DB_PASSWORD; do
        load_env "$envfile" "$key"
    done
done

DB_HOST="${DB_HOST:-}"
DB_PORT="${DB_PORT:-5432}"
DB_NAME="${DB_NAME:-vulnscan}"
DB_USER="${DB_USER:-}"
DB_PASSWORD="${DB_PASSWORD:-}"

if [[ -z "$DB_HOST" || -z "$DB_USER" ]]; then
    echo "错误: 未配置 DB_HOST / DB_USER（请检查 .env.local 或 .env）" >&2
    exit 1
fi

# --- 输出路径 ---
if [[ -z "$OUTPUT" ]]; then
    mkdir -p "$PROJECT_ROOT/backups"
    OUTPUT="$PROJECT_ROOT/backups/db-$(date +%Y%m%d-%H%M%S).sql.gz"
fi
mkdir -p "$(dirname "$OUTPUT")"

# --- 执行备份 ---
echo "备份 $DB_HOST:$DB_PORT/$DB_NAME → $OUTPUT"
PGPASSWORD="$DB_PASSWORD" pg_dump \
    -h "$DB_HOST" -p "$DB_PORT" -U "$DB_USER" \
    --no-owner --no-privileges \
    "$DB_NAME" | gzip > "$OUTPUT"

SIZE="$(du -h "$OUTPUT" | cut -f1)"
echo "完成: $OUTPUT ($SIZE)"
