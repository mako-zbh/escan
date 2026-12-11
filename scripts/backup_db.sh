#!/usr/bin/env bash
# eScan PostgreSQL 备份 — 在服务器项目根目录（compose 所在处）执行。
#
# 用法:
#   ./scripts/backup_db.sh [保留天数，默认 14]
# 产物:
#   backups/escan-YYYYmmdd-HHMMSS.sql.gz
# 定时（crontab -e）:
#   10 3 * * * cd /path/to/escan && ./scripts/backup_db.sh 14 >> backups/backup.log 2>&1
#
# 恢复: gunzip -c backups/escan-xxx.sql.gz | docker compose exec -T db psql -U escan -d escan
# 迁移为 forward-only（无 down），回滚 = 本脚本备份 + 恢复到指定时点。
set -euo pipefail

RETAIN_DAYS="${1:-14}"
cd "$(dirname "$0")/.."
mkdir -p backups

STAMP=$(date +%Y%m%d-%H%M%S)
OUT="backups/escan-${STAMP}.sql.gz"

docker compose exec -T db pg_dump -U escan -d escan | gzip > "$OUT"
ls -lh "$OUT"

# 清理超过保留期的旧备份
find backups -name 'escan-*.sql.gz' -mtime +"${RETAIN_DAYS}" -delete
echo "备份完成: ${OUT}（保留 ${RETAIN_DAYS} 天）"
