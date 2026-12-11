---
phase: 04-eng-quality
plan: 01
wave: 1
depends_on: [03]
files_modified:
  - Dockerfile / docker-compose.yml
  - scripts/backup_db.sh（新增）
  - README.md（运维段落）
  - pyproject.toml（mypy 分模块严格化）
  - escan/intel/clean.py（print→logger）
autonomous: true
---

# Plan 01：工程质量收尾

## 任务

### t1 Docker HEALTHCHECK
- Dockerfile 加 `HEALTHCHECK`：`python -c "import urllib.request;urllib.request.urlopen('http://127.0.0.1:5050/api/health', timeout=5)"`（不依赖 curl/wget 是否在镜像内）；interval=30s timeout=5s retries=3 start-period=40s
- 端口若 ENV 可变，用 ENV HOST/PORT 变量拼接

### t2 DB 备份脚本
- 新增 `scripts/backup_db.sh`：pg_dump 包装（读 .env.local 的 DB_*，支持 `--output` 参数），输出 `backups/db-YYYYmmdd-HHMMSS.sql.gz`；脚本顶部注释写明建议 crontab 用法
- README 运维段落加：备份命令 + **迁移仅前进无回滚**的说明（回滚 = 恢复备份）

### t3 mypy 分模块严格化（P3 承诺第一梯队）
- pyproject [tool.mypy] 增加按模块 override：`disallow_untyped_defs = true`，范围限新代码域：`escan.database.dao.*`、`escan.pipeline.steps.*`、`escan.pipeline.{engines,errors,resume,reporting,checkpoint,cache}.py`、`escan.events`
- 跑 mypy 修复全部暴露错误（补注解，不改行为）；若某文件修复代价过大（>30 行改动），把它从 override 列表移除并在提交信息记录

### t4 print→logger（仅安全范围）
- `escan/intel/clean.py`：4 处 print 改 logger（模块已有 logger 则复用）
- **不动 cli.py**（CLI stdout 输出是面向用户的合法 UX）
- **不动 escan/web/launcher.py**（有未提交的本地改动，禁止触碰）

## 验收
- `uv run pytest tests/ -q` 全绿（321+ 基线，断言零修改）
- `uv run ruff check escan/ tests/` + `uv run mypy` 干净（含新 override）
- `git status` 中 launcher.py 仍保持未提交的本地改动状态（未被我方触碰）
