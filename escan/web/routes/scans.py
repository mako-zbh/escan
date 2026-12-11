"""扫描任务控制（触发/状态/日志/停止/继续/删除 + SSE 流）（拆分自 routes.py，端点行为保持不变）"""

from __future__ import annotations

import os
import threading

from fastapi import APIRouter, HTTPException, Query
from fastapi.responses import StreamingResponse

from ...config import POC_DIR
from ...database.connection import get_cursor
from ...database.dao import (
    create_scan_task,
    get_scan_logs,
    get_scan_logs_since,
    get_scan_task_detail,
    get_scan_task_resume_info,
    get_scan_task_status,
    insert_scan_log,
    mark_scan_task_running,
    mark_scan_task_stopped,
    update_scan_task_output_dir,
)
from ...database.dao import (
    delete_scan_logs as dao_delete_logs,
)
from ...database.dao import (
    delete_scan_task as dao_delete_task,
)
from ..auth import (
    require_auth_query,
)
from ..models import (
    ScanTriggerRequest,
    ScanTriggerResponse,
)
from ._common import (
    _check_concurrency,
    _scan_stop_events,
    _scan_threads,
    _serialize,
    _sync_output_dir_from_checkpoint,
    _thread_kinds,
    logger,
    register_thread,
)

router = APIRouter()
public_router = APIRouter()

# --- Scans ---

def _resolve_template_ids_poc(template_ids: list[str]) -> str:
    """勾选的模板 ID → 临时 POC 目录（符号链接）。

    勾选扫描要求「精确选这几个模板」，而现有 filter 是子串匹配（id/name/tags/query）
    会误伤（如 cve-2024-1 命中 cve-2024-12），因此改为：
    从 poc_templates 取登记的 file_path，symlink 到 output/pipeline/selected-*，
    以该目录作为本次扫描的 poc 根。目录随 output 持久化，resume 仍可用。
    """
    from pathlib import Path as _P
    from uuid import uuid4

    from ... import config
    from ...database.dao import get_poc_template_files

    if not template_ids:
        raise HTTPException(status_code=400, detail="template_ids 为空")

    poc_root = _P(str(config.POC_DIR)).resolve()
    with get_cursor() as cur:
        if cur is None:
            raise HTTPException(status_code=503, detail="database not available")
        found = get_poc_template_files(cur, template_ids)

    missing = [tid for tid in template_ids if not found.get(tid)]
    if missing:
        preview = ", ".join(missing[:8]) + ("…" if len(missing) > 8 else "")
        raise HTTPException(
            status_code=404,
            detail=f"模板未登记或无文件路径（先在模板库页「同步模板目录」）: {preview}",
        )

    staging = _P(config.OUTPUT_DIR) / "pipeline" / f"selected-{uuid4().hex[:12]}"
    staging.mkdir(parents=True, exist_ok=True)
    seen_stems: set[str] = set()
    for fpath in found.values():
        src = _P(str(fpath)).resolve()
        if src != poc_root and poc_root not in src.parents:
            raise HTTPException(status_code=400, detail=f"模板路径越界（不在 POC 目录内）: {fpath}")
        if src.stem in seen_stems:
            raise HTTPException(
                status_code=400,
                detail=f"存在同名模板文件（{src.name}），目录扁平化后冲突；请重命名后重试",
            )
        seen_stems.add(src.stem)
        (staging / src.name).symlink_to(src)
    return str(staging)

def _run_scan_bg(task_id: str, scan_type: str, poc: str, engine: str,
                 resume_dir: str | None = None, region: str = "",
                 size: int = 100):
    """后台线程执行扫描。"""
    from pathlib import Path as _Path

    from ..sse import sse_manager

    stop_event = threading.Event()
    _scan_stop_events[task_id] = stop_event

    from ...database.connection import get_cursor as _get_cursor
    from ...database.dao import complete_scan_task as dao_complete
    from ...database.dao import insert_scan_log

    rf_dir = _Path(resume_dir) if resume_dir else None

    def _publish_progress(step, message, current=None, total=None):
        """同步发布进度到 SSE（线程安全）。"""
        try:
            sse_manager.publish_sync(task_id, "progress", {
                "step": step, "message": message,
                "current": current, "total": total,
            })
        except Exception as _e:
            logger.debug("SSE 进度推送失败 (task=%s): %s", task_id, _e, exc_info=True)

    def _publish_log(log_id, step, level, message, created_at):
        """发布日志到 SSE（线程安全）。"""
        try:
            sse_manager.publish_sync(f"{task_id}:logs", "log", {
                "id": log_id, "step": step, "level": level,
                "message": message, "created_at": created_at,
            })
        except Exception as _e:
            logger.debug("SSE 日志推送失败 (task=%s): %s", task_id, _e, exc_info=True)

    try:
        # 写入启动日志（DB + SSE）
        from ...database.dao import insert_scan_log as _insert_log
        try:
            with _get_cursor() as cur:
                if cur is not None:
                    _insert_log(cur, task_id, None, "INFO", "扫描已启动")
        except Exception as _e:
            logger.debug("写入启动日志失败 (task=%s): %s", task_id, _e, exc_info=True)
        _publish_log(None, None, "INFO", "扫描已启动", None)

        if scan_type == "categorized-incremental":
            from ...pipeline.orchestrator import run_categorized_incremental
            results = run_categorized_incremental(poc, engine,
                                                   resume_from_dir=rf_dir,
                                                   task_id=task_id,
                                                   stop_event=stop_event,
                                                   region=region,
                                                   size=size)
        else:
            from ...pipeline.orchestrator import run_categorized
            results = run_categorized(poc, engine,
                                       resume_from_dir=rf_dir,
                                       task_id=task_id,
                                       stop_event=stop_event,
                                       region=region,
                                       size=size)

        step4_count = results.get("step4", 0)
        real_output_dir = results.get("output_dir", "")
        _publish_progress(None, "扫描完成", current=1, total=1)

        with _get_cursor() as cur:
            if cur is not None:
                if real_output_dir:
                    update_scan_task_output_dir(cur, real_output_dir, task_id)
                dao_complete(cur, task_id, "completed", {
                    "step1": results.get("step1", 0),
                    "step2": results.get("step2", 0),
                    "step3": results.get("step3", 0),
                    "step4": step4_count,
                })
                insert_scan_log(cur, task_id, None, "INFO", "扫描完成")

        sse_manager.close_task_sync(task_id)
        sse_manager.close_task_sync(f"{task_id}:logs")

        logger.info("后台扫描完成: %s [%s]", task_id, scan_type)

    except Exception as e:
        from ...pipeline.orchestrator import StopScanException
        if isinstance(e, StopScanException):
            logger.info("后台扫描已停止: %s", task_id)
            with _get_cursor() as cur:
                if cur is not None:
                    _sync_output_dir_from_checkpoint(cur, task_id)
                    insert_scan_log(cur, task_id, None, "WARNING", "扫描被用户停止")
        else:
            logger.error("后台扫描失败: %s %s", task_id, str(e))
            with _get_cursor() as cur:
                if cur is not None:
                    dao_complete(cur, task_id, "failed", {}, str(e))
                    insert_scan_log(cur, task_id, None, "ERROR", f"扫描失败: {e}")

        _publish_progress(None, f"扫描失败: {e}")
        sse_manager.close_task_sync(task_id)
        sse_manager.close_task_sync(f"{task_id}:logs")
    finally:
        _scan_stop_events.pop(task_id, None)
        _scan_threads.pop(task_id, None)
        _thread_kinds.pop(task_id, None)


@router.post("/scans", response_model=ScanTriggerResponse, status_code=200, tags=["Scans"])
def trigger_scan(body: ScanTriggerRequest):
    scan_type = body.type
    engine = body.engine
    region = body.region

    if scan_type not in ("categorized", "categorized-incremental"):
        raise HTTPException(status_code=400, detail="无效的扫描类型")
    if engine not in ("fofa", "hunter"):
        raise HTTPException(status_code=400, detail="无效的搜索引擎")

    # 勾选扫描：template_ids 非空时精确解析为 staging 目录（服务端生成，非用户输入）
    if body.template_ids:
        poc = _resolve_template_ids_poc(body.template_ids)
        logger.info("勾选扫描: %d 个模板 → staging %s", len(body.template_ids), poc)
    else:
        poc = body.poc or POC_DIR

    if not os.path.isdir(poc):
        raise HTTPException(status_code=400, detail=f"POC 目录不存在: {poc}")

    # 限制用户传入的 poc 为 POC_DIR 子树：防止指向任意含 YAML 的目录
    # （nuclei 模板支持 code 协议可执行命令）。
    # 勾选扫描的 staging 目录由服务端从已校验的登记路径生成，豁免此检查。
    if not body.template_ids:
        try:
            poc_real = os.path.realpath(poc)
            poc_root = os.path.realpath(POC_DIR)
            if not (poc_real == poc_root or poc_real.startswith(poc_root + os.sep)):
                raise HTTPException(status_code=400, detail=f"POC 目录必须位于 {POC_DIR} 内")
        except HTTPException:
            raise
        except Exception:
            raise HTTPException(status_code=400, detail="POC 路径无效") from None

    # region 仅允许普通文字（地域名/国家码），拒绝可注入 FOFA 语法的字符
    if region and any(c in region for c in '"\'&|()='):
        raise HTTPException(status_code=400, detail="region 含非法字符")

    # 并发上限：拒绝连点导致的 N 个并发 nuclei 进程
    _check_concurrency("scan")

    task_id = None
    with get_cursor() as cur:
        if cur is None:
            raise HTTPException(status_code=503, detail="database not available")
        task_id = create_scan_task(cur, scan_type, engine, "web-triggered")

    if task_id:
        t = threading.Thread(
            target=_run_scan_bg,
            args=(task_id, scan_type, poc, engine, None, region, body.size),
            daemon=True,
        )
        register_thread(task_id, t, "scan")
        t.start()
        logger.info("启动后台扫描: %s type=%s poc=%s engine=%s region=%s size=%s",
                    task_id, scan_type, poc, engine, region, body.size)

    return {"task_id": task_id, "status": "started"}


@router.get("/scans/{task_id}", tags=["Scans"])
def scan_status(task_id: str):
    with get_cursor() as cur:
        if cur is None:
            raise HTTPException(status_code=503, detail="database not available")
        row = get_scan_task_detail(cur, task_id)
        if row is None:
            raise HTTPException(status_code=404, detail="task not found")
        return _serialize(row)


@router.get("/scans/{task_id}/logs", tags=["Scans"])
def scan_logs(
    task_id: str,
    since: int = Query(default=0),
    limit: int = Query(default=200, ge=1, le=2000),
    offset: int = Query(default=0, ge=0, le=100000),
):
    with get_cursor() as cur:
        if cur is None:
            raise HTTPException(status_code=503, detail="database not available")

        if since > 0:
            logs = get_scan_logs_since(cur, task_id, since)
        else:
            logs = get_scan_logs(cur, task_id, limit, offset)

        return _serialize(logs)


@public_router.get("/scans/{task_id}/stream", tags=["SSE"])
async def scan_progress_stream(task_id: str, token: str | None = Query(default=None)):
    """SSE 端点 — 实时推送扫描进度事件。

    EventSource 不支持自定义 header，通过 query 参数 ?token=xxx 传 JWT。
    """
    require_auth_query(token)  # 认证未启用时放行
    from ..sse import sse_progress_generator
    return StreamingResponse(
        sse_progress_generator(task_id),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",
        },
    )


@public_router.get("/scans/{task_id}/logs/stream", tags=["SSE"])
async def scan_logs_stream(task_id: str, token: str | None = Query(default=None)):
    """SSE 端点 — 实时推送扫描日志行。

    EventSource 不支持自定义 header，通过 query 参数 ?token=xxx 传 JWT。
    """
    require_auth_query(token)
    from ..sse import sse_log_generator
    return StreamingResponse(
        sse_log_generator(task_id),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",
        },
    )


def _require_valid_task_id(task_id: str) -> None:
    """task_id 非法（非 UUID）→ 404，避免 psycopg2 uuid 转换 500。"""
    import uuid as _uuid
    try:
        _uuid.UUID(task_id)
    except ValueError:
        raise HTTPException(status_code=404, detail="task not found") from None


@router.post("/scans/{task_id}/stop", tags=["Scans"])
def stop_scan(task_id: str):
    _require_valid_task_id(task_id)
    stop_event = _scan_stop_events.get(task_id)

    if stop_event is not None:
        stop_event.set()

    with get_cursor() as cur:
        if cur is not None:
            current_status = get_scan_task_status(cur, task_id)
            if current_status is None:
                raise HTTPException(status_code=404, detail="task not found")

            if current_status not in ("running", "started"):
                raise HTTPException(status_code=400, detail=f"任务状态为 {current_status}，无法停止")

            if stop_event is None:
                insert_scan_log(cur, task_id, None, "WARNING",
                                "强制停止：服务可能重启导致线程丢失")
            mark_scan_task_stopped(cur, task_id)

    logger.info("停止扫描: %s (stop_event=%s)", task_id, stop_event is not None)
    return {"task_id": task_id, "status": "stopped"}


@router.post("/scans/{task_id}/resume", tags=["Scans"])
def resume_scan(task_id: str):
    from pathlib import Path

    _require_valid_task_id(task_id)
    # 停止后旧线程可能仍在收尾（写结果文件/checkpoint）；
    # 线程未退出前禁止续跑，避免对同一 output_dir 双写
    live = _scan_threads.get(task_id)
    if live is not None and live.is_alive():
        raise HTTPException(status_code=400,
                            detail="任务线程尚未退出，请稍候再继续")

    with get_cursor() as cur:
        if cur is None:
            raise HTTPException(status_code=503, detail="database not available")
        row = get_scan_task_resume_info(cur, task_id)
        if row is None:
            raise HTTPException(status_code=404, detail="task not found")

        scan_type, engine, status, output_dir = row

        if status != "stopped":
            raise HTTPException(status_code=400, detail=f"任务状态为 {status}，只能继续已停止的任务")

        # ICP 补全任务：走 icp_enrich 的断点续跑（范围参数从 checkpoint 恢复）
        if scan_type == "icp-enrich":
            # 续跑同样占用 intel 并发名额；先检查再置 running，
            # 避免 429 拒绝后任务状态已被误置为 running
            _check_concurrency("intel")
            mark_scan_task_running(cur, task_id)
            from .icp import _start_icp_enrich_thread  # 跨域引用（惰性导入防环）
            _start_icp_enrich_thread(task_id, True, True, "", "", None, resume=True)
            logger.info("继续 ICP 补全: %s", task_id)
            return {"task_id": task_id, "status": "running"}

        if not output_dir or not Path(output_dir).is_dir():
            raise HTTPException(status_code=400, detail=f"输出目录不存在: {output_dir}")

        # 续跑与新启动同样占用 scan 并发名额；先检查再置 running，
        # 避免 429 拒绝后任务状态已被误置为 running
        _check_concurrency("scan")
        mark_scan_task_running(cur, task_id)

    resume_dir = Path(output_dir)

    from ...pipeline.checkpoint import load_checkpoint_file
    cp = load_checkpoint_file(resume_dir)
    poc = (cp or {}).get("poc_path", POC_DIR) if cp else POC_DIR

    t = threading.Thread(
        target=_run_scan_bg,
        args=(task_id, scan_type, poc, engine, output_dir),
        daemon=True,
    )
    # 必须登记 kind：否则续跑线程不参与 _check_concurrency 统计，并发上限形同虚设
    register_thread(task_id, t, "scan")
    t.start()
    logger.info("恢复扫描: %s type=%s engine=%s dir=%s", task_id, scan_type, engine, output_dir)

    return {"task_id": task_id, "status": "running"}


@router.delete("/scans/{task_id}/logs", tags=["Scans"])
def delete_scan_logs(task_id: str):
    with get_cursor() as cur:
        if cur is None:
            raise HTTPException(status_code=503, detail="database not available")
        count = dao_delete_logs(cur, task_id)
        logger.info("删除扫描日志: %s (%d 条)", task_id, count)
        return {"task_id": task_id, "deleted": count}


@router.delete("/scans/{task_id}", tags=["Scans"])
def delete_scan_task(task_id: str):
    if task_id in _scan_threads:
        stop_event = _scan_stop_events.get(task_id)
        if stop_event:
            stop_event.set()
        _scan_threads.pop(task_id, None)
        _scan_stop_events.pop(task_id, None)
        _thread_kinds.pop(task_id, None)

    with get_cursor() as cur:
        if cur is None:
            raise HTTPException(status_code=503, detail="database not available")
        stats = dao_delete_task(cur, task_id)
        logger.info("删除扫描任务: %s %s", task_id, stats)
        return {"task_id": task_id, "deleted": stats}


