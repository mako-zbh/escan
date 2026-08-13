"""数据库连接池 — psycopg2 ThreadedConnectionPool，线程安全。

未配置 DB_HOST 时所有函数返回 None，系统照常运行。
连接失败时不会永久放弃 —— 下次调用会按退避间隔重试，
避免 DB 启动晚于应用进程时整进程生命周期内写入静默丢失。
"""

import time
from contextlib import contextmanager

import psycopg2
from psycopg2.pool import ThreadedConnectionPool

from ..config import DB_HOST, DB_PORT, DB_NAME, DB_USER, DB_PASSWORD
from ..logging_config import get_logger

logger = get_logger("database")

_pool: ThreadedConnectionPool | None = None
# 三态：None=未尝试过；True=已配置但建池失败（带退避）；"ok"=建池成功
_pool_state: str | None = None
_last_fail_ts: float = 0.0
_RETRY_INTERVAL = 10.0  # 建池失败后，至少间隔 N 秒才重试
# 懒初始化锁：并发首次调用只允许一个线程建池
_init_lock = __import__("threading").Lock()


def _is_configured() -> bool:
    return bool(DB_HOST)


def _ensure_pool() -> ThreadedConnectionPool | None:
    """懒初始化连接池，DB 未配置时返回 None。

    建池失败不会永久放弃：记录失败时间，下次调用若已过 _RETRY_INTERVAL
    则重试，使 DB 恢复后能自愈。

    线程安全：整个初始化路径由 _init_lock 保护，并发首次调用不会重复建池。
    """
    global _pool, _pool_state, _last_fail_ts

    if _pool_state == "ok":
        return _pool

    # 未配置 DB：永久跳过（不重试，避免刷日志）
    if not _is_configured():
        _pool_state = "skipped"
        return None
    if _pool_state == "skipped":
        return None

    with _init_lock:
        # 双重检查：等待锁期间其他线程可能已建池
        if _pool_state == "ok":
            return _pool

        # 建池失败过：退避窗口内直接返回 None，不重试
        if _pool_state == "failed":
            if time.monotonic() - _last_fail_ts < _RETRY_INTERVAL:
                return None
            logger.info("重试数据库连接...")

        try:
            kwargs = dict(
                minconn=2, maxconn=20,
                host=DB_HOST, port=DB_PORT,
                dbname=DB_NAME, user=DB_USER,
                connect_timeout=5,
            )
            if DB_PASSWORD:
                kwargs["password"] = DB_PASSWORD
            _pool = ThreadedConnectionPool(**kwargs)
            _pool_state = "ok"
            logger.info("数据库连接池已就绪: %s:%s/%s", DB_HOST, DB_PORT, DB_NAME)
        except Exception as e:
            _pool_state = "failed"
            _last_fail_ts = time.monotonic()
            logger.warning("数据库连接失败: %s，%ds 后重试", e, int(_RETRY_INTERVAL))
            return None

        return _pool


def get_connection():
    """从连接池获取连接，DB 未配置时返回 None。"""
    pool = _ensure_pool()
    if pool is None:
        return None
    try:
        return pool.getconn()
    except Exception as e:
        logger.warning("获取数据库连接失败: %s", e)
        return None


def put_connection(conn):
    """归还连接到池。

    直接使用模块级 _pool（不再触发懒初始化：归还时若池已被替换/失效，
    连接会随旧池一起被 GC，避免 _ensure_pool 返回 None 时静默泄漏）。
    """
    pool = _pool
    if pool is not None and conn is not None:
        try:
            pool.putconn(conn)
        except Exception as e:
            logger.debug("归还连接到池失败（可能已归还）: %s", e, exc_info=True)


@contextmanager
def get_cursor(autocommit: bool = False):
    """数据库 cursor 上下文管理器。

    自动 commit/rollback + 归还连接。DB 未配置时 yield None。

    Usage::

        with get_cursor() as cur:
            if cur is not None:
                cur.execute("SELECT ...")
    """
    conn = get_connection()
    if conn is None:
        yield None
        return

    conn.autocommit = autocommit
    try:
        with conn.cursor() as cur:
            yield cur
        if not autocommit:
            conn.commit()
    except Exception:
        if not autocommit:
            conn.rollback()
        raise
    finally:
        # 复位 autocommit：归还的连接状态必须干净，否则下一个调用者
        # 拿到 autocommit=True 的连接时，rollback() 会失效、事务边界被破坏
        try:
            conn.autocommit = False
        except Exception as e:
            logger.warning("归还连接时复位 autocommit 失败: %s", e)
        put_connection(conn)
