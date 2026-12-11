"""数据库连接池 — psycopg2 ThreadedConnectionPool，线程安全。

未配置 DB_HOST 时所有函数返回 None，系统照常运行。
连接失败时不会永久放弃 —— 下次调用会按退避间隔重试，
避免 DB 启动晚于应用进程时整进程生命周期内写入静默丢失。

配置热生效：每次获取连接时比较当前 config 与建池签名，
DB_* 修改后新请求自动走新连接池（旧池连接归还后关闭）。
"""

import time
from contextlib import contextmanager

import psycopg2
from psycopg2.pool import PoolError, ThreadedConnectionPool

from .. import config
from ..logging_config import get_logger

logger = get_logger("database")

_pool: ThreadedConnectionPool | None = None
_pool_sig: tuple | None = None          # 当前池对应的 DB 配置签名
_pool_state: str | None = None          # None=未尝试；"failed"=建池失败（退避）；"ok"=就绪
_last_fail_ts: float = 0.0
_RETRY_INTERVAL = 10.0                  # 建池失败后，至少间隔 N 秒才重试
# 懒初始化锁：并发首次调用只允许一个线程建池
_init_lock = __import__("threading").Lock()
# 已借出连接 → 所属池（用于热切换后关闭旧池连接）
_conn_owner: dict[int, ThreadedConnectionPool] = {}
_old_pools: list[ThreadedConnectionPool] = []


def _config_sig() -> tuple:
    """当前 DB 配置签名（运行时读取，热生效）。"""
    return (
        config.get("DB_HOST", ""),
        config.get("DB_PORT", "5432"),
        config.get("DB_NAME", ""),
        config.get("DB_USER", ""),
        config.get("DB_PASSWORD", ""),
    )


def _ensure_pool() -> ThreadedConnectionPool | None:
    """获取/重建连接池。

    - DB_HOST 为空 → 返回 None（每次调用重新评估，后补配置即时生效）
    - 配置与建池签名一致 → 复用现有池
    - 配置变化 → 先尝试建新池，成功才切换（失败保留旧池，服务不中断）
    - 建池失败带退避重试，不永久放弃
    """
    global _pool, _pool_sig, _pool_state, _last_fail_ts

    sig = _config_sig()
    host = sig[0]
    if not host:
        return None

    if _pool is not None and _pool_state == "ok" and _pool_sig == sig:
        return _pool

    with _init_lock:
        # 双重检查：等待锁期间其他线程可能已建池
        if _pool is not None and _pool_state == "ok" and _pool_sig == sig:
            return _pool

        # 建池失败过：退避窗口内不重试（返回现有旧池，若有）
        if _pool_state == "failed":
            if time.monotonic() - _last_fail_ts < _RETRY_INTERVAL:
                return _pool
            logger.info("重试数据库连接...")

        host, port_s, dbname, user, password = sig
        try:
            port = int(port_s)
        except (TypeError, ValueError):
            port = 5432
        try:
            kwargs = dict(
                minconn=2, maxconn=20,
                host=host, port=port,
                dbname=dbname, user=user,
                connect_timeout=5,
            )
            if password:
                kwargs["password"] = password
            stmt_ms = config.getint("DB_STATEMENT_TIMEOUT_MS", "0")
            if stmt_ms > 0:
                # 慢查询长期占用池连接是 PoolError（池耗尽）的主要成因之一
                kwargs["options"] = f"-c statement_timeout={stmt_ms}"
            new_pool = ThreadedConnectionPool(**kwargs)
        except Exception as e:
            _pool_state = "failed"
            _last_fail_ts = time.monotonic()
            logger.warning("数据库连接失败: %s，%ds 后重试", e, int(_RETRY_INTERVAL))
            return _pool  # 保留旧池继续服务

        # 新池就绪：切换（旧池的已借出连接在归还时关闭）
        if _pool is not None:
            _old_pools.append(_pool)
            logger.info("数据库配置变更，切换连接池 → %s:%s/%s", host, port, dbname)
        _pool = new_pool
        _pool_sig = sig
        _pool_state = "ok"
        logger.info("数据库连接池已就绪: %s:%s/%s", host, port, dbname)

    return _pool


def _reap_old_pools() -> None:
    """旧池的连接全部归还后整体关闭。"""
    owners = set(_conn_owner.values())
    remaining: list[ThreadedConnectionPool] = []
    for p in _old_pools:
        if p in owners:
            remaining.append(p)
            continue
        try:
            p.closeall()
        except Exception:
            pass
    _old_pools[:] = remaining


def mark_pool_failed(reason: str = "") -> None:
    """标记当前池不可用：退避窗口后 _ensure_pool 自动重建（自愈）。

    用于运行期探测到的死池（DB 重启后旧连接失效、借用异常等），
    与建池失败共用退避机制，避免调用方反复借到死连接。
    """
    global _pool_state, _last_fail_ts
    _pool_state = "failed"
    _last_fail_ts = time.monotonic()
    logger.warning("数据库连接池标记为不可用，%ds 后自动重建: %s",
                   int(_RETRY_INTERVAL), reason or "未知原因")


def get_connection():
    """从连接池获取连接，DB 未配置时返回 None。

    池耗尽（PoolError，maxconn 借空）≠ 池死掉：只应有界等待归还，
    绝不 mark_pool_failed —— 否则一次并发突发（SSE 日志流 + 逐条日志写
    + API 突发）会把整池打入退避黑障，所有 get_cursor() yield None，
    日志/结果静默丢失。DB_POOL_WAIT 控制最长等待秒数（<=0 借空即弃）。
    """
    pool = _ensure_pool()
    if pool is None:
        return None
    wait_s = max(config.getfloat("DB_POOL_WAIT", "5.0"), 0.0)
    deadline = time.monotonic() + wait_s
    # 死连接防护：客户端已知关闭的连接直接弃用；
    # 连续借到多个死连接视为池整体失效，标记重建
    tries = 0
    while True:
        try:
            conn = pool.getconn()
        except PoolError:
            # 池借空：短暂让出后重试归还的连接；超过有界上限才放弃本次借用
            if time.monotonic() >= deadline:
                logger.warning("连接池已借空（maxconn），等待 %.1fs 后放弃本次借用", wait_s)
                return None
            time.sleep(0.1)
            continue
        except Exception as e:
            logger.warning("获取数据库连接失败: %s", e)
            mark_pool_failed(str(e))
            return None
        if getattr(conn, "closed", False):
            tries += 1
            try:
                conn.close()
            except Exception:
                pass
            if tries >= 5:
                mark_pool_failed("连续借到已关闭的连接")
                return None
            continue
        _conn_owner[id(conn)] = pool
        return conn


def put_connection(conn):
    """归还连接；若连接属于已被替换的旧池则直接关闭。"""
    if conn is None:
        return
    owner = _conn_owner.pop(id(conn), None)
    if owner is None:
        try:
            conn.close()
        except Exception:
            pass
        return
    if owner is _pool:
        try:
            owner.putconn(conn)
        except Exception as e:
            logger.debug("归还连接到池失败（可能已归还）: %s", e, exc_info=True)
    else:
        try:
            conn.close()
        except Exception:
            pass
        _reap_old_pools()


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
    except Exception as e:
        if not autocommit:
            try:
                conn.rollback()
            except Exception:
                pass
        # 运行期连接失效（DB 重启等）：标记池重建，避免死连接反复借出
        msg = str(e).lower()
        if isinstance(e, psycopg2.OperationalError) or \
                any(k in msg for k in ("server closed", "connection already closed",
                                       "no connection to the server")):
            mark_pool_failed(msg[:200])
        raise
    finally:
        # 复位 autocommit：归还的连接状态必须干净，否则下一个调用者
        # 拿到 autocommit=True 的连接时，rollback() 会失效、事务边界被破坏
        try:
            conn.autocommit = False
        except Exception as e:
            logger.warning("归还连接时复位 autocommit 失败: %s", e)
        put_connection(conn)
