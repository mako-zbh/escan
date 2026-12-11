"""共享测试替身 — 进程内 fake，无 DB/网络依赖（CI 可跑）。

决策依据 .planning/phases/01-core-testability-decouple/01-CONTEXT.md D-01：
CI 无 Docker 无 PG，测试一律走 FakeCursor/FakePool + monkeypatch，
禁止真实网络与子进程出口。
"""

from __future__ import annotations


class FakeCursor:
    """psycopg2 cursor 最小替身：记录 execute 调用，返回预置数据。

    - executed: list[(sql, params)]，供断言 SQL 形状与参数
    - result_map: {sql 关键词: rows}，fetchall/fetchone 按关键词路由
    - rows: 兜底返回行
    """

    def __init__(self, rows=None, result_map=None, rowcount=1):
        self.executed: list[tuple[str, tuple]] = []
        self.rows = list(rows or [])
        self.result_map = dict(result_map or {})
        self.rowcount = rowcount
        self.description = None
        self.closed = False

    # --- DBAPI ---
    def execute(self, sql, params=None):
        self.executed.append((sql, params or ()))

    def executemany(self, sql, seq):
        for params in seq:
            self.executed.append((sql, tuple(params)))

    def fetchone(self):
        for key, mapped in self.result_map.items():
            if self._last_sql_contains(key):
                rows = list(mapped)
                self.result_map[key] = rows[1:]  # 逐行消费
                return rows[0] if rows else None
        return self.rows.pop(0) if self.rows else None

    def fetchall(self):
        for key, mapped in self.result_map.items():
            if self._last_sql_contains(key):
                self.result_map[key] = []
                return list(mapped)
        rows, self.rows = self.rows, []
        return rows

    def close(self):
        self.closed = True

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.closed = True
        return False

    # --- 断言辅助 ---
    def _last_sql_contains(self, keyword: str) -> bool:
        return bool(self.executed) and keyword.lower() in self.executed[-1][0].lower()

    @property
    def last_sql(self) -> str:
        return self.executed[-1][0] if self.executed else ""

    @property
    def last_params(self) -> tuple:
        return self.executed[-1][1] if self.executed else ()

    def sql_contains(self, *fragments: str) -> bool:
        """任意一次 execute 的 SQL 同时包含全部片段（大小写不敏感）。"""
        for sql, _ in self.executed:
            low = sql.lower()
            if all(f.lower() in low for f in fragments):
                return True
        return False


class _FakeCtx:
    """模拟 get_cursor() 上下文：with fake_cursor_ctx() as (cur,): 断言用。"""

    def __init__(self, cursor):
        self.cursor = cursor
        self.committed = False
        self.rolled_back = False

    def __enter__(self):
        return self.cursor

    def __exit__(self, exc_type, exc, tb):
        if exc_type is None:
            self.committed = True
        else:
            self.rolled_back = True
        return False


def fake_cursor_ctx(rows=None, result_map=None, rowcount=1) -> _FakeCtx:
    """返回带 cursor 的上下文对象；ctx.cursor 供断言。"""
    return _FakeCtx(FakeCursor(rows=rows, result_map=result_map, rowcount=rowcount))


class FakePool:
    """ThreadedConnectionPool 最小替身（对齐 test_db_pool_hotswap 模式）。"""

    def __init__(self, **kwargs):
        self.kwargs = kwargs
        self.closed = False
        self.borrowed: list[object] = []

    def getconn(self):
        obj = object()
        self.borrowed.append(obj)
        return obj

    def putconn(self, obj):
        self.borrowed.remove(obj)

    def closeall(self):
        self.closed = True


def make_yaml(tmp_path, tid: str, name: str = "", tags=None) -> str:
    """写最小 Nuclei 模板 yaml（真实 YAML 行格式，供正则与 safe_load 双路解析），返回路径字符串。"""
    tags = tags or ["sometag"]
    content = (
        f"id: {tid}\n"
        f"info:\n"
        f"  name: {name or tid}\n"
        f"  tags: {','.join(tags)}\n"
        f"http:\n"
        f"  - matchers:\n"
        f"      - type: status\n"
    )
    path = tmp_path / f"{tid}.yaml"
    path.write_text(content, encoding="utf-8")
    return str(path)
