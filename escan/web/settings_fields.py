"""设置页字段定义 —— 前端「设置」页固定表单的唯一数据源。

SETTINGS_FIELDS 每项字段：
    key         配置键名（对应 .env.local）
    label       中文标签
    type        text / password / select / switch / number
    default     默认值（config.get 兜底值，字符串）
    group       分组名
    options     select 类型的选项 [(value, label)]
    readonly    只读展示（如桌面模式固定的 HOST）
    description 字段说明
"""

from __future__ import annotations

SETTINGS_FIELDS: list[dict] = [
    # ---------- 搜索引擎 ----------
    {"key": "SEARCH_ENGINE", "label": "默认搜索引擎", "type": "select",
     "default": "fofa", "group": "搜索引擎",
     "options": [("fofa", "FOFA"), ("hunter", "Hunter")],
     "description": "扫描/查询默认使用的资产搜索引擎"},
    {"key": "FOFA_KEY", "label": "FOFA 官方 API Key", "type": "password",
     "default": "", "group": "搜索引擎",
     "description": "配置后优先走 FOFA 官方 API，无需代理"},
    {"key": "FOFA_API", "label": "FOFA 代理接口", "type": "text",
     "default": "", "group": "搜索引擎", "description": "shenxd / hacktwohub 型代理接口地址"},
    {"key": "FOFA_PROXY_COOKIE", "label": "FOFA 代理 Cookie", "type": "password",
     "default": "", "group": "搜索引擎", "description": "代理接口会话 Cookie"},
    {"key": "FOFA_PROXY_PAGEPWD", "label": "FOFA 代理页面密码", "type": "password",
     "default": "", "group": "搜索引擎", "description": "fancypig 加密页面密码，Cookie 失效时自动重授权"},
    {"key": "FOFA_SIZE", "label": "FOFA 每模板资产数", "type": "number",
     "default": "100", "group": "搜索引擎"},
    {"key": "FOFA_ICP_ONLY", "label": "FOFA 仅收录有备案资产", "type": "switch",
     "default": "1", "group": "搜索引擎",
     "description": "开启后 FOFA 官方 API 查询仅保留有 ICP 备案的资产（按返回 icp 字段过滤）；代理接口不返回备案字段，无法过滤"},
    {"key": "FOFA_DELAY", "label": "FOFA 查询最小间隔(秒)", "type": "number",
     "default": "2.5", "group": "搜索引擎", "description": "代理反爬抑制：节流 + 随机抖动，0 关闭"},
    {"key": "FOFA_COOLDOWN", "label": "FOFA 熔断冷却(秒)", "type": "number",
     "default": "300", "group": "搜索引擎", "description": "连续连接失败后停止连打的冷却时长"},
    {"key": "HUNTER_API_KEY", "label": "Hunter API Key", "type": "password",
     "default": "", "group": "搜索引擎", "description": "奇安信鹰图官方 API Key"},
    {"key": "HUNTER_API", "label": "Hunter 官方接口", "type": "text",
     "default": "https://hunter.qianxin.com/openApi/search", "group": "搜索引擎"},
    {"key": "HUNTER_PROXY_API", "label": "Hunter 代理接口", "type": "text",
     "default": "", "group": "搜索引擎"},
    {"key": "HUNTER_PROXY_COOKIE", "label": "Hunter 代理 Cookie", "type": "password",
     "default": "", "group": "搜索引擎"},
    {"key": "HUNTER_SIZE", "label": "Hunter 每模板资产数", "type": "number",
     "default": "100", "group": "搜索引擎"},
    {"key": "HUNTER_ICP_ONLY", "label": "Hunter 仅收录有备案资产", "type": "switch",
     "default": "1", "group": "搜索引擎",
     "description": "开启后 Hunter 查询自动追加 icp.number=\"*\"，只返回有 ICP 备案的资产"},



    # ---------- AI 模型 ----------
    {"key": "DEEPSEEK_API_KEY", "label": "DeepSeek API Key", "type": "password",
     "default": "", "group": "AI 模型", "description": "AI 模板生成必填"},
    {"key": "DEEPSEEK_MODEL", "label": "DeepSeek 模型", "type": "text",
     "default": "deepseek-v4-flash", "group": "AI 模型"},
    {"key": "DEEPSEEK_API", "label": "DeepSeek 接口地址", "type": "text",
     "default": "https://api.deepseek.com/v1/chat/completions", "group": "AI 模型"},
    {"key": "GLM_OCR_API", "label": "GLM-OCR 接口", "type": "text",
     "default": "http://127.0.0.1:8081/v1/chat/completions", "group": "AI 模型",
     "description": "本地 OCR 服务（截图关键词识别）"},
    {"key": "AGENT_CONCURRENCY", "label": "批量转换并发数", "type": "number",
     "default": "3", "group": "AI 模型"},

    # ---------- 数据库 ----------
    {"key": "DB_HOST", "label": "数据库主机", "type": "text",
     "default": "localhost", "group": "数据库"},
    {"key": "DB_PORT", "label": "数据库端口", "type": "number",
     "default": "5432", "group": "数据库"},
    {"key": "DB_NAME", "label": "数据库名", "type": "text",
     "default": "vulnscan", "group": "数据库"},
    {"key": "DB_USER", "label": "数据库用户", "type": "text",
     "default": "", "group": "数据库"},
    {"key": "DB_PASSWORD", "label": "数据库密码", "type": "password",
     "default": "", "group": "数据库"},

    # ---------- ICP 查询 ----------
    {"key": "ICP_THREADS", "label": "ICP 并发线程数", "type": "number",
     "default": "2", "group": "ICP 查询"},
    {"key": "ICP_DELAY", "label": "ICP 查询间隔(秒)", "type": "number",
     "default": "5.0", "group": "ICP 查询", "description": "补全/扫描 ICP 查询的节流间隔"},
    {"key": "AIZHAN_COOKIE", "label": "爱站 Cookie", "type": "password",
     "default": "", "group": "ICP 查询", "description": "爱站 IP 反查的登录 Cookie（备用通道）"},

    # ---------- 认证 ----------
    {"key": "ADMIN_USERNAME", "label": "管理员用户名", "type": "text",
     "default": "admin", "group": "认证"},
    {"key": "ADMIN_PASSWORD", "label": "管理员密码", "type": "password",
     "default": "", "group": "认证", "description": "留空则禁用登录认证（仅本机使用）"},
    {"key": "JWT_SECRET", "label": "JWT 密钥", "type": "password",
     "default": "", "group": "认证", "description": "留空则每次重启随机生成（token 失效）"},
    {"key": "JWT_EXPIRE_HOURS", "label": "Token 有效期(小时)", "type": "number",
     "default": "24", "group": "认证"},

    # ---------- 运行 ----------
    {"key": "LOG_LEVEL", "label": "日志级别", "type": "select",
     "default": "INFO", "group": "运行",
     "options": [("DEBUG", "DEBUG"), ("INFO", "INFO"), ("WARNING", "WARNING"), ("ERROR", "ERROR")],
     "description": "CLI 启动时生效"},
    {"key": "NUCLEI_PATH", "label": "Nuclei 路径", "type": "text",
     "default": "", "group": "运行", "description": "留空自动查找系统 PATH"},
    {"key": "POC_DIR", "label": "POC 模板目录", "type": "text",
     "default": "", "group": "运行", "description": "留空使用数据目录下的 nuclei-poc"},
    {"key": "HOST", "label": "监听地址", "type": "text",
     "default": "127.0.0.1", "group": "运行", "readonly": True,
     "description": "本地服务固定回环监听，仅本机可访问"},
    {"key": "SCAN_MAX_CONCURRENT", "label": "扫描并发上限", "type": "number",
     "default": "2", "group": "运行",
     "description": "Web 同时运行的 nuclei 扫描任务数上限，超限返回 429"},
    {"key": "SCAN_STEP1_WORKERS", "label": "Step1 资产收集并行度", "type": "number",
     "default": "3", "group": "运行",
     "description": "跨模板并行查询 FOFA/Hunter 的线程数；1 = 串行。受账号限速约束（FOFA_DELAY 不变），并行只重叠网络等待"},
    {"key": "SCAN_STEP2_WORKERS", "label": "Step2 Nuclei 扫描并行度", "type": "number",
     "default": "2", "group": "运行",
     "description": "同时运行的 nuclei 子进程数；1 = 串行。每个子进程内部仍有 -c 并发，机器核少时建议 1-2"},
    {"key": "SCAN_STEP4_WORKERS", "label": "Step4 ICP 查询并行度", "type": "number",
     "default": "2", "group": "运行",
     "description": "跨模板并行 ICP 查询的线程数；1 = 串行。MIIT 账号配额锁不受影响（仍全局串行）"},
    {"key": "INTEL_MAX_CONCURRENT", "label": "情报/ICP 并发上限", "type": "number",
     "default": "1", "group": "运行",
     "description": "ICP 补全与情报同步任务的并发上限，超限返回 429"},
    {"key": "ASSET_LIB_REFRESH_ON_SCAN", "label": "扫描完成自动刷新资产库", "type": "switch",
     "default": "1", "group": "运行",
     "description": "扫描收尾即时重建资产库聚合，保证「有备案/有漏洞」筛选立即可见；资产量极大时可关闭（每小时定时刷新兜底）"},
    {"key": "DATA_RETENTION_DAYS", "label": "扫描数据保留天数", "type": "number",
     "default": "0", "group": "运行",
     "description": "每小时清理超过 N 天的扫描任务及结果；0 = 关闭保留策略"},
    {"key": "EXPORT_MAX_ROWS", "label": "漏洞导出行数上限", "type": "number",
     "default": "50000", "group": "运行",
     "description": "CSV 导出最多行数，超出时按扫描时间倒序截断并在文件首行提示"},

    # ---------- 代理池 ----------
    {"key": "PROXY_FILE", "label": "代理列表文件", "type": "text",
     "default": "proxies.txt", "group": "代理池"},
    {"key": "PROXY_STRATEGY", "label": "代理选择策略", "type": "select",
     "default": "round_robin", "group": "代理池",
     "options": [("round_robin", "轮询"), ("random", "随机")]},
    {"key": "PROXY_COOLDOWN", "label": "失败冷却(秒)", "type": "number",
     "default": "60", "group": "代理池"},
    {"key": "PROXY_MAX_FAILURES", "label": "连续失败阈值", "type": "number",
     "default": "3", "group": "代理池"},
    {"key": "PROXY_ENABLED_FOFA", "label": "FOFA 走代理", "type": "switch",
     "default": "0", "group": "代理池"},
    {"key": "PROXY_ENABLED_HUNTER", "label": "Hunter 走代理", "type": "switch",
     "default": "0", "group": "代理池"},
    {"key": "PROXY_ENABLED_NUCLEI", "label": "Nuclei 走代理", "type": "switch",
     "default": "0", "group": "代理池"},
    {"key": "PROXY_ENABLED_ICP", "label": "ICP 查询走代理", "type": "switch",
     "default": "0", "group": "代理池"},
    {"key": "PROXY_ENABLED_DEEPSEEK", "label": "DeepSeek 走代理", "type": "switch",
     "default": "0", "group": "代理池"},

    # ---------- 漏洞情报 ----------
    {"key": "INTEL_GITHUB_TOKEN", "label": "GitHub Token（情报同步）", "type": "password",
     "default": "", "group": "漏洞情报",
     "description": "可选：提高 GitHub API 限额（无 token 60 次/小时）"},
    {"key": "INTEL_MD_DIR", "label": "MD 归档目录", "type": "text",
     "default": "intel-md", "group": "漏洞情报",
     "description": "本地 MD 漏洞文章归档目录（相对项目根），自动发现新增文章并转换"},
    {"key": "INTEL_XRAY_DIR", "label": "xray 归档目录", "type": "text",
     "default": "intel-xray", "group": "漏洞情报",
     "description": "本地 xray poc 归档目录（如 PeiQi 镜像），提取指纹进待审队列"},
    {"key": "INTEL_CACHE_DIR", "label": "情报缓存目录", "type": "text",
     "default": ".intel-cache", "group": "漏洞情报",
     "description": "GitHub tarball 下载缓存目录（相对项目根）"},
]

SETTINGS_GROUPS = ["搜索引擎", "AI 模型", "数据库", "ICP 查询", "认证", "运行", "代理池", "漏洞情报"]

SETTINGS_KEYS = {f["key"] for f in SETTINGS_FIELDS}
