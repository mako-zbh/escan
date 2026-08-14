"""漏洞情报统一接入（Intel Ingestion）— 多源接入 → 清洗 → 自建漏洞库。

设计目标：
- 自建库（nuclei-poc + fofa_queries.yaml + poc_templates）仍是唯一发布出口，
  上游通过本包的多源适配器 + 六步清洗管道统一接入外部漏洞来源。
- 全程增量（intel_sync_state 游标 + intel_entries 记账）、幂等（raw_hash）、
  可人工审阅（pending 队列）。

模块：
- models        归一化模型与状态常量
- sources       来源适配器（可插拔注册表）
- clean         六步清洗管道
- store         落库（文件 + fofa store + DB 记账）
- ai_backfill   AI 兜底生成 FOFA 查询（P2）
"""
