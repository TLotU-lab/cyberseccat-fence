"""黑板：agent 间唯一合法通信面（铁律 3）。

规格来源：docs/05_blackboard_protocol.md（12 种消息——KILL_SWITCH 为 M3-S2 增补 §3.12、信封校验、内容级校验）。
实现顺序（05 §5）：schema.py → 单测（tests/test_blackboard_schema.py）→ store/validator → 冒烟。
"""
