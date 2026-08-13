"""YAML 模板校验 — 调用 nuclei -validate"""

import re
import subprocess
import os

from ..logging_config import get_logger
from ..utils.network import find_nuclei

logger = get_logger("agent.validator")

# --- YAML 前置修复（AI 常见生成错误） ---

_PREPROCESS_PATTERNS = [
    # 1. 重复的 info: 键（相邻）
    (r'^info:\ninfo:', 'info:'),
    # 2. 重复的 info: 键（中间有空白行）
    (r'^info:\n\ninfo:', 'info:'),
    # 3. 未闭合的 code fence（token 截断导致缺少结尾 ```)
    (r'^```ya?ml\s*\n', ''),
]

# 双引号字符串中的非法 YAML 转义
_INVALID_ESCAPE_RE = re.compile(r'\\([^\\"nrtbf/])')
# 含反斜杠的单引号字符串（其中反斜杠是字面量，不能被转义修复破坏）
_SINGLE_QUOTED_WITH_BACKSLASH_RE = re.compile(r"'[^']*\\[^']*'")


def _fix_invalid_escapes(content: str) -> tuple[str, bool]:
    """修复双引号字符串中的非法 YAML 转义，单引号行按字面量跳过。"""
    changed = False
    out_lines: list[str] = []
    for line in content.split("\n"):
        if _SINGLE_QUOTED_WITH_BACKSLASH_RE.search(line):
            out_lines.append(line)  # 单引号字符串内的反斜杠是字面量，勿动
            continue
        new = _INVALID_ESCAPE_RE.sub(lambda m: "\\\\" + m.group(1), line)
        if new != line:
            changed = True
        out_lines.append(new)
    return "\n".join(out_lines), changed


def _preprocess_yaml(yaml_content: str) -> tuple[str, list[str]]:
    """修复 AI 常见的 YAML 生成错误，在 nuclei 校验前调用。"""
    fixed = yaml_content
    log: list[str] = []

    for pattern, replacement in _PREPROCESS_PATTERNS:
        new = re.sub(pattern, replacement, fixed, flags=re.MULTILINE)
        if new != fixed:
            log.append("dup-info-or-fence")
            fixed = new

    # 修复双引号字符串中的非法 YAML 转义（单引号行不受影响）
    if re.search(r'\\[^\\"nrtbf/\s]', fixed):
        fixed, esc_changed = _fix_invalid_escapes(fixed)
        if esc_changed:
            log.append("invalid-escape")

    # 修复 words 列表中 - "key":value 的歧义
    fixed = re.sub(
        r'^( +- )"([^"]*)"(:\s*\S+)',
        r"\1'\"\2\"\3'",
        fixed,
        flags=re.MULTILINE,
    )

    # 修复 header 值中未引号包裹的含冒号/逗号的值
    fixed = re.sub(
        r'^( +)([\w-]+): (Cookie|UserCookie|X-\S*): (.*)$',
        r"\1\2: '\3: \4'",
        fixed,
        flags=re.MULTILINE,
    )

    # 修复因合并双 info: 导致的重复 tags:/name:/author: 等字段
    if "dup-info-or-fence" in log or fixed != yaml_content:
        for field in ("tags:", "name:", "author:", "severity:", "description:", "reference:"):
            first_pos = fixed.find(field)
            if first_pos < 0:
                continue
            rest = fixed[first_pos + len(field):]
            # 匹配换行后、最多6个空格的同一 field（支持 2/4 空格缩进）
            m = re.search(r'\n {2,6}' + re.escape(field), rest)
            if m:
                second_start = first_pos + len(field) + m.start()
                line_end = rest.find('\n', m.start() + 1)
                if line_end < 0:
                    line_end = len(rest)
                second_end = first_pos + len(field) + line_end
                fixed = fixed[:second_start] + fixed[second_end:]
                log.append(f"rm-dup-{field.strip(':')}")

    if log:
        logger.debug("YAML preprocess: %s", "; ".join(log))

    return fixed, log


# nuclei 启动时会在 stderr 输出 banner（ASCII art + 版本号），校验错误需要过滤掉
_NUCLEI_BANNER_PATTERNS = [
    r"^\s*__\s+_\s*$",
    r"^\s*_\|_\|_\\__,_\\___/_\\___/_/",
    r"^\s*projectdiscovery\.io",
    r"^\s*\[VER\]\s",
    r"^\s*\[INF\]\s",
    r"^\s*\[WRN\]\s",
    r"^\s*\[DBG\]\s",
]


def _clean_error(stderr: str, stdout: str) -> str:
    """从 nuclei 输出中提取真正的校验错误，过滤掉 banner 和日志噪音。"""
    combined = (stderr + stdout)
    # 统一去 ANSI: CSI SGR + OSC 序列 + 残留转义前缀
    combined = re.sub(r"\x1b\[[0-9;]*m", "", combined)
    combined = re.sub(r"\x1b\][^\x07\x1b]*(\x07|\x1b\\\\)?", "", combined)
    combined = re.sub(r"\x1b[>=]\s*", "", combined)

    error_lines = []
    for line in combined.split("\n"):
        clean = line.strip()
        if not clean:
            continue
        if any(re.match(p, clean) for p in _NUCLEI_BANNER_PATTERNS):
            continue
        if clean.startswith(("___", "/ _", "/ /", "/_/", "  / _", "  / /", "  /_/", "  \\___")):
            continue
        if re.match(r"^\[(VER|INF|WRN|DBG)\]\s", clean):
            continue
        # 跳过 [FTL] 汇总行（具体错误在 [ERR] 行）
        if re.match(r"^\[1;31mFTL|^\[FTL\]\s*Could not validate", clean):
            continue
        # 去掉 [ERR] 前缀保留错误文本
        clean = re.sub(r"^\[(?:1;31m)?ERR\]\s*", "", clean)
        error_lines.append(clean)

    return "\n".join(error_lines) if error_lines else (stderr or stdout).strip()


def validate_yaml(filepath: str) -> tuple[bool, str]:
    """使用 nuclei 校验 YAML 模板。

    Returns:
        (is_valid, error_message)
    """
    try:
        nuclei = find_nuclei()
    except FileNotFoundError as e:
        logger.warning("nuclei 未找到，跳过校验: %s", e)
        return True, ""  # 没有 nuclei 时不阻塞生成

    # nuclei 2.x: -templates-validate, 3.x: -validate。
    # 逐个探测：成功即通过；unknown flag 换下一个；真错误立即返回。
    for flag in ("-validate", "-templates-validate"):
        try:
            result = subprocess.run(
                [nuclei, flag, "-t", filepath],
                capture_output=True,
                text=True,
                timeout=30,
            )
        except subprocess.TimeoutExpired:
            return False, f"nuclei 校验超时（>30s）: {filepath}"
        if result.returncode == 0:
            return True, ""  # 此 flag 存在且校验通过
        combined = (result.stderr + result.stdout).lower()
        if "unknown flag" in combined or "flag provided but not defined" in combined:
            continue  # 此版本不支持该 flag，试下一个
        # 真正的校验错误，过滤掉 banner
        return False, _clean_error(result.stderr, result.stdout)

    # 两个 flag 都不被识别（极旧版本 nuclei）→ 无法校验，放行并提示
    logger.warning("nuclei 不支持 -validate/-templates-validate，跳过模板校验")
    return True, ""


def validate_and_retry(
    yaml_content: str,
    output_path: str,
    regenerate_fn,
    max_attempts: int = 2,
) -> str | None:
    """校验 YAML，校验失败则重新生成。

    校验过程只写临时文件（output_path + ".validate.tmp"），
    绝不触碰最终输出路径：成功时由调用方（convert_one）原子写入，
    失败时输出目录不残留无效模板。

    Args:
        yaml_content:   初始 YAML 内容
        output_path:    预期的输出路径（仅用于推导临时文件位置）
        regenerate_fn:  重新生成函数，返回新 YAML 内容
        max_attempts:   最多重新生成次数

    Returns:
        最终 YAML 内容，或 None（全部失败时）
    """
    os.makedirs(os.path.dirname(output_path), exist_ok=True)
    # 与 convert_one 的原子写临时文件（.tmp）区分，避免同名冲突
    tmp_path = output_path + ".validate.tmp"

    def _write_tmp(content: str) -> None:
        with open(tmp_path, "w", encoding="utf-8") as f:
            f.write(content + "\n")

    try:
        _write_tmp(yaml_content)

        for attempt in range(max_attempts + 1):
            # 前置修复 AI 常见错误再校验
            yaml_content, pre_log = _preprocess_yaml(yaml_content)
            if pre_log:
                _write_tmp(yaml_content)

            is_valid, error = validate_yaml(tmp_path)
            if is_valid:
                logger.info("YAML 校验通过: %s", os.path.basename(output_path))
                return yaml_content

            logger.warning(
                "YAML 校验失败 (第 %d 次): %s → %s",
                attempt + 1,
                os.path.basename(output_path),
                error[:200],
            )

            if attempt < max_attempts:
                logger.info("重新调用 DeepSeek 生成...")
                try:
                    yaml_content = regenerate_fn(error)
                    _write_tmp(yaml_content)
                except Exception as e:
                    logger.error("重新生成失败: %s", e)
            else:
                logger.error(
                    "YAML 校验 %d 次后仍失败，移至 _failed/: %s",
                    max_attempts + 1,
                    os.path.basename(output_path),
                )
                return None

        return None
    finally:
        # 清理校验临时文件；最终路径从未被写入
        try:
            os.remove(tmp_path)
        except FileNotFoundError:
            pass
