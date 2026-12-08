"""Authorization and bounded search/read for agent history adapters."""

import base64
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
import hashlib
import hmac
import json
from pathlib import Path
import re
import secrets
import time
import unicodedata

from .agent_history_policy import AGENT, IDENTIFIER, SOURCE, AgentPolicy, migration_location_current
from .agent_history_source import Message, Projection, Thread, clear_snapshot_copies
from .catalog import AccessError, Catalog, Project, integer
from .history import HistoryAccess, utc
from .history_projection import sanitize
from .history_location import check_origins

VERSION = "agent-visible-v1"
TTL = 1800
MAX_SEARCH = 512
MAX_TITLE_SEARCH = 512
MAX_BODY_SCAN_BYTES = 64 * 1024 * 1024
MAX_BODY_SCAN_SECONDS = 25.0
MAX_BODY_SCAN_SECONDS_WITH_TITLE_HITS = 8.0
MAX_BROWSE_SECONDS = 30.0
MAX_BROWSE_MIN_RESULTS = 64
MAX_FIND_CACHE = 12
MAX_READ_CACHE = 8
MAX_READ_BYTES = 48 * 1024 * 1024
MAX_THREAD_BYTES = 32 * 1024 * 1024
MAX_MESSAGES = 50_000
MAX_PAGE_BYTES = 160 * 1024
HEX = re.compile(r"[a-f0-9]{64}")
WARNING = re.compile(r"[a-z][a-z0-9_]{0,79}")
LOCATOR = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:@+#-]{0,159}")
_QUERY_SPLIT = re.compile(r"[\s,，、;；:：/|\\\-_]+")


def _normalize_query(text):
    return unicodedata.normalize("NFKC", text).casefold()


def _query_tokens(needle):
    return tuple(dict.fromkeys(tok for tok in _QUERY_SPLIT.split(needle) if tok))


def _candidate_title_priority(raw_title, needle, tokens):
    """Order exact normalized title matches ahead of substring, token_all, and body candidates."""
    if not needle:
        return 0
    if not isinstance(raw_title, str) or not raw_title:
        return 3
    title_norm = _normalize_query(raw_title.strip())
    if title_norm == needle:
        return 0
    if needle in title_norm:
        return 1
    if len(tokens) >= 2 and all(token in title_norm for token in tokens):
        return 2
    return 3


def _search_rank_key(summary, needle):
    """Rank exact normalized title hits ahead of title substring, body substring, and token_all."""
    match = summary.get("match") or {}
    match_in = match.get("in")
    mode = match.get("mode")
    title_norm = _normalize_query((summary.get("title") or "").strip()) if needle else ""
    return (
        bool(needle) and match_in == "title" and title_norm == needle,
        bool(needle) and match_in == "title" and mode != "token_all",
        mode != "token_all",
        summary.get("updated_at") or "",
        summary.get("stable_thread_id") or "",
    )
_LOCAL_PREFIXES = ("/Users", "/home", "/private/var", "/Volumes")
_CJK_TRAILING_PUNCT = r"\u3001\u3002\uff0c\uff1b\uff1a\uff01\uff1f\uff09\u3011\u300b\u300d\u300f\u201d\u2019"
_PATH_STOP = r"\s`\x22'<>\])}" + _CJK_TRAILING_PUNCT
_LOCAL_PATH_STOP = _PATH_STOP + r";|"
_LOCAL_PATH_SEG = rf"[^{_LOCAL_PATH_STOP}:&\\]+"
_LOCAL_PATH_OPT = rf"[^{_LOCAL_PATH_STOP}:&\\]*"
_LOCAL_PATH_ESC = r"\\(?:[ ;|&\\]|(?![ ;|&\\]))"
_LOCAL_PATH_BODY = (
    rf"(?:{_LOCAL_PATH_SEG}|(?:{_LOCAL_PATH_ESC}|&(?!&|[{_LOCAL_PATH_STOP}]|$)){_LOCAL_PATH_OPT})"
    rf"(?:(?:{_LOCAL_PATH_ESC}|&(?!&|[{_LOCAL_PATH_STOP}]|$)|:(?![/.~$:]|[{_LOCAL_PATH_STOP}]|$)){_LOCAL_PATH_OPT})*"
)
_RELCODE_STOP = r"\s`=:;,\x22'()\[\]{}<>|&$!?*\\" + _CJK_TRAILING_PUNCT
_SPACED_WORD_STOP = r"\s`\x22'<>\[\](){}/,;:|&?!*$\\" + _CJK_TRAILING_PUNCT
_HOME_START_NOT = _PATH_STOP + r":/,;!?&|(\[{"
_HOME_SHORTHAND_PREFIX = (
    rf"~/+(?=\.(?:[^{_HOME_START_NOT}.]|/[^{_HOME_START_NOT}]|\./[^{_HOME_START_NOT}])|[^{_HOME_START_NOT}.])"
)
ABS_PATH = re.compile(
    r"(?:"
    r"(?:"
    r"(?<![A-Za-z0-9_./])(?i:file://(?:localhost)?)/+"
    r"|(?<![A-Za-z0-9_./])(?<!://)(?:(?<!:)/+|/(?!/))"
    r")(?:"
    + "|".join(re.escape(root.lstrip("/") + "/") for root in _LOCAL_PREFIXES)
    + r")"
    + rf"|(?<![A-Za-z0-9_./~]){_HOME_SHORTHAND_PREFIX}"
    + r")"
    + rf"{_LOCAL_PATH_BODY}",
)
_PATH_LIST_ENV_PATTERN = (
    r"(?<![A-Za-z0-9_])"
    r"(?:PATH|CDPATH|CLASSPATH|FPATH|GOPATH|INFOPATH|LUA_PATH|MANPATH|MODULEPATH|"
    r"NODE_PATH|PERL5LIB|PKG_CONFIG_PATH|PYTHONPATH|RUBYLIB|TEXINPUTS|"
    r"LD_LIBRARY_PATH|LD_RUN_PATH|CMAKE_PREFIX_PATH|"
    r"DYLD_(?:FALLBACK_)?(?:FRAMEWORK|LIBRARY)_PATH|"
    r"XDG_(?:CONFIG|DATA)_DIRS|"
    r"[A-Z][A-Z0-9_]*_(?:PATHS|DIRS|LIBRARY_PATH|FRAMEWORK_PATH|PREFIX_PATH|MODULE_PATH))"
    r"="
)
_PATH_LIST_SPLIT = re.compile(r"(?<![A-Za-z0-9_+.-]):|:(?!//)")
_PATH_LIST_PRIVATE_MEMBER = re.compile(
    r"^(?:"
    r"(?:(?i:file://(?:localhost)?)/+|/+)(?:"
    + "|".join(re.escape(root.lstrip("/") + "/") for root in _LOCAL_PREFIXES)
    + r")(?=\S)"
    + rf"|{_HOME_SHORTHAND_PREFIX}"
    + r")"
)
_PATH_LIST_OUTER_BREAK = re.compile(
    r"(?:&&|\|\||[;|><]|\$\(|`|, |[\u3001\u3002\uff0c\uff1b\uff1a\uff01\uff1f]| +(?i:https?://))"
)
_PATH_LIST_UNQUOTED_STOP = re.compile(rf"[\s`\x22'<>\])}};&|{_CJK_TRAILING_PUNCT}]")
_SAFE_LOCAL_PATH_SCAN = re.compile(
    rf"(?P<web>(?i:https?://)[^{_PATH_STOP}]+)"
    rf"|(?P<relcode>`(?!/|~/)[^{_RELCODE_STOP}]+`)"
    rf"|(?P<pathlist>{_PATH_LIST_ENV_PATTERN})"
    rf"|(?P<local>{ABS_PATH.pattern})",
)
_SAFE_LOCAL_PATH_SCAN_PLAIN = re.compile(
    rf"(?P<web>(?i:https?://)[^{_PATH_STOP}]+)"
    rf"|(?P<relcode>`(?!/|~/)[^{_RELCODE_STOP}]+`)"
    rf"|(?P<local>{ABS_PATH.pattern})",
)
_LOCAL_ROOT_SUBSTRS = tuple(root.lstrip("/") + "/" for root in _LOCAL_PREFIXES) + ("~/",)
_SPACED_DIR_CONT = re.compile(
    rf"(?P<words>(?: +(?![-/]|~/)[^{_SPACED_WORD_STOP}]+){{1,6}})"
    rf"(?P<tail>/(?!/){_LOCAL_PATH_BODY})"
)
_SPACED_FILE_EXTS = frozenset({
    "bak", "cfg", "conf", "crt", "csv", "db", "doc", "docx", "env", "gz", "htm",
    "html", "ini", "jpeg", "jpg", "js", "json", "jsonl", "jsx", "key", "lock",
    "log", "md", "pdf", "pem", "plist", "png", "ppt", "pptx", "py", "sh", "sql",
    "sqlite", "sqlite3", "svg", "tmp", "toml", "ts", "tsv", "tsx", "txt", "webp",
    "xls", "xlsx", "xml", "yaml", "yml", "zip", "zsh", "zst",
})
_SPACED_FILE_CONT = re.compile(
    rf"(?P<words>(?: +(?![-/]|~/)[^{_SPACED_WORD_STOP}]+){{0,5}}"
    rf" +(?![-/]|~/)[^{_SPACED_WORD_STOP}]+\.(?P<ext>[A-Za-z][A-Za-z0-9]{{1,7}}))"
    rf"(?=$|[\s`\x22'<>\])}},;:!?.{_CJK_TRAILING_PUNCT}])"
)
_LOCAL_ROOT_SLASH = tuple(root + "/" for root in _LOCAL_PREFIXES)
_SPACED_RATIO_PAIR = re.compile(
    r"(?:[A-Z0-9]{1,4}/[A-Z0-9]{1,4}|[0-9]+(?:\.[0-9]+)?/[0-9]+(?:\.[0-9]+)?)"
)
_SPACED_QUOTED_BREAK = re.compile(
    r"(?:&&|\|\||[;|><]|\$\(|`|, |[\u3001\u3002\uff0c\uff1b\uff1a\uff01\uff1f]|(?i:https?://|file://)| +(?:"
    + "|".join(re.escape(root + "/") for root in _LOCAL_PREFIXES)
    + r"|~/))"
)
_QUOTED_LITERAL_BREAK = re.compile(
    r"(?:[><]|\$\(|`|, |[\u3001\u3002\uff0c\uff1b\uff1a\uff01\uff1f]|(?i:https?://|file://)| +(?:"
    + "|".join(re.escape(root + "/") for root in _LOCAL_PREFIXES)
    + r"|~/))"
)
_SHELL_CMD_QUOTE_PREFIX = re.compile(
    r"(?:^|[\s`(|&;])(?:"
    r"(?:(?:/(?:usr/(?:local/)?)?bin/|/opt/homebrew/bin/)?(?:sh|bash|zsh|dash|ksh|ash|fish))"
    r"(?:\s+(?:-o\s+[A-Za-z0-9_-]+|-[A-Za-z-]+)){0,4}\s+-[A-Za-z]*c[A-Za-z]*"
    r"|eval"
    r")\s+$"
)
_SPACED_CLI_FLAG = re.compile(r" +-[A-Za-z-]")
_SPACED_NEXT_ASSIGN = re.compile(r" +(?:-+[A-Za-z][A-Za-z0-9_.-]*|[A-Za-z_][A-Za-z0-9_.-]*)=")
_SPACED_COLON_PATH_SEP = re.compile(r":(?=[/.~$:])")
_MAX_ASSIGN_KEY_LEN = 64
_DELIM_PAIRS = {
    '"': '"',
    "'": "'",
    "`": "`",
    "(": ")",
    "\u300c": "\u300d",  # 「」
    "\u300e": "\u300f",  # 『』
    "\uff08": "\uff09",  # （）
    "\u3010": "\u3011",  # 【】
    "\u300a": "\u300b",  # 《》
    "\u201c": "\u201d",  # “”
    "\u2018": "\u2019",  # ‘’
}
_DELIM_CLOSERS = frozenset(_DELIM_PAIRS.values())
_SYMMETRIC_DELIMS = frozenset({'"', "'", "`"})
_MAX_DELIM_PATH_TAIL = 1024
_QUOTED_PREDICATE_STARTERS = frozenset({
    "are", "can", "did", "does", "had", "has", "have", "is", "must", "not",
    "should", "was", "were", "will",
    "的", "和", "与", "或", "及", "等", "在", "是", "已", "为", "对",
    "将", "把", "请", "见", "含", "有", "无", "非", "不",
})
_SPACED_PROSE_STOP_WORDS = frozenset({
    "a", "about", "after", "against", "alongside", "also", "among", "an",
    "and", "are", "around", "as", "at", "be", "been", "before", "besides",
    "between", "beyond", "but", "by", "call", "can", "check", "compare",
    "comparing", "concerning", "copy", "do", "does", "during", "except",
    "following", "for", "from", "get", "had", "has", "have", "here", "if",
    "in", "including", "inspect", "into", "is", "it", "link", "matching",
    "move", "must", "near", "next", "not", "of", "on", "onto", "open", "or",
    "over", "per", "plus", "read", "regarding", "review", "run", "see", "set",
    "should", "than", "that", "the", "then", "there", "this", "through", "to",
    "toward", "towards", "under", "unlike", "update", "use", "using", "verify",
    "versus", "via", "vs", "was", "were", "when", "where", "which", "while",
    "will", "with", "within", "without",
    "的", "和", "与", "或", "及", "后", "前", "中", "内", "里", "上", "下",
    "并", "再", "在", "对", "为", "是", "请", "把", "将", "从", "到", "按",
    "用", "看", "查", "读", "含", "有", "无", "非", "不", "见", "等", "已",
    "以及", "或者", "还有", "并且", "同时", "另外", "加上", "结合", "对比",
    "参照", "参考", "查看", "打开", "阅读", "检查", "核对", "包含", "包括",
    "配合", "除了", "但是", "不过", "然后", "接着", "之后", "之前", "其中",
    "关于", "针对", "对应", "参见", "详见",
})
ERROR_CODES = frozenset({"source_unavailable", "waiting_source_stable", "unsupported_format",
                         "resource_exhausted", "processing_timeout", "metadata_unavailable",
                         "history_processing_failed", "narrow_query_required", "coverage_unverified",
                         "association_unverified", "inheritance_unsupported"})
INFORMATIONAL_WARNINGS = frozenset({"compacted_steps_from_transcript"})
DENIED = frozenset({"unauthorized", "unverifiable_source"})


def _error(message, code):
    return AccessError(message, code=code)


def _deny():
    return _error("The requested history is not authorized.", "unauthorized")


def _restart():
    return _error("The authorized history changed; start a fresh search or read.", "restart_required")


def _json(value):
    return json.dumps(value, ensure_ascii=True, separators=(",", ":"), sort_keys=True, allow_nan=False).encode()


def _digest(value):
    return hashlib.sha256(_json(value)).hexdigest()


def unified(policy):
    return getattr(policy, "mode", None) == "v2" or getattr(policy, "version", 1) == 2


def canonical_identity(source_id, instance, native_id):
    return (source_id, instance, native_id) if instance and instance != source_id else (source_id, native_id)


def coverage_status(warnings):
    for status in ("source_unavailable", "metadata_unavailable", "unsupported_format",
                   "resource_exhausted", "processing_timeout", "waiting_source_stable",
                   "history_processing_failed", "inheritance_unsupported",
                   "association_unverified", "coverage_unverified"):
        if status in warnings:
            return status
    return "complete" if not warnings else "coverage_unverified"


def _time(value):
    if not isinstance(value, str) or len(value) > 48:
        return ""
    try:
        value = datetime.fromisoformat(value)
        if value.tzinfo is not None:
            return value.astimezone(timezone.utc).isoformat(timespec="microseconds")
    except (ValueError, OverflowError):
        pass
    return ""


def _has_cjk(text):
    for ch in text:
        code = ord(ch)
        if 0x3040 <= code <= 0x30FF or 0x3400 <= code <= 0x9FFF or 0xAC00 <= code <= 0xD7AF:
            return True
    return False


def _has_ascii_alpha(text):
    return any(("a" <= ch <= "z") or ("A" <= ch <= "Z") for ch in text)


def _is_pure_lower_ascii(word):
    return word.isascii() and word.isalpha() and word.islower()


def _segment_ends_with_file_ext(value, seg_start, seg_end):
    while seg_end > seg_start and value[seg_end - 1] in ",;:":
        seg_end -= 1
    scan_from = max(seg_start, seg_end - 12)
    dot = value.rfind(".", scan_from, seg_end)
    if dot <= seg_start:
        return False
    return value[dot + 1:seg_end].casefold() in _SPACED_FILE_EXTS


def _valid_delim_opener(value, open_idx):
    opener = value[open_idx]
    if opener not in _DELIM_PAIRS:
        return False
    return (
        opener not in _SYMMETRIC_DELIMS
        or open_idx == 0
        or not (
            (value[open_idx - 1].isascii() and value[open_idx - 1].isalnum())
            or value[open_idx - 1] in "_./"
        )
    )


def _find_delim_opener(value, start):
    """Return index of enclosing delimiter opener directly before start or its KEY=/--flag=/label:/${VAR:- prefix."""
    if start <= 0:
        return -1
    if value[start - 1] in _DELIM_PAIRS:
        return start - 1
    if value[start - 1] in ("=", ":", "-", "+", "?"):
        idx = start - 2
        limit = max(0, start - 1 - _MAX_ASSIGN_KEY_LEN)
        while (
            idx >= limit
            and value[idx] not in _DELIM_PAIRS
            and value[idx] not in _DELIM_CLOSERS
            and value[idx] != "{"
            and not value[idx].isspace()
        ):
            idx -= 1
        if idx >= 1 and value[idx - 1:idx + 1] == "${":
            return idx
        if value[start - 1] in ("=", ":") and idx >= 0 and idx < start - 2 and value[idx] in _DELIM_PAIRS:
            return idx
    return -1


def _scan_unquoted_path_list_end(value, eq_end, line_end, no_close_on_line):
    """Scan forward across an unquoted shell PATH value, preserving matched ${...}, $(...), and component quotes."""
    i = eq_end
    stack = []
    quote = None
    while i < line_end:
        ch = value[i]
        if quote is not None:
            if ch == quote:
                quote = None
            i += 1
            continue
        if ch in ('"', "'"):
            if ch not in no_close_on_line:
                if value.find(ch, i + 1, line_end) >= 0:
                    quote = ch
                    i += 1
                    continue
                no_close_on_line.add(ch)
            if not stack:
                break
            i += 1
            continue
        if ch == "$" and i + 1 < line_end and value[i + 1] in ("{", "("):
            closer = "}" if value[i + 1] == "{" else ")"
            if closer not in no_close_on_line:
                if value.find(closer, i + 2, line_end) >= 0:
                    stack.append(value[i + 1])
                    i += 2
                    continue
                no_close_on_line.add(closer)
            if not stack:
                break
            i += 2
            continue
        if stack:
            top = stack[-1]
            if top == "{" and ch == "{":
                stack.append("{")
            elif top == "{" and ch == "}":
                stack.pop()
            elif top == "(" and ch == "(":
                stack.append("(")
            elif top == "(" and ch == ")":
                stack.pop()
            i += 1
            continue
        if _PATH_LIST_UNQUOTED_STOP.match(ch) is not None:
            break
        i += 1
    return i


def _split_path_list_members(rhs, *, track_quotes):
    """Split a POSIX PATH string on ':' outside ${...}, $(...), optional quotes, and URI '://' schemes."""
    members = []
    start = 0
    n = len(rhs)
    stack = []
    quote = None
    i = 0
    while i < n:
        ch = rhs[i]
        if quote is not None:
            if ch == quote:
                quote = None
            i += 1
            continue
        if (track_quotes or stack) and ch in ('"', "'"):
            if rhs.find(ch, i + 1) >= 0:
                quote = ch
            i += 1
            continue
        if not track_quotes and not stack and ch == "'":
            if rhs.find("'", i + 1) >= 0:
                quote = "'"
            i += 1
            continue
        if ch == "$" and i + 1 < n and rhs[i + 1] in ("{", "("):
            stack.append(rhs[i + 1])
            i += 2
            continue
        if stack:
            top = stack[-1]
            if top == "{" and ch == "{":
                stack.append("{")
            elif top == "{" and ch == "}":
                stack.pop()
            elif top == "(" and ch == "(":
                stack.append("(")
            elif top == "(" and ch == ")":
                stack.pop()
            i += 1
            continue
        if ch == ":":
            is_uri_scheme = (
                i + 2 < n
                and rhs[i + 1:i + 3] == "//"
                and i > start
                and (rhs[i - 1].isalnum() or rhs[i - 1] in "_+.-")
            )
            if not is_uri_scheme:
                members.append(rhs[start:i])
                start = i + 1
        i += 1
    members.append(rhs[start:])
    return members


def _redact_local_paths_plain(value):
    """Run the standard web/relcode/local redactor without re-entering PATH-list parsing."""
    if not any(sub in value for sub in _LOCAL_ROOT_SUBSTRS):
        return value
    parts = []
    pos = 0
    n = len(value)
    line_end = n
    no_close_on_line = set()
    while True:
        match = _SAFE_LOCAL_PATH_SCAN_PLAIN.search(value, pos)
        if match is None:
            parts.append(value[pos:])
            break
        m_start = match.start()
        m_end = match.end()
        if match.group("local") is None:
            parts.append(value[pos:m_end])
            pos = m_end
        else:
            parts.append(value[pos:m_start])
            parts.append("[REDACTED LOCAL PATH]")
            pos = _extend_spaced_local_path(value, m_start, m_end, line_end, no_close_on_line)
    return "".join(parts)


def _redact_path_list_member(member, *, inner_quoted, is_last):
    """Redact one colon-separated PATH member: literal private paths directly, compound expressions via plain scan."""
    if len(member) >= 2 and member[0] in ('"', "'") and member[-1] == member[0] and member[0] not in member[1:-1]:
        inner = member[1:-1]
        if _PATH_LIST_PRIVATE_MEMBER.match(inner) is not None:
            return member[0] + "[REDACTED LOCAL PATH]" + member[-1], True
        return member[0] + _redact_local_paths_plain(inner) + member[-1], False
    if _PATH_LIST_PRIVATE_MEMBER.match(member) is not None:
        if not inner_quoted and is_last and " " in member:
            sp = member.find(" ")
            tail = member[sp:]
            words = tail.split()
            has_slash_or_ext = ("/" in tail) or _segment_ends_with_file_ext(member, sp, len(member))
            if (
                words
                and not has_slash_or_ext
                and (
                    words[0].casefold() in _QUOTED_PREDICATE_STARTERS
                    or (words[0] and words[0][0] in _QUOTED_PREDICATE_STARTERS)
                )
            ):
                return "[REDACTED LOCAL PATH]" + tail, True
        return "[REDACTED LOCAL PATH]", True
    return _redact_local_paths_plain(member), False


def _find_shell_quote_close(value, quote_idx, line_end):
    """Find closing shell quote matching value[quote_idx], skipping nested ${...} and $(...) in double quotes."""
    quote = value[quote_idx]
    if quote == "'":
        return value.find("'", quote_idx + 1, line_end)
    i = quote_idx + 1
    stack = []
    nested_quote = None
    while i < line_end:
        ch = value[i]
        if nested_quote is not None:
            if ch == nested_quote:
                nested_quote = None
            i += 1
            continue
        if ch == "$" and i + 1 < line_end and value[i + 1] in ("{", "("):
            stack.append(value[i + 1])
            i += 2
            continue
        if stack:
            top = stack[-1]
            if ch in ('"', "'"):
                nested_quote = ch
            elif top == "{" and ch == "{":
                stack.append("{")
            elif top == "{" and ch == "}":
                stack.pop()
            elif top == "(" and ch == "(":
                stack.append("(")
            elif top == "(" and ch == ")":
                stack.pop()
            i += 1
            continue
        if ch == '"':
            return i
        i += 1
    return -1


def _redact_path_list_assignment(value, m_start, eq_end, line_end, no_close_on_line):
    """Forward-scan a recognizable POSIX PATH-list assignment and redact each private or compound colon member."""
    inner_quoted = False
    val_start = eq_end
    val_end = eq_end
    closing_end = eq_end
    delimited = False

    if eq_end < line_end and value[eq_end] in ('"', "'"):
        quote = value[eq_end]
        if quote in no_close_on_line:
            return value[m_start:eq_end], eq_end
        found = _find_shell_quote_close(value, eq_end, line_end)
        if found < 0:
            no_close_on_line.add(quote)
            return value[m_start:eq_end], eq_end
        if not (found + 1 < line_end and value[found + 1] == ":"):
            inner_quoted = True
            val_start = eq_end + 1
            val_end = found
            closing_end = found + 1
            delimited = True

    if not delimited and m_start > 0 and _valid_delim_opener(value, m_start - 1):
        opener = value[m_start - 1]
        if opener not in no_close_on_line:
            closer = _DELIM_PAIRS[opener]
            found = value.find(closer, eq_end, line_end)
            if found < 0:
                no_close_on_line.add(opener)
            else:
                val_start = eq_end
                val_end = found
                delimited = True
                rhs_raw = value[val_start:val_end]
                cut = None
                for rx in (_SPACED_NEXT_ASSIGN, _PATH_LIST_OUTER_BREAK):
                    m = rx.search(rhs_raw)
                    if m is not None and (cut is None or m.start() < cut):
                        cut = m.start()
                flag_m = _SPACED_CLI_FLAG.search(rhs_raw)
                if flag_m is not None and "/" not in rhs_raw[flag_m.start():] and ":" not in rhs_raw[flag_m.start():]:
                    if cut is None or flag_m.start() < cut:
                        cut = flag_m.start()
                if cut is not None:
                    val_end = val_start + cut
                    while val_end > val_start and value[val_end - 1] == " ":
                        val_end -= 1
                closing_end = val_end

    if not delimited:
        val_start = eq_end
        val_end = _scan_unquoted_path_list_end(value, eq_end, line_end, no_close_on_line)
        closing_end = val_end
        if val_end == val_start:
            return value[m_start:eq_end], eq_end

    rhs = value[val_start:val_end]
    members = _split_path_list_members(rhs, track_quotes=not inner_quoted)
    out_members = []
    last_was_bare_private = False
    last_member_start = val_start
    cursor = val_start
    for idx, member in enumerate(members):
        is_last = idx == len(members) - 1
        redacted_member, was_private = _redact_path_list_member(
            member, inner_quoted=inner_quoted, is_last=is_last
        )
        out_members.append(redacted_member)
        if is_last and was_private and not (len(member) >= 2 and member[0] in ('"', "'")):
            last_was_bare_private = True
            last_member_start = cursor
        cursor += len(member) + 1

    if not delimited and last_was_bare_private and closing_end < line_end and value[closing_end] == " ":
        orig_end = closing_end
        ext_end = _extend_spaced_local_path(value, last_member_start, closing_end, line_end, no_close_on_line)
        if ext_end > orig_end:
            colon_cut = value.find(":", orig_end, ext_end)
            closing_end = colon_cut if colon_cut >= 0 else ext_end

    prefix = value[m_start:val_start]
    suffix = value[val_end:closing_end] if inner_quoted else ""
    return prefix + ":".join(out_members) + suffix, closing_end


def _extend_spaced_local_path(value, start, end, line_end, no_close_on_line):
    """Extend a matched local path across space-containing segments in bounded linear work."""
    # 1. Explicitly delimited local paths (ASCII quotes/backticks, parens, CJK brackets/quotes, ${...}),
    #    including delimited assignments such as `WORKDIR=<local-root>/My Project` or `--root=...`.
    open_idx = _find_delim_opener(value, start)
    if open_idx >= 0:
        opener = value[open_idx]
        is_shell_brace = opener == "{" and open_idx >= 1 and value[open_idx - 1] == "$"
        if (is_shell_brace or _valid_delim_opener(value, open_idx)) and opener not in no_close_on_line:
            closer = "}" if is_shell_brace else _DELIM_PAIRS[opener]
            search_limit = min(line_end, end + _MAX_DELIM_PATH_TAIL)
            close = value.find(closer, end, search_limit)
            if close < 0:
                if search_limit == line_end:
                    no_close_on_line.add(opener)
            elif close > end:
                tail = value[end:close]
                cut = None
                assign_match = _SPACED_NEXT_ASSIGN.search(tail)
                if assign_match is not None:
                    cut = assign_match.start()
                colon_sep_match = _SPACED_COLON_PATH_SEP.search(tail)
                if colon_sep_match is not None and (cut is None or colon_sep_match.start() < cut):
                    cut = colon_sep_match.start()
                if cut is not None:
                    tail = tail[:cut]
                    close = end + cut
                is_shell_quote = (
                    opener in ('"', "'")
                    and _SHELL_CMD_QUOTE_PREFIX.search(value[max(0, open_idx - 80):open_idx]) is None
                )
                break_rx = _QUOTED_LITERAL_BREAK if is_shell_quote else _SPACED_QUOTED_BREAK
                if (
                    (tail.startswith(" ") or (is_shell_quote and tail.startswith((";", "|", "&"))))
                    and not break_rx.search(tail)
                ):
                    if tail.startswith((";", "|", "&")):
                        return close
                    flag_match = _SPACED_CLI_FLAG.search(tail)
                    if flag_match is not None and "/" not in tail[flag_match.start():]:
                        tail = tail[:flag_match.start()]
                        close = end + flag_match.start()
                    words = tail.split()
                    if words:
                        has_slash_or_ext = ("/" in tail) or _segment_ends_with_file_ext(
                            value, end, close
                        )
                        first = words[0]
                        is_predicate = (
                            not has_slash_or_ext
                            and (
                                first.casefold() in _QUOTED_PREDICATE_STARTERS
                                or (first and first[0] in _QUOTED_PREDICATE_STARTERS)
                            )
                        )
                        if not is_predicate:
                            return close

    # 2. Unquoted space-containing directory and filename continuations (strictly forward).
    pos = end
    last_slash = value.rfind("/", start, end)
    seg_start = last_slash + 1 if last_slash >= start else start
    while pos < line_end and value[pos] == " ":
        if pos > start and (
            value[pos - 1] in ",;:" or _segment_ends_with_file_ext(value, seg_start, pos)
        ):
            break
        window_end = min(line_end, pos + _MAX_DELIM_PATH_TAIL)
        match = _SPACED_DIR_CONT.match(value, pos, window_end)
        if match is None:
            break
        words = match.group("words").split()
        if any(word.casefold() in _SPACED_PROSE_STOP_WORDS for word in words):
            break
        # Prevent ASCII path + CJK prose + separate ASCII relative path (e.g. "app 以及 docs/guide.md"),
        # while allowing single mixed-script folder names (e.g. "Team 研究/notes.md").
        prev_seg = value[max(seg_start, pos - 64):pos]
        if (
            len(words) >= 2
            and _has_ascii_alpha(prev_seg)
            and not _has_cjk(prev_seg)
            and _has_cjk(words[0])
            and not _has_cjk(words[-1])
        ):
            break
        # Prevent unquoted multi-word lowercase English prose + relative path (e.g. "app alongside docs/guide.md"),
        # while allowing ordinary single-space lowercase folders (e.g. "my workspace/private/file.md").
        if len(words) >= 2 and all(_is_pure_lower_ascii(word) for word in words):
            break
        tail = match.group("tail")
        if tail.startswith(_LOCAL_ROOT_SLASH):
            break
        if (
            len(words) == 1
            and "/" not in tail[1:]
            and _SPACED_RATIO_PAIR.fullmatch(words[0] + tail)
        ):
            break
        tail_start = match.start("tail")
        pos = match.end()
        new_slash = value.rfind("/", tail_start, pos)
        seg_start = new_slash + 1 if new_slash >= tail_start else tail_start + 1

    if (
        pos < line_end
        and value[pos] == " "
        and not (
            pos > start
            and (value[pos - 1] in ",;:" or _segment_ends_with_file_ext(value, seg_start, pos))
        )
    ):
        window_end = min(line_end, pos + _MAX_DELIM_PATH_TAIL)
        file_match = _SPACED_FILE_CONT.match(value, pos, window_end)
        if file_match is not None and file_match.group("ext").casefold() in _SPACED_FILE_EXTS:
            words = file_match.group("words").split()
            if not any(word.casefold() in _SPACED_PROSE_STOP_WORDS for word in words):
                prev_seg = value[max(seg_start, pos - 64):pos]
                cjk_prose_to_ascii_file = (
                    len(words) >= 2
                    and _has_ascii_alpha(prev_seg)
                    and not _has_cjk(prev_seg)
                    and _has_cjk(words[0])
                    and not _has_cjk(words[-1])
                )
                if not cjk_prose_to_ascii_file:
                    pos = file_match.end()

    return pos


def _safe_text(value):
    value, _ = sanitize(value)
    parts = []
    pos = 0
    n = len(value)
    line_end = -1
    no_close_on_line = set()
    while True:
        match = _SAFE_LOCAL_PATH_SCAN.search(value, pos)
        if match is None:
            parts.append(value[pos:])
            break
        m_start = match.start()
        m_end = match.end()
        if match.group("pathlist") is not None:
            if m_end > line_end:
                nl = value.find("\n", m_end)
                line_end = n if nl < 0 else nl
                if line_end > m_end and value[line_end - 1] == "\r":
                    line_end -= 1
                no_close_on_line.clear()
            parts.append(value[pos:m_start])
            redacted, pos = _redact_path_list_assignment(value, m_start, m_end, line_end, no_close_on_line)
            parts.append(redacted)
        elif match.group("local") is None:
            parts.append(value[pos:m_end])
            pos = m_end
        else:
            if m_end > line_end:
                nl = value.find("\n", m_end)
                line_end = n if nl < 0 else nl
                if line_end > m_end and value[line_end - 1] == "\r":
                    line_end -= 1
                no_close_on_line.clear()
            parts.append(value[pos:m_start])
            parts.append("[REDACTED LOCAL PATH]")
            pos = _extend_spaced_local_path(value, m_start, m_end, line_end, no_close_on_line)
    value = "".join(parts)
    return value.encode("utf-8", errors="replace").decode("utf-8")


def _adapter(provider, root, version):
    if provider == "codeg":
        from .agent_history_codeg import Adapter
    elif provider == "deepseek_harness":
        from .agent_history_deepseek import Adapter
    elif provider == "antigravity":
        from .agent_history_antigravity import Adapter
    else:
        raise _error("Unsupported history source.", "unsupported_format")
    return Adapter(root, version)


def verify_token(key, token, kind):
    try:
        if not isinstance(token, str) or len(token) > 4096:
            raise ValueError()
        prefix, encoded, signature = token.split(".")
        expected = hmac.new(key, encoded.encode(), hashlib.sha256).hexdigest()
        if prefix != "ah1" or not hmac.compare_digest(expected, signature):
            raise ValueError()
        value = json.loads(base64.b64decode(encoded, altchars=b"-_", validate=True))
        if value["type"] != kind or value["expires"] < time.time():
            raise ValueError()
        return value
    except (TypeError, ValueError, KeyError, UnicodeError):
        raise _error("The history reference or cursor is invalid or expired.", "invalid_cursor") from None



@dataclass(frozen=True)
class Record:
    source_id: str
    thread: Thread
    projection: Projection
    contexts: str
    canonical: tuple[str, str]
    backend: str
    title: str
    entries: tuple[Message, ...]
    fingerprint: str
    size: int
    source_instance: str = ""
    uses_cross_project_continuity: bool = False

    @property
    def stable_id(self):
        return _digest((self.source_instance or self.source_id, self.thread.native_id))

    @property
    def display_metadata(self):
        return self.title, self.thread.agent, self.thread.surface, self.backend, self.projection.warnings

    @property
    def proof(self):
        return _digest((self.canonical, self.contexts, self.projection.identity, self.projection.revision,
                        self.fingerprint, self.thread.updated_at, self.display_metadata))


@dataclass
class RequestScope:
    sources: dict
    project: str
    actor: str
    policy_actor: str
    key: str
    associations: dict
    worktrees: dict
    delivery_aliases: set = field(default_factory=set)
    project_canonicals: set = field(default_factory=set)


@dataclass(frozen=True)
class SnapshotProof:
    source_id: str
    native_id: str
    canonical: tuple[str, str]
    contexts: str
    identity: str
    revision: str
    prefix: tuple[str, int, str] | None
    fingerprint: str
    count: int
    display_metadata: tuple
    updated_at: str

    @classmethod
    def from_record(cls, record):
        return cls(record.source_id, record.thread.native_id, record.canonical, record.contexts,
                   record.projection.identity, record.projection.revision, record.projection.prefix,
                   record.fingerprint, len(record.entries), record.display_metadata, record.thread.updated_at)


@dataclass
class _BrowseSession:
    created: float
    source_id: str
    agent: str
    adapter: object
    candidates: list
    codex_scope: str = ""
    next_index: int = 0
    rows: list = field(default_factory=list)
    seen_canonicals: set = field(default_factory=set)
    warnings: set = field(default_factory=set)
    unverified_candidates: int = 0
    unsupported_types: set = field(default_factory=set)


class Prepared(dict):
    def __init__(self, result, scope, vouchers, *, requires_all_projects_topology=False):
        super().__init__(result)
        self.scope = scope
        self.vouchers = vouchers
        self._requires_all_projects_topology = bool(requires_all_projects_topology)


class AgentHistoryCore:
    """Runs inside the supervised worker. Raw messages remain in this process."""

    def __init__(self, policy, catalog, legacy, key):
        self.policy = policy
        self.catalog = catalog
        self.legacy = legacy
        self.key = key
        self.find_cache = {}
        self.browse_cache = {}
        self.read_cache = {}

    def _configuration(self, project, actor, policy_actor):
        return self._drain_iter(self._configuration_iter(project, actor, policy_actor))

    def _configuration_iter(self, project, actor, policy_actor):
        if not isinstance(actor, str) or not HEX.fullmatch(actor):
            raise _deny()
        if policy_actor != "local" and policy_actor != actor:
            raise _deny()
        self.catalog.refresh()
        if project not in self.catalog.projects:
            raise _deny()
        sources, version = self.policy.config()
        if unified(self.policy) and not self.policy.allows_actor(policy_actor):
            raise _deny()
        worktrees = yield from self.catalog.repositories.discover_all_iter()
        if not any(entry["state"] == "valid" for entry in worktrees[project]["worktrees"] if entry["is_default"]):
            raise _deny()
        if unified(self.policy):
            topology = getattr(worktrees, "topology", None)
            if topology is not None and not topology.complete:
                raise _error("Project workspace membership could not be verified.", "restart_required")
            # Discovery already resolved overlaps against every registered project.
            membership = worktrees[project]["fingerprint"]
        else:
            membership = {item: data["fingerprint"] for item, data in worktrees.items()}
        token_scope = _digest((version, self.catalog._config_digest, membership, project, actor, policy_actor))
        return RequestScope(sources, project, actor, policy_actor, token_scope, {}, worktrees)

    def _token(self, scope, kind, **data):
        value = {"type": kind, "scope": scope.key, "expires": int(time.time()) + TTL, **data}
        encoded = base64.urlsafe_b64encode(_json(value)).decode()
        signature = hmac.new(self.key, encoded.encode(), hashlib.sha256).hexdigest()
        return "ah1." + encoded + "." + signature

    def _verify(self, token, kind):
        return verify_token(self.key, token, kind)

    def _resume(self, token, kind, scope, params):
        values = self._verify(token, kind)
        if values["scope"] != scope.key:
            raise _restart()
        if values.get("parameters") != params:
            raise _error("Keep the same parameters when using a history cursor.", "invalid_cursor")
        return values

    def _source(self, scope, source_id):
        source = scope.sources.get(source_id)
        if source is None or not source.allows(scope.policy_actor, scope.project):
            raise _deny()
        return source

    def _mapped_context(self, scope, source, thread, context, ancestors):
        if not unified(self.policy) or not isinstance(context, str) or not context.startswith("/"):
            return context, None
        aliases = [alias for alias in getattr(source, "path_aliases", ()) if alias["project_id"] == scope.project]
        ctx_path = Path(context)
        for alias in aliases:
            old_root = Path(alias["old_root"])
            target_root = Path(alias["target_root"])
            if target_root != self.catalog.projects[scope.project].root:
                continue
            if ctx_path == old_root:
                fingerprint = _digest(alias)
                scope.delivery_aliases.add(fingerprint)
                return str(target_root), fingerprint
            if old_root in ctx_path.parents:
                rel = ctx_path.relative_to(old_root)
                mapped = target_root / rel
                fingerprint = _digest(alias)
                scope.delivery_aliases.add(fingerprint)
                return str(mapped), fingerprint
        return context, None

    def _binding(self, scope, source, thread, projection=None, *, used_mappings=None, adapter=None):
        ancestors = set(thread.ancestors)
        contexts = set(thread.contexts)
        complete = thread.context_complete
        if projection is not None:
            ancestors.update(projection.ancestors)
            contexts.update(projection.contexts)
            complete = projection.context_complete
            if (len(projection.related_threads) > 128 or any(
                    item in source.denied or source.threads.get(item, scope.project) != scope.project
                    for item in projection.related_threads)):
                raise _deny()
        if thread.native_id in source.denied or ancestors & source.denied:
            raise _deny()
        assigned = source.threads.get(thread.native_id)
        if assigned is not None and assigned != scope.project:
            raise _deny()
        if len(contexts) > 128 or len(ancestors) > 128:
            raise _deny()
        membership, mappings = [], []
        git_index = None
        for context in sorted(contexts):
            context, mapping = self._mapped_context(scope, source, thread, context, ancestors)
            if mapping is not None:
                mappings.append(mapping)
            if not isinstance(context, str) or not Path(context).is_absolute() or self.policy.excludes(context):
                raise _deny()
            if context not in scope.associations:
                assoc = self.catalog.repositories.associate(context, scope.worktrees)
                if assoc["state"] != "matched":
                    if git_index is None:
                        from .git_continuity import ProjectGitIndex
                        git_index = ProjectGitIndex(
                            self.catalog, scope.worktrees,
                            path_aliases=getattr(source, "path_aliases", ()),
                        )
                    sub = git_index.match_deleted_or_alias_subdir(context, project_id=scope.project)
                    if sub is not None:
                        assoc = sub
                scope.associations[context] = assoc
            result = scope.associations[context]
            if result["state"] in {"outside", "ambiguous"} or (result["state"] == "matched"
                                                               and result["project_id"] != scope.project):
                raise _deny()
            membership.append((context, result["state"], result["worktree_id"], result["repository_id"]))
        if projection is not None and assigned is None:
            if not source.inherit or not complete or not membership or any(item[1] != "matched" for item in membership):
                if unified(self.policy) and any(item[1] == "matched" for item in membership):
                    raise _error("The session's complete project association is unverified.", "association_unverified")
                raise _deny()
        if projection is None and assigned is None and not source.inherit:
            raise _deny()
        if projection is not None and assigned is not None and unified(self.policy):
            # Explicitly pinned v2 static exceptions preserve their exact approved snapshot cut
            # (never silently expand to newer content). Normal project inheritance (assigned is None)
            # continues to grow freely without pinning.
            exception = source.exceptions.get(thread.native_id)
            source_ident = projection.identity
            source_rev = projection.revision
            if (isinstance(exception, dict)
                    and isinstance(exception.get("source_identity"), str)
                    and exception["source_identity"].startswith("paired:")
                    and adapter is not None
                    and hasattr(adapter, "paired_exception_pin")):
                paired = adapter.paired_exception_pin(
                    thread, full_identity=projection.identity, full_revision=projection.revision
                )
                if paired is not None:
                    source_ident, source_rev = paired
            expected = {
                "project_id": scope.project,
                "source_identity": source_ident,
                "source_revision": source_rev,
                "project_fingerprint": scope.worktrees[scope.project]["fingerprint"],
            }
            if exception is not None and "migration_metadata_sha256" in exception:
                from .agent_history_path_migration import metadata_digest
                aliases = [alias for alias in source.path_aliases if _digest(alias) in mappings]
                if len(aliases) != 1:
                    raise _error("The reviewed directory migration is unavailable.", "association_unverified")
                expected["migration_metadata_sha256"] = metadata_digest(thread, aliases[0])
            if exception != expected:
                raise _error("The verified historical association no longer matches its source.",
                             "association_unverified")
        proof = (assigned, complete, membership, sorted(ancestors))
        if unified(self.policy):
            proof += (thread.native_project_id, thread.ancestor_projects, sorted(mappings))
        if used_mappings is not None:
            used_mappings.update(mappings)
        return _digest(proof)

    def _codex_config(self, scope=None):
        if unified(self.policy):
            if scope is None:
                raise _deny()
            self._source(scope, "codex")
            return self.legacy._configuration(caller={"actor": scope.actor, "policy_actor": scope.policy_actor},
                                              project_id=scope.project, snapshots=scope.worktrees)
        if self.legacy.config_path is None:
            raise _deny()
        return self.legacy._configuration(snapshots=scope.worktrees if scope is not None else None)

    def _codex_project_eligible(self, scope, config, row):
        if not row or not self.legacy._eligible(config, row):
            return False
        existing = config["threads"].get(row["id"])
        if existing and existing.get("_association", {}).get("source") == "explicit_configuration":
            return existing.get("project_id") == scope.project
        if config.get("inherit") and self.legacy.catalog:
            assoc = self.legacy._associate(config, row.get("cwd"), row=row)
            return assoc["state"] == "matched" and assoc["project_id"] == scope.project
        return False

    def _legacy_record(self, scope, native_id, *, codex_config=None, codex_row=None):
        config = codex_config if codex_config is not None else self._codex_config(scope)
        row = codex_row if codex_row is not None else self.legacy._metadata(config, thread_id=native_id).get(native_id)
        if not self._codex_project_eligible(scope, config, row):
            raise _deny()
        projection, snapshot, grant = yield from self.legacy.transient_projection_iter(config, row)
        if not grant or grant.get("project_id") != scope.project:
            raise _deny()
        config["threads"][native_id] = grant
        summary = self.legacy._summary(config, row)
        thread = Thread(native_id, summary["title"], summary["updated_at"] or "", agent="codex", surface="local")
        visible = tuple(Message(item["role"], item["text"], item.get("_position") or ("record:" + str(item["source_line"])),
                                item.get("timestamp") or "", item.get("turn_id") or "")
                        for item in projection["messages"])
        # The Codex history engine already canonicalizes and verifies the raw input.
        # Include device+inode (and resolved ancestor prefix stamps/digests) so a replaced
        # rollout or modified ancestor prefix changes identity/revision while appends stay stable.
        ancestors = snapshot.get("ancestors") or ()
        anc_identity = tuple((a["thread_id"], a["device"], a["inode"], a["end_ordinal_exclusive"], a["end_byte_offset"]) for a in ancestors)
        anc_revision = tuple((a["thread_id"], a["sha256"]) for a in ancestors)
        revision = _digest((snapshot["sha256"], anc_revision)) if anc_revision else snapshot["sha256"]
        warnings = []
        if not projection["complete_public_projection"]:
            warnings.append("coverage_unverified")
        if (projection.get("warnings") or {}).get("inherited_prefix_unverified"):
            warnings.append("inherited_prefix_unverified")
        is_attached = bool(
            projection.get("attached_thread")
            or (projection.get("meta") or {}).get("attached_thread")
            or row.get("attached_thread_parent_id")
        )
        original = Projection(visible, revision,
                              _digest((config["scope"], row["rollout_path"], snapshot.get("device"), snapshot.get("inode"), anc_identity)),
                              warnings=tuple(warnings),
                              origin_ns=grant.get("_proof_context", {}).get("origin_ns"),
                              last_ns=grant.get("_proof_context", {}).get("last_ns"),
                              latest_turn_id=projection.get("latest_turn_id") or "",
                              ambiguous_turn_ids=tuple(projection.get("ambiguous_turn_ids") or ()),
                              attached_thread=is_attached)
        proof_ctx = grant.get("_proof_context") or {}
        # Bind immutable ownership/worktree/origin facts (excluding mutable last_ns so
        # strict monotonic appends in the same workspace keep stable context identity).
        stable_proof = {k: v for k, v in proof_ctx.items() if k != "last_ns"} if proof_ctx else grant.get("_proof")
        binding = _digest((config["scope"], stable_proof, scope.project))
        instance = scope.sources["codex"].instance_id if unified(self.policy) else ""
        canonical = canonical_identity("codex", instance, native_id)
        return (yield from self._record_iter(
            "codex", thread, original, binding, canonical, "codex", instance,
            uses_cross_project_continuity=bool(grant.get("_uses_cross_project_continuity")),
        ))

    @staticmethod
    def _drain_iter(gen):
        try:
            while True:
                next(gen)
        except StopIteration as done:
            return done.value

    def _record(self, source_id, thread, projection, context, canonical, backend, instance="",
                *, uses_cross_project_continuity=False):
        return self._drain_iter(self._record_iter(
            source_id, thread, projection, context, canonical, backend, instance,
            uses_cross_project_continuity=uses_cross_project_continuity,
        ))

    def _record_iter(self, source_id, thread, projection, context, canonical, backend, instance="",
                     *, uses_cross_project_continuity=False):
        if not isinstance(projection, Projection) or len(projection.messages) > MAX_MESSAGES:
            raise _error("Thread projection exceeds the read budget.", "resource_exhausted")
        entries, size, positions = [], 0, set()
        for msg_idx, item in enumerate(projection.messages):
            if msg_idx and msg_idx % 32 == 0:
                yield {"phase": "finalizing"}
            if not isinstance(item, Message) or item.role not in {"user", "assistant"} or not isinstance(item.text, str):
                raise _error("The source has an unsupported message.", "unsupported_format")
            if not isinstance(item.position, str) or not LOCATOR.fullmatch(item.position) or item.position in positions:
                raise _error("Message positions could not be verified.", "unsupported_format")
            positions.add(item.position)
            text = _safe_text(item.text)
            size += len(text.encode("utf-8")) + 240
            if size > MAX_THREAD_BYTES:
                raise _error("Thread projection exceeds the read budget.", "resource_exhausted")
            if text:
                turn = item.turn_id if isinstance(item.turn_id, str) and LOCATOR.fullmatch(item.turn_id) else ""
                entries.append(Message(item.role, text, item.position, _time(item.timestamp), turn))
        warnings = tuple(sorted({w for w in projection.warnings if isinstance(w, str) and WARNING.fullmatch(w)}))
        compact = replace(projection, messages=(), contexts=(), ancestors=(), warnings=warnings, title="")
        entries = tuple(entries)
        fingerprint = self._message_fingerprint(entries)
        title = _safe_text(projection.title or thread.title)[:500]
        agent = thread.agent if isinstance(thread.agent, str) and AGENT.fullmatch(thread.agent) else backend
        surface = thread.surface if isinstance(thread.surface, str) and AGENT.fullmatch(thread.surface) else "local"
        thread = replace(thread, agent=agent, surface=surface, updated_at=_time(thread.updated_at), title="")
        return Record(source_id, thread, compact, context, canonical, backend, title, entries, fingerprint, size,
                      instance, uses_cross_project_continuity=bool(uses_cross_project_continuity))

    def _load(self, scope, source_id, native_id, *, adapter=None, thread=None, allow_link=True,
              codex_config=None, codex_row=None):
        if source_id == "codex":
            return (yield from self._legacy_record(scope, native_id, codex_config=codex_config, codex_row=codex_row))
        source = self._source(scope, source_id)
        if adapter is None:
            adapter = _adapter(source.adapter, self.policy.make_root(source_id, source), source.format)
        if thread is None:
            describe = getattr(adapter, "describe_project", None) if unified(self.policy) else None
            thread = describe(native_id) if describe is not None else adapter.describe(native_id)
        if not isinstance(thread, Thread) or thread.native_id != native_id or not IDENTIFIER.fullmatch(native_id):
            raise _deny()
        self._binding(scope, source, thread)
        inheritance_snapshot = None
        if (unified(self.policy) and "migration_metadata_sha256" in source.exceptions.get(native_id, {})):
            inheritance_snapshot = getattr(adapter, "snapshot_for_inheritance", None)
            if inheritance_snapshot is None:
                raise _error("The approved migration format is unavailable.", "association_unverified")
        if (not getattr(adapter, "supports_inheritance", True)
                and thread.native_id not in source.threads):
            if not unified(self.policy):
                raise _deny()
            # Some native formats need a stronger snapshot for automatic
            # association than the one pinned by a historical exception.
            inheritance_snapshot = getattr(adapter, "snapshot_for_inheritance", None)
            if inheritance_snapshot is None:
                raise _error("This reader cannot verify complete workspace history.", "association_unverified")
        if thread.native_link is not None:
            if not allow_link:
                raise _deny()
            provider, target_id = thread.native_link
            target = source.links.get(provider)
            if target is None or not isinstance(target_id, str) or not IDENTIFIER.fullmatch(target_id):
                raise _deny()
            if unified(self.policy):
                target_source = self._source(scope, target)
                if source.link_instances.get(provider) != target_source.instance_id:
                    raise _deny()
            link_ownership = self._binding(scope, source, thread) if unified(self.policy) else self._binding(
                scope, source, thread, Projection((), "", "", context_complete=thread.context_complete))
            child = yield from self._load(scope, target, target_id, allow_link=False)
            if child.backend != provider:
                raise _deny()
            if unified(self.policy):
                link_ownership = self._binding(scope, source, thread,
                    replace(child.projection, context_complete=thread.context_complete))
            return replace(child, source_id=source_id,
                           thread=replace(thread, agent=child.thread.agent, title="", updated_at=_time(thread.updated_at)),
                           title=_safe_text(thread.title)[:500] or child.title,
                           contexts=_digest((target, link_ownership, child.contexts)),
                           source_instance=source.instance_id if unified(self.policy) else "")
        yield {"phase": "scanning"}
        is_legacy_static_ag = (
            unified(self.policy)
            and source.adapter == "antigravity"
            and thread.native_id in source.threads
        )
        if inheritance_snapshot is not None and source.adapter == "antigravity":
            forbidden = source.denied | {key for key, project in source.threads.items() if project != scope.project}
            if hasattr(adapter, "snapshot_for_inheritance_iter") and "snapshot_for_inheritance" not in adapter.__dict__:
                projection = yield from adapter.snapshot_for_inheritance_iter(thread, excluded_related=forbidden)
            else:
                projection = inheritance_snapshot(thread, excluded_related=forbidden)
        elif inheritance_snapshot is not None:
            projection = inheritance_snapshot(thread)
        elif hasattr(adapter, "snapshot_iter") and "snapshot" not in adapter.__dict__:
            if is_legacy_static_ag:
                projection = yield from adapter.snapshot_iter(thread, legacy_static_cut=True)
            else:
                projection = yield from adapter.snapshot_iter(thread)
        else:
            projection = adapter.snapshot(thread)
        used_mappings = set()
        binding = self._binding(scope, source, thread, projection, used_mappings=used_mappings, adapter=adapter)
        instance = source.instance_id if unified(self.policy) else ""
        canonical = canonical_identity(source_id, instance, native_id)
        record = yield from self._record_iter(source_id, thread, projection, binding, canonical, source.adapter, instance)
        if used_mappings and native_id in source.exceptions and "migration_metadata_sha256" not in source.exceptions[native_id]:
            # This historical exception signed only the visible original. Search,
            # subsequent reads and delivery must not use the mutable index label.
            title = next((entry.text.lstrip().partition("\n")[0][:500] for entry in record.entries
                          if entry.role == "user" and entry.text.strip()), "")
            last_visible = max((entry.timestamp for entry in record.entries), default="")
            record = replace(record, title=title, thread=replace(record.thread, updated_at=last_visible))
        return record

    @staticmethod
    def _record_binding(record):
        return _digest((record.canonical, record.contexts, record.projection.identity, record.display_metadata[:4]))

    def _summary(self, scope, record):
        pinned = ({
            "snapshot": record.proof,
            "binding": self._record_binding(record),
            "rev": _digest(record.projection.revision),
            "fp": record.fingerprint,
            "cnt": len(record.entries),
            "warn": list(record.projection.warnings),
            "upd": record.thread.updated_at,
        } if unified(self.policy) else {})
        user_count = sum(1 for item in record.entries if item.role == "user")
        assistant_count = len(record.entries) - user_count
        latest_turn = record.projection.latest_turn_id
        ambiguous_turns = set(record.projection.ambiguous_turn_ids)
        if latest_turn:
            supports_turns = (latest_turn not in ambiguous_turns
                              and any(item.turn_id == latest_turn for item in record.entries))
        else:
            supports_turns = bool(record.entries) and all(bool(item.turn_id) for item in record.entries)
        result = {
            "source_id": record.source_id, "agent": record.thread.agent, "surface": record.thread.surface,
            "stable_thread_id": record.stable_id, "title": record.title, "updated_at": record.thread.updated_at,
            "project_id": scope.project, "thread_ref": self._token(scope, "thread", actor=scope.actor,
                     project=scope.project, source=record.source_id, native=record.thread.native_id, **pinned),
            "source_adapter": scope.sources[record.source_id].adapter if record.source_id in scope.sources else "codex",
            "message_count": len(record.entries),
            "user_message_count": user_count,
            "assistant_message_count": assistant_count,
            "total_chars": sum(len(item.text) for item in record.entries),
            "supports_turns": supports_turns,
            "is_in_progress": "thread_in_progress" in record.projection.warnings,
        }
        if record.projection.attached_thread:
            result["attached_thread"] = True
        if unified(self.policy):
            result["source_instance"] = record.source_instance
        return result

    def _sources(self, scope, source_id, agent=""):
        sources = [name for name, source in sorted(scope.sources.items())
                   if source.allows(scope.policy_actor, scope.project)]
        if not unified(self.policy) and self.legacy.config_path is not None:
            sources.append("codex")
        if source_id:
            if source_id not in sources:
                raise _deny()
            return [source_id]
        if agent and agent != "codex":
            sources = [name for name in sources if name != "codex"
                       and scope.sources[name].adapter in ("codeg", agent)]
        return sources

    def _match_info(self, record, needle):
        if not needle:
            return {"in": "project"}
        title_norm = _normalize_query(record.title)
        if needle in title_norm:
            return {"in": "title", "mode": "substring"}
        for message in record.entries:
            if needle in _normalize_query(message.text):
                return {"in": "visible_message", "mode": "substring",
                        "message_id": self._message_id(record, message),
                        "snapshot_sha256": record.fingerprint}
        tokens = _query_tokens(needle)
        if len(tokens) < 2:
            return None
        if all(token in title_norm for token in tokens):
            return {"in": "title", "mode": "token_all"}
        remaining = {token for token in tokens if token not in title_norm}
        first_hit = None
        for message in record.entries:
            body_norm = _normalize_query(message.text)
            matched = {token for token in remaining if token in body_norm}
            if matched:
                if first_hit is None:
                    first_hit = message
                remaining -= matched
                if not remaining:
                    return {"in": "visible_message", "mode": "token_all",
                            "message_id": self._message_id(record, first_hit),
                            "snapshot_sha256": record.fingerprint}
        return None

    def _matching(self, summary, record, needle):
        info = self._match_info(record, needle)
        return {**summary, "match": info} if info is not None else None

    def _discover(self, scope, source_id, *, reverse_state=None):
        if source_id == "codex":
            config = self._codex_config(scope)
            return None, (Thread(value["id"]) for value in self.legacy._metadata(config, project_id=scope.project).values())
        source = self._source(scope, source_id)
        adapter = _adapter(source.adapter, self.policy.make_root(source_id, source), source.format)
        if unified(self.policy):
            roots = tuple(entry["root"] for entry in scope.worktrees[scope.project]["worktrees"]
                          if entry["state"] == "valid")
            excluded = tuple(entry["root"] for project, snapshot in scope.worktrees.items()
                             if project != scope.project for entry in snapshot["worktrees"]
                             if any(Path(entry["root"]).is_relative_to(Path(root)) for root in roots))
            if hasattr(adapter, "discover_project"):
                aliases = tuple(alias["old_root"] for alias in getattr(source, "path_aliases", ())
                                if alias["project_id"] == scope.project)
                explicit = tuple(native for native, project in source.threads.items() if project == scope.project)
                kwargs = {"explicit_ids": explicit, "excluded_roots": excluded, "denied_ids": source.denied}
                if scope.worktrees[scope.project]["mode"] == "directory":
                    import inspect
                    if "extra_roots_for_paths" in inspect.signature(adapter.discover_project).parameters:
                        def _resolve_extra(paths):
                            extra_roots, truncated = self.catalog.repositories.linked_worktree_roots_for_paths_detailed(
                                scope.project, paths, scope.worktrees
                            )
                            if truncated and reverse_state is not None:
                                reverse_state["truncated"] = True
                            return extra_roots
                        kwargs["extra_roots_for_paths"] = _resolve_extra
                return adapter, adapter.discover_project((*roots, *aliases), **kwargs)
            adapter.project_partition_complete = False
            return adapter, ()
        return adapter, adapter.discover()

    def _project_candidate(self, scope, source, thread):
        if thread.native_id in source.denied or set(thread.ancestors) & source.denied:
            return False
        assigned = source.threads.get(thread.native_id)
        if assigned is not None:
            return assigned == scope.project
        matched = False
        for context in thread.contexts:
            context, _ = self._mapped_context(scope, source, thread, context, set(thread.ancestors))
            if context not in scope.associations:
                scope.associations[context] = self.catalog.repositories.associate(context, scope.worktrees)
            result = scope.associations[context]
            if result["state"] in {"outside", "ambiguous"}:
                return False
            if result["state"] == "matched":
                if result["project_id"] != scope.project:
                    return False
                matched = True
        return matched

    def _search(self, scope, query, agent, source_id):
        needle = _normalize_query(query.strip()) if query else ""
        tokens = _query_tokens(needle) if needle else ()
        grouped, reports = {}, []
        scope.project_canonicals.clear()
        for name in self._sources(scope, source_id, agent):
            warnings = set()
            unverified_candidates = 0
            unsupported_types = set()
            codex_config = None
            codex_rows = None
            adapter = None
            try:
                ordered_candidates = []
                if name == "codex":
                    codex_config = self._codex_config(scope)
                    codex_config["_scan_only"] = True
                    codex_rows = yield from self.legacy._metadata_iter(codex_config, project_id=scope.project, query=query)
                    if codex_config.get("metadata_only_candidates") or codex_config.get("reverse_discovery_truncated"):
                        warnings.add("resource_exhausted")
                    for tid, row in codex_rows.items():
                        if not isinstance(tid, str) or not IDENTIFIER.fullmatch(tid):
                            continue
                        if not self._codex_project_eligible(scope, codex_config, row):
                            continue
                        raw_title = row.get("name") or row.get("title") or ""
                        priority = _candidate_title_priority(raw_title, needle, tokens)
                        updated_num = row.get("updated_at") if isinstance(row.get("updated_at"), (int, float)) else 0
                        ordered_candidates.append((priority, -updated_num, tid, Thread(tid)))
                    ordered_candidates.sort(key=lambda item: (item[0], item[1], item[2]))
                    ordered_candidates = [(item[0], item[3]) for item in ordered_candidates]
                else:
                    reverse_state = {"truncated": False}
                    adapter, raw_candidates = self._discover(scope, name, reverse_state=reverse_state)
                    source = self._source(scope, name)
                    if (not unified(self.policy) and source.inherit
                            and not getattr(adapter, "supports_inheritance", True)):
                        warnings.add("inheritance_unsupported")
                    eligible = []
                    for disc_idx, thread in enumerate(raw_candidates):
                        if disc_idx and disc_idx % 32 == 0:
                            yield {"phase": "scanning"}
                        if not isinstance(thread, Thread) or not isinstance(thread.native_id, str) or not IDENTIFIER.fullmatch(thread.native_id):
                            continue
                        if unified(self.policy):
                            if not self._project_candidate(scope, source, thread):
                                continue
                            if thread.native_link is not None:
                                provider, _ = thread.native_link
                                if provider not in source.links:
                                    warnings.add("coverage_unverified")
                                    unverified_candidates += 1
                                    continue
                        priority = _candidate_title_priority(thread.title, needle, tokens)
                        eligible.append((priority, thread))
                    if reverse_state["truncated"]:
                        warnings.add("resource_exhausted")
                    eligible.sort(key=lambda item: (item[1].updated_at or "", item[1].native_id), reverse=True)
                    eligible.sort(key=lambda item: item[0])
                    ordered_candidates = eligible

                # Two-phase search aligned across v1 and v2:
                # Phase 1 verifies metadata/title-matching candidates first under their own
                # decoupled budget (MAX_TITLE_SEARCH) so large projects never drop exact title
                # queries behind slow body scans or arbitrary v1 wall-clock cutoffs.
                # Phase 2 scans non-title candidates newest-first under a bounded body budget
                # and reports resource_exhausted / coverage_complete=False honestly if cut short.
                title_checked = 0
                body_checked = 0
                body_scan_bytes = 0
                body_started = None
                has_title_hit = False
                for priority, thread in ordered_candidates:
                    try:
                        if needle:
                            if priority < 3:
                                if title_checked >= MAX_TITLE_SEARCH:
                                    warnings.add("resource_exhausted")
                                    break
                            else:
                                if body_started is None:
                                    body_started = time.monotonic()
                                time_limit = (MAX_BODY_SCAN_SECONDS_WITH_TITLE_HITS
                                              if has_title_hit else MAX_BODY_SCAN_SECONDS)
                                if (body_checked >= MAX_SEARCH
                                        or body_scan_bytes >= MAX_BODY_SCAN_BYTES
                                        or (body_checked > 0 and time.monotonic() - body_started >= time_limit)):
                                    warnings.add("resource_exhausted")
                                    break
                        else:
                            if body_started is None:
                                body_started = time.monotonic()
                            if (body_checked >= MAX_SEARCH
                                    or body_scan_bytes >= MAX_BODY_SCAN_BYTES
                                    or (body_checked >= MAX_BROWSE_MIN_RESULTS
                                        and time.monotonic() - body_started >= MAX_BROWSE_SECONDS)):
                                warnings.add("resource_exhausted")
                                break
                        record = yield from self._load(
                            scope, name, thread.native_id, adapter=adapter, thread=thread,
                            codex_config=codex_config,
                            codex_row=codex_rows.get(thread.native_id) if codex_rows is not None else None,
                        )
                        if agent and record.thread.agent.casefold() != agent:
                            continue
                        if needle and priority < 3:
                            title_checked += 1
                        else:
                            body_checked += 1
                            body_scan_bytes += record.size
                        scope.project_canonicals.add(_digest(record.canonical))
                        if any(code not in INFORMATIONAL_WARNINGS for code in record.projection.warnings):
                            warnings.add("coverage_unverified")
                        match_info = self._match_info(record, needle)
                        if match_info is not None:
                            if match_info.get("in") == "title":
                                has_title_hit = True
                            found = {**self._summary(scope, record), "match": match_info}
                            voucher = (
                                name,
                                thread.native_id,
                                record.proof,
                                self._record_binding(record),
                                record.fingerprint,
                                len(record.entries),
                                tuple(record.projection.warnings),
                                record.thread.updated_at,
                            )
                            grouped.setdefault(record.canonical, []).append((found, voucher))
                    except AccessError as error:
                        if error.code not in DENIED:
                            warnings.add(error.code if error.code in ERROR_CODES else "coverage_unverified")
                            if unified(self.policy):
                                unverified_candidates += 1
                    yield {"phase": "candidate_scan"}
                if adapter is not None:
                    warnings.update(code for code in getattr(adapter, "warnings", ()) if code in ERROR_CODES)
                    for item in getattr(adapter, "unsupported_agent_types", ()):
                        if isinstance(item, str) and AGENT.fullmatch(item):
                            unsupported_types.add(item)
                    if unified(self.policy) and not getattr(adapter, "project_partition_complete", False):
                        warnings.add("association_unverified")
            except AccessError as error:
                warnings.add(error.code if error.code in ERROR_CODES else "coverage_unverified")
            report = {"source_id": name, "coverage_complete": not warnings, "warnings": sorted(warnings)}
            if unified(self.policy):
                report["state"] = coverage_status(warnings)
                if unverified_candidates:
                    report["unverified_project_candidates"] = unverified_candidates
                if unsupported_types:
                    report["unsupported_agent_types"] = sorted(unsupported_types)
            reports.append(report)
        rows = []
        for canonical, found in grouped.items():
            found.sort(key=lambda item: (
                not (bool(needle) and item[0]["match"].get("in") == "title"
                     and _normalize_query((item[0].get("title") or "").strip()) == needle),
                not (bool(needle) and item[0]["match"].get("in") == "title"
                     and item[0]["match"].get("mode") != "token_all"),
                item[0]["match"].get("mode") == "token_all",
                item[0]["source_id"] != canonical[0],
                item[0]["source_id"],
                item[0]["stable_thread_id"],
            ))
            summary, _ = found[0]
            unique = {}
            for row, voucher in found:
                unique.setdefault(row["source_id"], voucher)
            summary["matched_sources"] = sorted(unique)
            rows.append((summary, tuple(unique.values()), _digest(canonical),
                         summary["source_id"] == canonical[0]))
        rows.sort(key=lambda item: _search_rank_key(item[0], needle), reverse=True)
        return rows, reports

    def _browse_report(self, session):
        warnings = set(session.warnings)
        unsupported_types = set(session.unsupported_types)
        adapter = session.adapter
        if adapter is not None:
            warnings.update(code for code in getattr(adapter, "warnings", ()) if code in ERROR_CODES)
            for item in getattr(adapter, "unsupported_agent_types", ()):
                if isinstance(item, str) and AGENT.fullmatch(item):
                    unsupported_types.add(item)
            if unified(self.policy) and not getattr(adapter, "project_partition_complete", False):
                warnings.add("association_unverified")
        report = {"source_id": session.source_id, "coverage_complete": not warnings, "warnings": sorted(warnings)}
        if unified(self.policy):
            report["state"] = coverage_status(warnings)
            if session.unverified_candidates:
                report["unverified_project_candidates"] = session.unverified_candidates
            if unsupported_types:
                report["unsupported_agent_types"] = sorted(unsupported_types)
        return report

    def _start_browse(self, scope, name, agent):
        warnings = set()
        unverified_candidates = 0
        unsupported_types = set()
        adapter = None
        candidates = []
        codex_scope = ""
        try:
            if name == "codex":
                codex_config = self._codex_config(scope)
                codex_config["_scan_only"] = True
                codex_scope = codex_config["scope"]
                codex_rows = yield from self.legacy._metadata_iter(codex_config, project_id=scope.project, query="")
                if codex_config.get("metadata_only_candidates") or codex_config.get("reverse_discovery_truncated"):
                    warnings.add("resource_exhausted")
                instance = scope.sources["codex"].instance_id if unified(self.policy) else ""
                for tid, row in codex_rows.items():
                    if not isinstance(tid, str) or not IDENTIFIER.fullmatch(tid):
                        continue
                    if not self._codex_project_eligible(scope, codex_config, row):
                        continue
                    updated_iso = _time(utc(row.get("updated_at")))
                    stable_id = _digest((instance or "codex", tid))
                    candidates.append((updated_iso, stable_id, Thread(tid), row))
                candidates.sort(key=lambda item: (item[0], item[1]), reverse=True)
            else:
                reverse_state = {"truncated": False}
                adapter, raw_candidates = self._discover(scope, name, reverse_state=reverse_state)
                source = self._source(scope, name)
                if (not unified(self.policy) and source.inherit
                        and not getattr(adapter, "supports_inheritance", True)):
                    warnings.add("inheritance_unsupported")
                instance = source.instance_id if unified(self.policy) else ""
                for disc_idx, thread in enumerate(raw_candidates):
                    if disc_idx and disc_idx % 32 == 0:
                        yield {"phase": "scanning"}
                    if not isinstance(thread, Thread) or not isinstance(thread.native_id, str) or not IDENTIFIER.fullmatch(thread.native_id):
                        continue
                    if unified(self.policy):
                        if not self._project_candidate(scope, source, thread):
                            continue
                        if thread.native_link is not None:
                            provider, _ = thread.native_link
                            if provider not in source.links:
                                warnings.add("coverage_unverified")
                                unverified_candidates += 1
                                continue
                    updated_iso = _time(thread.updated_at)
                    stable_id = _digest((instance or name, thread.native_id))
                    candidates.append((updated_iso, stable_id, thread, None))
                if reverse_state["truncated"]:
                    warnings.add("resource_exhausted")
                candidates.sort(key=lambda item: (item[0], item[1]), reverse=True)
        except AccessError as error:
            warnings.add(error.code if error.code in ERROR_CODES else "coverage_unverified")
        return _BrowseSession(
            created=time.monotonic(),
            source_id=name,
            agent=agent,
            adapter=adapter,
            candidates=[(item[2], item[3]) for item in candidates],
            codex_scope=codex_scope,
            warnings=warnings,
            unverified_candidates=unverified_candidates,
            unsupported_types=unsupported_types,
        )

    def _advance_browse(self, session, scope, target_count, *, page_seconds=20.0, max_chunk_bytes=None):
        session.created = time.monotonic()
        codex_config = None
        if session.source_id == "codex":
            codex_config = self._codex_config(scope)
            codex_config["_scan_only"] = True
            if session.codex_scope and codex_config["scope"] != session.codex_scope:
                raise _restart()
        started = time.monotonic()
        start_count = len(session.rows)
        chunk_bytes = 0
        while len(session.rows) < target_count and session.next_index < len(session.candidates):
            if len(session.rows) > start_count and time.monotonic() - started >= page_seconds:
                break
            thread, codex_row = session.candidates[session.next_index]
            session.next_index += 1
            try:
                record = yield from self._load(
                    scope, session.source_id, thread.native_id, adapter=session.adapter, thread=thread,
                    codex_config=codex_config, codex_row=codex_row,
                )
                if session.agent and record.thread.agent.casefold() != session.agent:
                    yield {"phase": "candidate_scan"}
                    continue
                canonical_digest = _digest(record.canonical)
                if canonical_digest in session.seen_canonicals:
                    yield {"phase": "candidate_scan"}
                    continue
                if any(code not in INFORMATIONAL_WARNINGS for code in record.projection.warnings):
                    session.warnings.add("coverage_unverified")
                found = {**self._summary(scope, record), "match": {"in": "project"}, "matched_sources": [session.source_id]}
                voucher = (
                    session.source_id,
                    thread.native_id,
                    record.proof,
                    self._record_binding(record),
                    record.fingerprint,
                    len(record.entries),
                    tuple(record.projection.warnings),
                    record.thread.updated_at,
                )
                primary = found["source_id"] == record.canonical[0]
                if max_chunk_bytes is not None:
                    entry_bytes = len(_json({"summary": found, "canonical": canonical_digest,
                                             "primary": primary, "vouchers": (voucher,)}))
                    if len(session.rows) > start_count and chunk_bytes + entry_bytes > max_chunk_bytes:
                        session.next_index -= 1
                        break
                    chunk_bytes += entry_bytes
                session.seen_canonicals.add(canonical_digest)
                session.rows.append((found, (voucher,), canonical_digest, primary))
            except AccessError as error:
                if error.code not in DENIED:
                    session.warnings.add(error.code if error.code in ERROR_CODES else "coverage_unverified")
                    if unified(self.policy):
                        session.unverified_candidates += 1
            yield {"phase": "candidate_scan"}
        return self._browse_report(session)

    def _find(self, project_id, query, agent, source_id, cursor, limit, actor, policy_actor):
        integer(limit, "limit", 1, 20)
        if not isinstance(query, str) or len(query) > 200 or (agent and not AGENT.fullmatch(agent)) or (source_id and not SOURCE.fullmatch(source_id)):
            raise _error("Invalid history search parameters.", "invalid_arguments")
        scope = yield from self._configuration_iter(project_id, actor, policy_actor)
        params = [query, agent, source_id, limit]
        self._expire(self.find_cache)
        sources = self._sources(scope, source_id, agent.casefold())
        if not query.strip() and len(sources) == 1:
            if cursor:
                token = self._resume(cursor, "find", scope, params)
                cache_id, start = token["key"], token["offset"]
                session = self.find_cache.get(cache_id)
                if not isinstance(session, _BrowseSession):
                    raise _restart()
            else:
                session = yield from self._start_browse(scope, sources[0], agent.casefold())
                cache_id, start = secrets.token_hex(16), 0
            report = yield from self._advance_browse(session, scope, start + limit + 1)
            end = min(start + limit, len(session.rows))
            more = (end < len(session.rows)) or (session.next_index < len(session.candidates))
            if more:
                self._store(self.find_cache, MAX_FIND_CACHE, cache_id, session)
            page = session.rows[start:end]
            reports = [report]
            total_threads = len(session.rows)
        else:
            if cursor:
                token = self._resume(cursor, "find", scope, params)
                cache_id, start = token["key"], token["offset"]
                cached = self.find_cache.get(cache_id)
                if cached is None or isinstance(cached, _BrowseSession):
                    raise _restart()
                _, rows, reports, total_threads = cached
            else:
                rows, reports = yield from self._search(scope, query, agent.casefold(), source_id)
                total_threads = len(scope.project_canonicals)
                cache_id, start = secrets.token_hex(16), 0
            end = min(start + limit, len(rows))
            more = end < len(rows)
            if more:
                self._store(self.find_cache, MAX_FIND_CACHE, cache_id, (time.monotonic(), rows, reports, total_threads))
            page = rows[start:end]
        complete = all(report["coverage_complete"] for report in reports)
        available_sources = self._sources(scope, "", "")
        body = {"status": "ready" if reports else "no_enabled_sources", "projection_version": VERSION,
                "threads": [summary for summary, _, _, _ in page], "coverage": reports,
                "available_sources": available_sources,
                "coverage_complete": complete and bool(reports), "has_more": more,
                "next_cursor": self._token(scope, "find", key=cache_id, offset=end, parameters=params) if more else None}
        if query and not page and not start and total_threads:
            body["total_project_threads"] = total_threads
            body["browse_hint"] = (
                f"No thread matched query; retry with query='' to browse {total_threads} "
                "authorized thread(s) in this project."
            )
        return Prepared(body, scope.key,
                        ("find", project_id, tuple(voucher for _, vouchers, _, _ in page for voucher in vouchers)))

    def _scan_agent_source(self, project_id, query, agent, source_id, cursor, actor, policy_actor,
                           search_key="", browse_offset=0):
        if (cursor or not isinstance(query, str) or len(query) > 200
                or (agent and not AGENT.fullmatch(agent)) or not SOURCE.fullmatch(source_id)
                or type(browse_offset) is not int or browse_offset < 0 or browse_offset > 100_000):
            raise _error("Invalid source search parameters.", "invalid_arguments")
        scope = yield from self._configuration_iter(project_id, actor, policy_actor)
        if not query.strip() and isinstance(search_key, str) and search_key:
            self._expire(self.browse_cache)
            bkey = (scope.key, source_id, agent.casefold(), search_key)
            session = self.browse_cache.get(bkey)
            if session is None:
                session = yield from self._start_browse(scope, source_id, agent.casefold())
                self._store(self.browse_cache, MAX_FIND_CACHE, bkey, session)
            report = yield from self._advance_browse(
                session, scope, browse_offset + 64, page_seconds=12.0, max_chunk_bytes=512 * 1024,
            )
            results = []
            payload_bytes = 0
            for summary, vouchers, canonical, primary in session.rows[browse_offset:]:
                entry = {"summary": summary, "canonical": canonical, "primary": primary, "vouchers": vouchers}
                entry_bytes = len(_json(entry))
                if results and (len(results) >= 64 or payload_bytes + entry_bytes > 512 * 1024):
                    break
                payload_bytes += entry_bytes
                results.append(entry)
            next_offset = browse_offset + len(results)
            source_has_more = (next_offset < len(session.rows)) or (session.next_index < len(session.candidates))
            if not source_has_more:
                self.browse_cache.pop(bkey, None)
            payload = {
                "status": "ready",
                "rows": results,
                "coverage": report,
                "source_has_more": source_has_more,
                "next_browse_offset": next_offset if source_has_more else None,
            }
            return Prepared(payload, scope.key, ("find", project_id, ()))
        rows, reports = yield from self._search(scope, query, agent.casefold(), source_id)
        results = []
        payload_bytes = 0
        report = reports[0]
        for summary, vouchers, canonical, primary in rows:
            entry = {"summary": summary, "canonical": canonical, "primary": primary, "vouchers": vouchers}
            payload_bytes += len(_json(entry))
            if len(results) >= 256 or payload_bytes > 512 * 1024:
                report = {**report, "coverage_complete": False,
                          "warnings": sorted(set(report["warnings"]) | {"resource_exhausted"})}
                if unified(self.policy):
                    report["state"] = coverage_status(report["warnings"])
                break
            results.append(entry)
        payload = {"status": "ready", "rows": results, "coverage": report}
        if query and not results and scope.project_canonicals:
            payload["project_canonicals"] = sorted(scope.project_canonicals)[:256]
        return Prepared(payload, scope.key, ("find", project_id, ()))

    def _validate_agent_hits(self, project_id, source_id, vouchers, cursor, actor, policy_actor, search_key=""):
        if cursor or not SOURCE.fullmatch(source_id) or not isinstance(vouchers, str) or len(vouchers) > 64 * 1024:
            raise _error("Invalid source validation parameters.", "invalid_arguments")
        try:
            raw_evidence = json.loads(vouchers)
            if not isinstance(raw_evidence, list) or len(raw_evidence) > 20:
                raise ValueError()
            evidence = []
            for v in raw_evidence:
                if (not isinstance(v, list) or len(v) not in (3, 8) or v[0] != source_id
                        or not isinstance(v[1], str) or not IDENTIFIER.fullmatch(v[1])
                        or not isinstance(v[2], str) or not HEX.fullmatch(v[2])):
                    raise ValueError()
                if len(v) == 8:
                    if (not isinstance(v[3], str) or not HEX.fullmatch(v[3])
                            or not isinstance(v[4], str) or not HEX.fullmatch(v[4])
                            or type(v[5]) is not int or v[5] < 0 or v[5] > MAX_MESSAGES
                            or not isinstance(v[6], list) or len(v[6]) > 64
                            or any(not isinstance(w, str) or not WARNING.fullmatch(w) for w in v[6])
                            or not isinstance(v[7], str) or len(v[7]) > 64):
                        raise ValueError()
                    evidence.append((v[0], v[1], v[2], v[3], v[4], v[5], tuple(v[6]), v[7]))
                else:
                    evidence.append((v[0], v[1], v[2]))
        except (ValueError, TypeError):
            raise _error("Invalid source validation parameters.", "invalid_arguments") from None
        scope = yield from self._configuration_iter(project_id, actor, policy_actor)
        yield {"phase": "authorization_check"}
        return Prepared({"status": "ready"}, scope.key, ("find", project_id, tuple(evidence)))

    @staticmethod
    def _expire(cache):
        for key, record in tuple(cache.items()):
            created = record.created if isinstance(record, _BrowseSession) else record[0]
            if time.monotonic() - created > TTL:
                cache.pop(key)

    @staticmethod
    def _store(cache, capacity, cache_id, value):
        cache.pop(cache_id, None)
        while len(cache) >= capacity:
            cache.pop(next(iter(cache)))
        cache[cache_id] = value

    @staticmethod
    def _message_id(record, message):
        canonical = record.canonical[-2:]
        return "m-" + _digest((canonical, message.position))[:32]

    def _selected(self, record, view, turn_id):
        if view == "all":
            return record.entries
        latest = record.projection.latest_turn_id
        ambiguous = set(record.projection.ambiguous_turn_ids)
        if latest:
            chosen = turn_id if view == "turn" else latest
            if not chosen or chosen in ambiguous:
                raise _error("The source has no reliable turn boundaries; use view=all.", "turn_unavailable")
            selected = tuple(message for message in record.entries if message.turn_id == chosen)
            if not selected:
                raise _error("The selected thread has no matching turn.", "turn_unavailable")
            return selected
        known = [message.turn_id for message in record.entries]
        if not known or any(not value for value in known):
            raise _error("The source has no reliable turn boundaries; use view=all.", "turn_unavailable")
        chosen = turn_id if view == "turn" else known[-1]
        if chosen not in known:
            raise _error("The selected thread has no matching turn.", "turn_unavailable")
        return tuple(message for message in record.entries if message.turn_id == chosen)

    @staticmethod
    def _message_fingerprint(entries):
        return _digest([(m.position, m.role, m.text, m.timestamp, m.turn_id) for m in entries])

    def _append_compatible_ref(self, ref, current):
        if (ref.get("binding") != self._record_binding(current)
                or ref.get("rev") == _digest(current.projection.revision)):
            return False
        prev_count = ref.get("cnt")
        if type(prev_count) is not int or prev_count < 0 or len(current.entries) < prev_count:
            return False
        if self._message_fingerprint(current.entries[:prev_count]) != ref.get("fp"):
            return False
        prev_warn = set(ref.get("warn") or ())
        cur_warn = set(current.projection.warnings)
        if not cur_warn <= prev_warn or not (prev_warn - cur_warn) <= {"thread_in_progress"}:
            return False
        prev_upd = ref.get("upd") or ""
        if prev_upd and current.thread.updated_at and current.thread.updated_at < prev_upd:
            return False
        return True

    def _same_snapshot(self, scope, frozen, current):
        if (frozen.canonical != current.canonical or frozen.contexts != current.contexts
                or frozen.identity != current.projection.identity):
            raise _restart()
        if frozen.revision == current.projection.revision and frozen.fingerprint == current.fingerprint:
            if unified(self.policy) and (
                    frozen.display_metadata != current.display_metadata
                    or frozen.updated_at != current.thread.updated_at):
                raise _restart()
            return False
        # Verify strict monotonic prefix preservation across all already-frozen messages.
        if (len(current.entries) < frozen.count
                or self._message_fingerprint(current.entries[:frozen.count]) != frozen.fingerprint):
            raise _restart()
        if unified(self.policy):
            if frozen.display_metadata[:4] != current.display_metadata[:4]:
                raise _restart()
            prev_warn = set(frozen.display_metadata[4])
            cur_warn = set(current.display_metadata[4])
            if not cur_warn <= prev_warn or not (prev_warn - cur_warn) <= {"thread_in_progress"}:
                raise _restart()
            if frozen.updated_at and current.thread.updated_at and current.thread.updated_at < frozen.updated_at:
                raise _restart()
        prefix = frozen.prefix
        if prefix is not None:
            if unified(self.policy):
                appended = current.projection.prefix
                if appended is None or appended[0] != prefix[0] or appended[1] <= prefix[1]:
                    raise _restart()
            source_id = frozen.canonical[0]
            if source_id == "codex":
                raise _restart()
            source = self._source(scope, source_id)
            root = self.policy.make_root(source_id, source)
            name, remaining, previous = prefix
            state = hashlib.sha256()
            with root.open(name) as stream:
                while remaining:
                    chunk = stream.read(min(remaining, 256 * 1024))
                    if not chunk:
                        raise _restart()
                    state.update(chunk)
                    remaining -= len(chunk)
            if not hmac.compare_digest(state.hexdigest(), previous):
                raise _restart()
            return len(current.entries) > frozen.count
        # Native DB (Antigravity) and Codex append-safe continuation: identity, contexts,
        # immutable metadata, and exact byte-for-byte prefix of every prior message matched.
        if unified(self.policy) and (frozen.canonical[0] == "codex" or current.backend == "antigravity"):
            return len(current.entries) > frozen.count
        raise _restart()

    def _page(self, record, chosen, position, offset, limit, max_chars):
        page, used = [], 0
        remaining = max_chars
        while position < len(chosen) and len(page) < limit and remaining > 0:
            message = chosen[position]
            count = min(remaining, len(message.text) - offset)
            result = {"message_id": self._message_id(record, message), "role": message.role,
                      "timestamp": message.timestamp or None, "turn_id": message.turn_id or None,
                      "source_position": message.position, "part_offset": offset,
                      "total_characters": len(message.text)}
            while count:
                end = offset + count
                item = {**result, "text": message.text[offset:end], "has_more_text": end < len(message.text)}
                encoded = len(_json(item))
                if used + encoded <= MAX_PAGE_BYTES:
                    break
                count //= 2
            if not count:
                break
            page.append(item)
            used += encoded
            remaining -= count
            if end < len(message.text):
                offset = end
                break
            position, offset = position + 1, 0
        return page, position, offset

    def _read(self, thread_ref, view, turn_id, cursor, limit, max_chars, actor, policy_actor):
        integer(limit, "limit", 1, 50)
        integer(max_chars, "max_chars", 100, 40_000)
        if view not in {"all", "latest_turn", "turn"} or bool(turn_id) != (view == "turn") or (turn_id and not LOCATOR.fullmatch(turn_id)):
            raise _error("Invalid history turn selection.", "invalid_arguments")
        ref = self._verify(thread_ref, "thread")
        if ref["actor"] != actor:
            raise _deny()
        project_id = ref["project"]
        scope = yield from self._configuration_iter(project_id, actor, policy_actor)
        if ref["scope"] != scope.key:
            raise _restart()
        source_id, native_id = ref["source"], ref["native"]
        params = [_digest(thread_ref), view, turn_id, limit, max_chars]
        self._expire(self.read_cache)
        if cursor:
            token = self._resume(cursor, "read", scope, params)
            cache_id, position, offset = token["key"], token["position"], token["offset"]
            cached = self.read_cache.get(cache_id)
            if cached is None:
                raise _restart()
            _, frozen = cached
        else:
            frozen = yield from self._load(scope, source_id, native_id)
            cache_id, position, offset = secrets.token_hex(16), 0, 0
        if unified(self.policy) and ref.get("snapshot") != frozen.proof:
            if not self._append_compatible_ref(ref, frozen):
                raise _restart()
        chosen = self._selected(frozen, view, turn_id)
        page, position, offset = self._page(frozen, chosen, position, offset, limit, max_chars)
        more = position < len(chosen)
        if more:
            self.read_cache.pop(cache_id, None)
            while self.read_cache and sum(item.size for _, item in self.read_cache.values()) + frozen.size > MAX_READ_BYTES:
                self.read_cache.pop(next(iter(self.read_cache)))
            self._store(self.read_cache, MAX_READ_CACHE, cache_id, (time.monotonic(), frozen))
        return Prepared({"status": "ready", "projection_version": VERSION, "thread": self._summary(scope, frozen),
                         "entries": page,
                         "coverage_complete": not any(w not in INFORMATIONAL_WARNINGS for w in frozen.projection.warnings),
                         "warnings": list(frozen.projection.warnings), "snapshot_sha256": frozen.fingerprint,
                         "source_revision": _digest((frozen.canonical, frozen.projection.revision)),
                         "has_more": more, "next_cursor": self._token(scope, "read", key=cache_id, position=position,
                                                                   offset=offset, parameters=params) if more else None},
                        scope.key, ("read", project_id, SnapshotProof.from_record(frozen)),
                        requires_all_projects_topology=frozen.uses_cross_project_continuity)

    def operation_iter(self, operation, arguments):
        if operation == "find_agent_threads":
            return (yield from self._find(**arguments))
        if operation == "read_agent_thread":
            return (yield from self._read(**arguments))
        if operation == "scan_agent_source":
            return (yield from self._scan_agent_source(**arguments))
        if operation == "validate_agent_hits":
            return (yield from self._validate_agent_hits(**arguments))
        raise _error("Unknown history operation.", "invalid_arguments")

    def _append_compatible_find(self, guard, current):
        """Verify strict monotonic append preservation during find revalidation.

        Requires identical canonical/context/identity/display binding (including title),
        non-shrinking message count, exact byte-for-byte prefix fingerprint over all
        previously visible messages, non-degrading warnings, and monotonic updated_at.
        """
        binding, fp, prev_count, prev_warn, prev_upd = guard
        if self._record_binding(current) != binding:
            return False
        if type(prev_count) is not int or prev_count < 0 or len(current.entries) < prev_count:
            return False
        if self._message_fingerprint(current.entries[:prev_count]) != fp:
            return False
        prev_warn_set = set(prev_warn or ())
        cur_warn_set = set(current.projection.warnings)
        if not cur_warn_set <= prev_warn_set or not (prev_warn_set - cur_warn_set) <= {"thread_in_progress"}:
            return False
        if prev_upd and current.thread.updated_at and current.thread.updated_at < prev_upd:
            return False
        return True

    def revalidate_result_iter(self, operation, arguments, result):
        if not isinstance(result, Prepared):
            raise _restart()
        kind, project_id, evidence = result.vouchers
        scope = yield from self._configuration_iter(project_id, arguments["actor"], arguments["policy_actor"])
        if scope.key != result.scope:
            raise _restart()
        codex_config = None
        codex_validated_rows = []
        uses_continuity = bool(getattr(result, "_requires_all_projects_topology", False))
        if kind == "find":
            for item in evidence:
                source, thread, proof = item[0], item[1], item[2]
                guard = item[3:] if len(item) == 8 else None
                if source == "codex":
                    if codex_config is None:
                        codex_config = self._codex_config(scope)
                        codex_config["_scan_only"] = True
                    codex_row = self.legacy._metadata(codex_config, thread_id=thread).get(thread)
                    current = yield from self._load(
                        scope, source, thread, codex_config=codex_config, codex_row=codex_row
                    )
                    codex_validated_rows.append((thread, codex_row))
                else:
                    current = yield from self._load(scope, source, thread)
                if current.uses_cross_project_continuity:
                    uses_continuity = True
                if current.proof != proof:
                    if (guard is None
                            or current.canonical[0] not in {"codex", "antigravity"}
                            or not self._append_compatible_find(guard, current)):
                        raise _restart()
                yield {"phase": "authorization_check"}
        else:
            current = yield from self._load(scope, evidence.source_id, evidence.native_id)
            if current.uses_cross_project_continuity:
                uses_continuity = True
            if self._same_snapshot(scope, evidence, current):
                result["appended_since_snapshot"] = True
        result._requires_all_projects_topology = uses_continuity
        final_scope = None
        if kind != "find" or evidence:
            final_scope = yield from self._configuration_iter(project_id, arguments["actor"], arguments["policy_actor"])
            if final_scope.key != scope.key:
                raise _restart()
            if uses_continuity:
                before_all = {pid: data["fingerprint"] for pid, data in scope.worktrees.items()}
                after_all = {pid: data["fingerprint"] for pid, data in final_scope.worktrees.items()}
                if after_all != before_all:
                    raise _restart()
        if codex_config is not None:
            # Re-verify Codex scope, live SQLite metadata, and live file identity once
            # after the batch, reusing final_scope's fresh workspace discovery.
            fresh_codex = self._codex_config(final_scope or scope)
            if fresh_codex["scope"] != codex_config["scope"]:
                raise _restart()
            for tid, old_row in codex_validated_rows:
                latest = self.legacy._metadata(fresh_codex, thread_id=tid).get(tid)
                if not latest or not old_row or any(latest[k] != old_row[k] for k in ("cwd", "rollout_path")):
                    raise _restart()
                verified_entry = self.legacy._verified.get(tid)
                if verified_entry is not None:
                    with self.legacy._open_rollout(fresh_codex, latest) as fd:
                        import os as _os
                        st = _os.fstat(fd)
                        if (st.st_dev != verified_entry["stamp"][0]
                                or st.st_ino != verified_entry["stamp"][1]
                                or st.st_size < verified_entry["stamp"][2]
                                or (st.st_size == verified_entry["stamp"][2]
                                    and st.st_mtime_ns != verified_entry["stamp"][3])):
                            raise _error("Source changed during final checks; retry when stable.", "waiting_source_stable")
        # Only vouchers in this page were reloaded in this fresh scope. Internal
        # scans, dropped matches and other pages contribute no delivery conditions.
        result.delivery_aliases = sorted(scope.delivery_aliases)
        return result


def build_core(spec):
    if unified(spec["agent_policy"]):
        catalog = Catalog.from_policy(spec["agent_policy"])
    elif spec["catalog_path"]:
        catalog = Catalog.from_config(spec["catalog_path"])
    else:
        catalog = Catalog([Project(**{**data, "root": Path(data["root"])}) for data in spec["projects"]])
    policy = spec["agent_policy"]
    # A supervised restart may follow a kill during an incomplete SQLite copy.
    clear_snapshot_copies(policy.scratch, policy.scratch_identity)
    legacy = HistoryAccess(spec["config_path"], catalog=catalog, unified_policy=policy) if unified(policy) else HistoryAccess(spec["config_path"], catalog=catalog)
    return AgentHistoryCore(policy, catalog, legacy, spec["agent_key"])
