"""Pure public-text secret, internal-tag, and local-path redaction rules.

Zero internal peters_mcp imports so redaction updates remain isolated from
non-history domains and core history dispatch.
"""

import re

INTERNAL_TAGS = (
    "environment_context", "user_instructions", "INSTRUCTIONS", "recommended_plugins",
    "skills_instructions", "permissions_instructions", "app-context", "system", "developer",
    "system-reminder", "developer_instructions",
)
PRIVATE_DUMP = re.compile(r'(?i)["\'](?:base_instructions|developer_instructions|system_prompt|'
                          r'encrypted_content|raw_content|summary_text)["\']\s*:|'
                          r'["\']role["\']\s*:\s*["\'](?:system|developer)["\']')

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


def sanitize(text, *, tool=False):
    """Best-effort known-secret removal; this is explicitly NOT universal DLP."""
    if not isinstance(text, str):
        return "", 0
    redactions = 0
    if tool and PRIVATE_DUMP.search(text):
        return "[OMITTED: output contains internal instruction/reasoning fields]", 1
    for tag in INTERNAL_TAGS:
        # Find an opener once, then its first closer. Unlike a .*? expression,
        # repeated unmatched openers never rescan the remaining suffix.
        opener = re.compile(r"<" + re.escape(tag) + r"(?=\s|>)", re.I)
        closer = re.compile(r"</" + re.escape(tag) + r">", re.I)
        parts, position = [], 0
        while True:
            opening = opener.search(text, position)
            if opening is None:
                break
            end = text.find(">", opening.end())
            if end < 0:
                break  # An incomplete opening token was never a valid wrapper.
            closing = closer.search(text, end + 1)
            parts.extend((text[position:opening.start()], "[OMITTED: internal context]"))
            redactions += 1
            position = closing.end() if closing is not None else len(text)
            if closing is None:
                break
        if parts:
            parts.append(text[position:])
            text = "".join(parts)
    patterns = (
        (r"-----BEGIN (?:[A-Z ]*PRIVATE KEY)-----[\s\S]*?-----END (?:[A-Z ]*PRIVATE KEY)-----", "[REDACTED PRIVATE KEY]"),
        (r"\b(?:sk-[A-Za-z0-9_-]{12,}|gh[pousr]_[A-Za-z0-9]{10,}|github_pat_[A-Za-z0-9_]{15,}|AKIA[A-Z0-9]{16})\b", "[REDACTED CREDENTIAL]"),
        (r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b", "[REDACTED JWT]"),
        (r"(?im)(\b(?:proxy-authorization|authorization|cookie|set-cookie)\s*:\s*)([^\r\n]+)", r"\1[REDACTED HEADER]"),
        (r"(?i)\b(?:Bearer|Basic)\s+[A-Za-z0-9._~+/=-]+", "[REDACTED AUTHORIZATION]"),
        (r'''(?im)(["']?\b(?:[A-Z][A-Z0-9_]*_)?(?:API_KEY|SECRET_ACCESS_KEY|ACCESS_TOKEN|REFRESH_TOKEN|CLIENT_SECRET|PASSWORD|PASSPHRASE|AUTH_TOKEN|TOKEN|SECRET)["']?\s*[:=]\s*)("[^"\n]*"|'[^'\n]*'|[^\s,;}]+)''', r"\1[REDACTED]"),
        (r'''(?im)(["']?\b(?:api[_-]?key|access[_-]?token|refresh[_-]?token|client[_-]?secret|password|passwd|authorization|cookie|token|secret)["']?\s*[:=]\s*)("[^"\n]*"|'[^'\n]*'|[^\s,;}]+)''', r"\1[REDACTED]"),
        (r"(?i)(--(?:api-key|token|password|secret|cookie|authorization)\s+)(\S+)", r"\1[REDACTED]"),
        (r"(?i)(https?://)[^\s/@:]+:[^\s/@]+@", r"\1[REDACTED]@"),
    )
    for pattern, replacement in patterns:
        text, count = re.subn(pattern, replacement, text)
        redactions += count
    text = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", "", text)
    return text, redactions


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
