// Fixed, local security pattern checks adapted from public DeepSec matchers.
// Only metadata leaves the subprocess; matched source text is never emitted.
if (!inputs.workflow_inputs.security && !inputs.workflow_inputs.source) return { enabled: false };
const result = await tools.bash({ timeout_secs: 75, command: `python3 -I - <<'PY'
import collections, hashlib, json, pathlib, re, subprocess

root = pathlib.Path.cwd()
paths = [p for p in subprocess.check_output(["git", "ls-files", "-z"]).decode().split(chr(0)) if p]
paths = sorted(set(paths))
if not paths:
    raise SystemExit("No tracked files")

EXTENSIONS = {"rs", "py", "sh", "ts", "tsx", "js", "mjs", "yml", "yaml"}
TEST_PATH = re.compile(
    r"(^|/)(?:tests?|fixtures?|examples?|__tests__)(/|$)"
    r"|(?:^|/)(?:tests?|.*_tests?|test_[^/]*)\\.(?:rs|py|ts|tsx|js|mjs|sh)$"
    r"|\\.(?:test|spec)\\.",
    re.I,
)

RULE_META = {
    "hardcoded-secret": ("secrets", "high"),
    "secret-in-log": ("secrets", "medium"),
    "weak-crypto": ("crypto", "high"),
    "non-constant-time-compare": ("crypto", "medium"),
    "sql-format": ("injection", "high"),
    "shell-exec": ("injection", "high"),
    "code-eval": ("injection", "high"),
    "unsafe-deserialization": ("injection", "high"),
    "tls-verify-disabled": ("transport", "high"),
    "insecure-permissions": ("permissions", "high"),
    "gh-workflow-risk": ("supply-chain", "high"),
    "unpinned-action": ("supply-chain", "low"),
    "unverified-download": ("supply-chain", "medium"),
}


def digest(text):
    return hashlib.sha256(text.encode()).hexdigest()[:24]


def is_test_path(path):
    return bool(TEST_PATH.search(path))


def rust_code_lines(lines):
    """Blank strings, chars and comments while preserving braces and newlines."""
    out = []
    state = "code"
    comment_depth = 0
    for line in lines:
        buf = []
        i = 0
        n = len(line)
        while i < n:
            c = line[i]
            nxt = line[i + 1] if i + 1 < n else ""
            if state == "code":
                if c == "/" and nxt == "/":
                    buf.append("  ")
                    break
                if c == "/" and nxt == "*":
                    state = "block"
                    comment_depth = 1
                    buf.append("  ")
                    i += 2
                    continue
                if c == '"':
                    state = "str"
                    buf.append(" ")
                    i += 1
                    continue
                if c == "'":
                    if i + 2 < n and (line[i + 2] == "'" or (line[i + 1] == "\\\\" and i + 3 < n and line[i + 3] == "'")):
                        state = "char"
                        buf.append(" ")
                        i += 1
                        continue
                    buf.append(c)
                    i += 1
                    continue
                if c == "r" and nxt in ('"', "#"):
                    j = i + 1
                    hashes = 0
                    while j < n and line[j] == "#":
                        hashes += 1
                        j += 1
                    if j < n and line[j] == '"':
                        state = ("raw", hashes)
                        buf.append(" " * (j - i + 1))
                        i = j + 1
                        continue
                buf.append(c)
                i += 1
            elif state == "block":
                if c == "/" and nxt == "*":
                    comment_depth += 1
                    buf.append("  ")
                    i += 2
                    continue
                if c == "*" and nxt == "/":
                    comment_depth -= 1
                    i += 2
                    if comment_depth == 0:
                        state = "code"
                    else:
                        buf.append("  ")
                    continue
                buf.append(" ")
                i += 1
            elif state == "str":
                if c == "\\\\":
                    buf.append("  ")
                    i += 2
                    continue
                if c == '"':
                    state = "code"
                buf.append(" ")
                i += 1
            elif state == "char":
                if c == "\\\\":
                    buf.append("  ")
                    i += 2
                    continue
                if c == "'":
                    state = "code"
                buf.append(" ")
                i += 1
            elif isinstance(state, tuple) and state[0] == "raw":
                hashes = state[1]
                if c == '"' and line[i + 1:i + 1 + hashes] == "#" * hashes:
                    buf.append(" " * (1 + hashes))
                    i += 1 + hashes
                    state = "code"
                    continue
                buf.append(" ")
                i += 1
        out.append("".join(buf))
    return out


def mask_rust_tests(lines):
    """Return line indices inside inline #[cfg(test)] items."""
    code = rust_code_lines(lines)
    masked = set()
    i = 0
    while i < len(code):
        if re.search(r"#\\s*\\[\\s*cfg\\s*\\(\\s*test\\s*\\)\\s*\\]", code[i]):
            start = i
            opened = False
            depth = 0
            end = None
            pos = code[i].find("]")

            def scan_segment(segment):
                nonlocal opened, depth
                for ch in segment:
                    if not opened:
                        if ch == ";":
                            return "semi"
                        if ch == "{":
                            opened = True
                            depth = 1
                    else:
                        if ch == "{":
                            depth += 1
                        elif ch == "}":
                            depth -= 1
                            if depth == 0:
                                return "done"
                return None

            result = scan_segment(code[i][pos + 1:] if pos >= 0 else code[i])
            if result == "semi":
                end = i
            while end is None and result is None:
                i += 1
                if i >= len(code):
                    end = len(code) - 1
                    break
                result = scan_segment(code[i])
                if result in ("semi", "done"):
                    end = i
            if end is None:
                end = len(code) - 1
            masked.update(range(start, end + 1))
            i = end
        i += 1
    return masked


SECRET_PATTERNS = [
    r"AKIA[0-9A-Z]{16}",
    r"gh[pousr]_[A-Za-z0-9]{20,}",
    r"github_pat_[A-Za-z0-9_]{20,}",
    r"sk_live_[A-Za-z0-9]{16,}",
    r"sk-ant-api\\d\\d-[A-Za-z0-9_-]{20,}",
    r"AIza[0-9A-Za-z_-]{35}",
    r"xox[baprs]-[A-Za-z0-9-]{10,}",
    r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP |ENCRYPTED )?PRIVATE KEY-----",
    r"Bearer\\s+[A-Za-z0-9._-]{20,}",
]
SECRET_PREFIXES = [
    "sk-ant-api03-abcdefghijklmnopqrstuvwxyz",
    "AKIAIOSFODNN7EXAMPLE",
]
CREDENTIAL_ASSIGN = re.compile(
    r"(?i)\\b(?:password|passwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token)\\b\\s*[:=]\\s*[\\"']([^\\"']{8,})[\\"']"
)
PLACEHOLDER_VALUE = re.compile(
    r"^(?:<|\\$|\\{|example|fixture|placeholder|changeme|xxx|\\*+|\\.\\.\\.)"
    r"|\\{[a-z_]+\\}|abcdefghijklmnopqrstuvwxyz",
    re.I,
)
SECRET_CONTEXT = re.compile(
    r"(?i)\\b(?:token|secret|password|passwd|api_key|authorization|credential|private_key|access_token|refresh_token)\\b"
)
SAFE_SECRET_WORDS = re.compile(
    r"(?i)(?:dropped|redacted|count|turns|field|name|id|path|env|mode|enabled|present|line|list|help|prompt|regex|label|kind|header|prefix|suffix|length|size|bytes|digest|hash)"
)
LOGGER_MACRO = re.compile(
    r"\\b(?:println|eprintln|print|dbg|tracing::(?:trace|debug|info|warn|error)|log::(?:trace|debug|info|warn|error))!\\s*\\("
)
JS_LOG = re.compile(r"\\bconsole\\.(?:log|error|warn|info)\\s*\\(|\\blogger\\.\\w+\\s*\\(")
PY_LOG = re.compile(r"\\b(?:print|log(?:ger)?\\.\\w+)\\s*\\(")
SQL_RAW_CALL = re.compile(
    r"\\b(?:sqlx::query(?:_as|_scalar)?|sql_query|conn\\.(?:execute|prepare)|\\.query_row)\\s*\\(\\s*&?(?:format!|String::from\\s*\\(\\s*format!)"
)
PY_SQL = re.compile(
    r"\\b(?:execute|executemany|query)\\s*\\(\\s*f[\\"']|\\b(?:execute|executemany|query)\\s*\\([^)]*(?:%\\s*\\(|\\.format\\()"
)
JS_SQL = re.compile(r"\`[^\`]*\\b(?:SELECT\\b[^\`]*\\bFROM\\b|INSERT\\s+INTO\\b|UPDATE\\s+\\w+\\s+SET\\b|DELETE\\s+FROM\\b)[^\`]*\\$\\{")
SHELL_SPAWN = re.compile(r'Command::new\\s*\\(\\s*(?:/bin/sh|/bin/bash|"sh"|"bash")\\s*\\)')
SHELL_SPAWN = re.compile(r'Command::new\\s*\\(\\s*(?:"/bin/sh"|"/bin/bash"|"sh"|"bash")\\s*\\)')
PY_SHELL = re.compile(
    r"\\b(?:subprocess\\.(?:run|call|check_output|check_call|Popen)|os\\.system|os\\.popen)\\s*\\([^)]*shell\\s*=\\s*True|\\bos\\.system\\s*\\("
)
JS_SHELL = re.compile(r"\\b(?:execSync|exec)\\s*\\(|child_process")
PY_EVAL = re.compile(r"\\b(?:eval|exec)\\s*\\(")
JS_EVAL = re.compile(r"\\b(?:eval|new Function)\\s*\\(")
PY_DESERIALIZE = re.compile(r"\\bpickle\\.loads?\\s*\\(|\\byaml\\.load\\s*\\((?![^\\n]*Loader)")
TLS_DISABLED = re.compile(
    r"danger_accept_invalid_(?:certs|hostnames)\\s*\\(\\s*true\\s*\\)|verify\\s*=\\s*False\\b"
    r"|rejectUnauthorized\\s*:\\s*false|NODE_TLS_REJECT_UNAUTHORIZED\\s*[=:]\\s*[\\"']?0|InsecureSkipVerify\\s*:\\s*true"
)
RUST_MODE = re.compile(r"from_mode\\(\\s*0o([0-7]{3,4})\\s*\\)")
SHELL_MODE = re.compile(
    r"\\bchmod\\s+(?:-R\\s+)?(?:0?[0-7]*[2367][0-7]{2}|a\\+w|o\\+w)\\b|\\bos\\.chmod\\([^)]*0o[0-7]*[2367][0-7]{2}"
)
WEAK_RUST = re.compile(r"\\b(?:Md5|Sha1)::(?:new|digest|default)\\b|\\b(?:md5|sha1)::(?:compute|Context)\\b")
WEAK_RUST_RANDOM = re.compile(
    r"(?i)(?:\\blet\\s+(?:mut\\s+)?\\w*(?:token|secret|nonce|salt|password|csrf|session)\\w*\\s*=.*thread_rng\\s*\\(|thread_rng\\s*\\([^)]*\\).*\\w*(?:token|secret|nonce|salt|password|csrf|session))"
)
WEAK_COMPARE = re.compile(
    r"(?i)(?:\\b(?:hmac|signature|auth_tag|expected_tag|mac)\\w*\\s*(?:==|!=)|(?:==|!=)\\s*\\w*(?:hmac|signature|auth_tag|expected_tag|mac)\\b)"
)
WEAK_PY = re.compile(r"\\bhashlib\\.(?:md5|sha1)\\s*\\(|\\bhashlib\\.new\\(\\s*[\\"'](?:md5|sha1)[\\"']")
WEAK_JS = re.compile(r"createHash\\s*\\(\\s*[\\"'](?:md5|sha1)[\\"']")


def strip_rust_strings_for_log(text):
    placeholders = " ".join(re.findall(r"\\{([A-Za-z_][A-Za-z0-9_.]*)[^}]*\\}", text))
    outside = re.sub(r'"(?:\\\\.|[^"\\\\])*"', " ", text)
    return outside + " " + placeholders


def has_secret_identifier(sample):
    for match in SECRET_CONTEXT.finditer(sample):
        token = match.group(0).lower()
        after = sample[match.end():match.end() + 16].lower()
        before = sample[max(0, match.start() - 16):match.start()].lower()
        if SAFE_SECRET_WORDS.search(token + after[:12]) or SAFE_SECRET_WORDS.search(before[-12:] + token):
            continue
        return True
    return False


def format_call_region(lines, start_idx, start_col):
    """Collect a Rust format!(...) call up to its balanced closing parenthesis."""
    chunks = []
    depth = 0
    seen_open = False
    for idx in range(start_idx, min(len(lines), start_idx + 12)):
        line = lines[idx]
        if idx == start_idx:
            line = line[start_col:]
        chunks.append(line)
        state = "code"
        i = 0
        while i < len(line):
            c = line[i]
            nxt = line[i + 1] if i + 1 < len(line) else ""
            if state == "code":
                if c == "/" and nxt == "/":
                    break
                if c == '"':
                    state = "str"
                elif c == "'":
                    if i + 2 < len(line) and (line[i + 2] == "'" or (line[i + 1] == "\\\\" and i + 3 < len(line) and line[i + 3] == "'")):
                        state = "char"
                elif c == "(":
                    seen_open = True
                    depth += 1
                elif c == ")" and seen_open:
                    depth -= 1
                    if depth == 0:
                        return "".join(chunks)
            elif state == "str":
                if c == "\\\\":
                    i += 2
                    continue
                if c == '"':
                    state = "code"
            elif state == "char":
                if c == "\\\\":
                    i += 2
                    continue
                if c == "'":
                    state = "code"
            i += 1
        chunks.append("\\n")
    return "".join(chunks)


def scan_file(path, lines):
    results = []
    seen = collections.Counter()
    ext = path.rsplit(".", 1)[-1] if "." in path else ""
    rust_test = mask_rust_tests(lines) if ext == "rs" else set()

    def emit(rule, lineno, target):
        key = (rule, digest(target.strip()))
        seen[key] += 1
        results.append([path, lineno, rule, key[1], seen[key]])

    for idx, raw in enumerate(lines):
        if idx in rust_test:
            continue
        line = raw.rstrip("\\n")
        text = line.strip()
        if not text:
            continue
        emitted = set()

        def add(rule, target=None):
            if rule not in emitted:
                emitted.add(rule)
                emit(rule, idx + 1, text if target is None else target)

        is_comment = text.startswith(("//", "/*", "* ", "#")) and not text.startswith(("#[", "#!", "#include"))

        secret_hit = False
        for pattern in SECRET_PATTERNS:
            if re.search(pattern, text) and not any(p in text for p in SECRET_PREFIXES):
                add("hardcoded-secret")
                secret_hit = True
                break
        if not secret_hit:
            match = CREDENTIAL_ASSIGN.search(text)
            if match and not PLACEHOLDER_VALUE.search(match.group(1)):
                add("hardcoded-secret")

        if not is_comment:
            if ext == "rs" and LOGGER_MACRO.search(text):
                if has_secret_identifier(strip_rust_strings_for_log(text)):
                    add("secret-in-log")
            elif ext == "py" and PY_LOG.search(text) and has_secret_identifier(text):
                add("secret-in-log")
            elif ext in ("ts", "tsx", "js", "mjs") and JS_LOG.search(text) and has_secret_identifier(text):
                add("secret-in-log")

            if ext == "rs":
                if WEAK_RUST.search(text) or WEAK_RUST_RANDOM.search(text):
                    add("weak-crypto")
                if WEAK_COMPARE.search(text) and "ConstantTimeEq" not in text and "ct_eq" not in text:
                    add("non-constant-time-compare")
            elif ext == "py" and WEAK_PY.search(text):
                add("weak-crypto")
            elif ext in ("ts", "tsx", "js", "mjs") and WEAK_JS.search(text):
                add("weak-crypto")

            if ext == "rs":
                if SHELL_SPAWN.search(text):
                    add("shell-exec")
                for fmt in re.finditer(r"\\bformat!\\s*\\(", line):
                    region = format_call_region(lines, idx, fmt.start())
                    if (re.search(r"\\b(?:SELECT\\b[^\\"]{0,400}\\bFROM\\b|INSERT\\s+INTO\\b|UPDATE\\s+\\w+\\s+SET\\b|DELETE\\s+FROM\\b)", region, re.I)
                            and re.search(r"\\{[^}]*\\}", region)):
                        add("sql-format")
                if SQL_RAW_CALL.search(text):
                    add("sql-format")
            elif ext == "sh":
                if re.search(r"\\beval\\s+\\"?\\$\\{?", text) or re.search(r"\\b(?:curl|wget)\\b[^|]*\\|\\s*(?:sudo\\s+)?(?:ba)?sh\\b", text):
                    add("shell-exec")
            elif ext == "py":
                if PY_SHELL.search(text):
                    add("shell-exec")
                if PY_EVAL.search(text) and not re.search(r"\\bexec\\s*\\(\\s*compile\\(", text):
                    add("code-eval")
                if PY_DESERIALIZE.search(text):
                    add("unsafe-deserialization")
                if PY_SQL.search(text):
                    add("sql-format")
            elif ext in ("ts", "tsx", "js", "mjs"):
                if JS_SHELL.search(text):
                    add("shell-exec")
                if JS_EVAL.search(text):
                    add("code-eval")
                if JS_SQL.search(text):
                    add("sql-format")

            if TLS_DISABLED.search(text):
                add("tls-verify-disabled")

            if ext == "rs":
                for match in RUST_MODE.finditer(text):
                    if int(match.group(1), 8) & 0o022:
                        add("insecure-permissions")
            if ext in ("sh", "py") and SHELL_MODE.search(text):
                add("insecure-permissions")

            if path.startswith(".github/") and ext in ("yml", "yaml"):
                if re.search(r"^\\s*-?\\s*pull_request_target\\s*:", line) or re.search(r"^\\s*-\\s*pull_request_target\\b", line):
                    add("gh-workflow-risk")
                if re.search(r"^\\s*permissions\\s*:\\s*write-all\\b", line):
                    add("gh-workflow-risk")
                if re.search(r"\\$\\{\\{\\s*github\\.(?:event\\.(?:pull_request|head_commit|comment|issue|review)|head_ref)", line):
                    add("gh-workflow-risk")
                if re.search(r"\\b(?:curl|wget)\\b[^|]*\\|\\s*(?:sudo\\s+)?(?:ba)?sh\\b", line):
                    add("gh-workflow-risk")
                match = re.match(r"^\\s*(?:-\\s*)?uses\\s*:\\s*([\\w.-]+/[\\w./-]+)@(\\S+)\\s*$", line)
                if match and not re.match(r"^[0-9a-f]{40}$", match.group(2)):
                    add("unpinned-action")
                if re.search(r"\\|\\s*(?:sudo\\s+)?(?:ba)?sh\\b|\\|\\s*tar\\b", line):
                    window = "\\n".join(lines[max(0, idx - 2):idx + 1])
                    if re.search(r"\\b(?:curl|wget)\\b", window):
                        add("unverified-download")

    return results


rule_counts = collections.Counter()
category_counts = collections.Counter()
severity_counts = collections.Counter()
matches = []
scanned = 0
for path in paths:
    if is_test_path(path):
        continue
    ext = path.rsplit(".", 1)[-1] if "." in path else ""
    if ext not in EXTENSIONS:
        continue
    if ext in ("yml", "yaml") and not path.startswith(".github/"):
        continue
    file = root / path
    if file.resolve() != root / path or not file.is_file():
        raise SystemExit("Missing or symlinked source file: " + path)
    try:
        lines = file.read_text(encoding="utf-8").splitlines(keepends=True)
    except UnicodeDecodeError:
        continue
    scanned += 1
    matches.extend(scan_file(path, lines))

for match in matches:
    rule = match[2]
    rule_counts[rule] += 1
    category, severity = RULE_META[rule]
    category_counts[category] += 1
    severity_counts[severity] += 1

print(json.dumps({
    "enabled": True,
    "files": scanned,
    "matches": matches,
    "rules": dict(sorted(rule_counts.items())),
    "categories": dict(sorted(category_counts.items())),
    "severities": dict(sorted(severity_counts.items())),
}, separators=(",", ":")))
PY` });
if (result.is_error) throw new Error("Security scan failed: " + result.content);
return JSON.parse(result.content);
