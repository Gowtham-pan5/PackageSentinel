from __future__ import annotations

import ast
import re
from collections import Counter

from packagesentinel.models import Finding
from .archive import SourceFile


# Rule metadata:
#   lang:  "python" rules never fire on JS files and vice versa; "any" rules
#          use per-language pattern variants where the API surface differs.
#   kind:  "code" rules require the match to start in real code (not inside
#          a comment, docstring or plain string literal). "evidence" rules
#          (credential paths, destinations) legitimately live inside string
#          literals, so only comments are masked for them.
RULES = [
    {
        "id": "PS-PY-EXEC",
        "lang": "python",
        "kind": "code",
        "pattern": re.compile(r"(?<![.\w])(?:eval|exec)\s*\("),
        "title": "Dynamic code execution",
        "severity": "high",
        "confidence": "medium",
        "description": "The code invokes a dynamic evaluation or execution primitive. This can run code assembled at runtime and makes static review harder.",
        "impact": "An attacker could execute a dynamically constructed payload if untrusted input reaches this call.",
        "score": 18,
    },
    {
        "id": "PS-PY-SUBPROCESS",
        "lang": "python",
        "kind": "code",
        "pattern": re.compile(r"\b(subprocess\.(Popen|run|call|check_output)|os\.system|os\.popen)\b"),
        "title": "Shell or child-process execution",
        "severity": "high",
        "confidence": "medium",
        "description": "The package can launch operating-system commands or child processes. Context is required to distinguish legitimate tooling from abuse.",
        "impact": "Could execute additional programs, modify the host environment, or launch a second-stage payload.",
        "score": 16,
    },
    {
        "id": "PS-PY-PICKLE",
        "lang": "python",
        "kind": "code",
        "pattern": re.compile(r"\b(pickle\.(loads?|Unpickler)|marshal\.loads|yaml\.load\s*\((?![^)]*Loader\s*=\s*(?:yaml\.)?SafeLoader))"),
        "title": "Unsafe deserialization",
        "severity": "high",
        "confidence": "medium",
        "description": "The code deserializes data with pickle/marshal or unsafe yaml.load, which can execute arbitrary code embedded in the payload.",
        "impact": "A crafted payload reaching this call executes attacker code with the package's privileges.",
        "score": 16,
    },
    {
        "id": "PS-NODE-CHILD",
        "lang": "js",
        "kind": "code",
        "pattern": re.compile(r"(?:\bchild_process\.(exec|execSync|spawn|spawnSync|fork)\b|require\s*\(\s*['\"]child_process['\"]\s*\)\s*\.\s*(exec|execSync|spawn|spawnSync|fork)\b|require\s*\(\s*['\"](?:node:)?child_process['\"]\s*\))"),
        "title": "Node.js child-process execution",
        "severity": "high",
        "confidence": "medium",
        "description": "The package invokes Node.js child-process APIs. Review the command, arguments, and data flow.",
        "impact": "Could launch shell commands or external utilities during installation or runtime.",
        "score": 16,
    },
    {
        "id": "PS-NODE-FS",
        "lang": "js",
        "kind": "code",
        "pattern": re.compile(r"\bfs\.(readFileSync|writeFileSync|createReadStream|createWriteStream|readdirSync)\b|require\s*\(\s*['\"](?:node:)?fs['\"]\s*\)"),
        "title": "Node.js filesystem access",
        "severity": "low",
        "confidence": "low",
        "description": "The package accesses the filesystem via Node.js fs APIs. This is common in legitimate packages; it matters mainly combined with credential paths or network transfer.",
        "impact": "Could read local files (including secrets) or write files outside the package directory.",
        "score": 3,
    },
    {
        "id": "PS-OBFUSCATION",
        "lang": "any",
        "kind": "code",
        "patterns": {
            "python": re.compile(r"\b(base64\.(b64decode|decodebytes)|codecs\.decode|bytes\.fromhex)\s*\("),
            "js": re.compile(r"\b(atob|Buffer\.from\s*\([^)]*['\"]base64['\"])\s*\(?"),
        },
        "title": "Encoded payload decoding",
        "severity": "medium",
        "confidence": "low",
        "description": "The code decodes Base64 or similar encoded data. This can be benign, but can also hide scripts or payloads from simple inspection.",
        "impact": "May reveal or execute a concealed payload when combined with dynamic execution.",
        "score": 9,
    },
    {
        "id": "PS-NETWORK",
        "lang": "any",
        "kind": "code",
        "patterns": {
            "python": re.compile(r"\b(socket\.connect|requests\.(get|post|put|delete|request|Session)|urllib\.request|http\.client|httpx\.(get|post|put|delete|request))\b"),
            "js": re.compile(r"\b(fetch\s*\(|https?\.(get|request)\s*\(|net\.connect\s*\(|axios\.(get|post|put|delete)\s*\()"),
        },
        "title": "Outbound network communication",
        "severity": "medium",
        "confidence": "low",
        "description": "The package contains an outbound network API call. Network use is common in legitimate packages; inspect the destination and trigger conditions.",
        "impact": "Could contact remote infrastructure, retrieve additional code, or transmit data.",
        "score": 8,
    },
    {
        "id": "PS-CREDENTIAL-PATH",
        # Real secret locations only. The bare word "credential" is NOT a
        # finding: legitimate APIs (grpc.ssl_channel_credentials(),
        # credential=options.credential, auth docs) mention it constantly,
        # and matching it BLOCKed clean durabletask/grpcio at score 100.
        "lang": "any",
        "kind": "evidence",
        "pattern": re.compile(
            r"(\.ssh[/\\]|\.aws[/\\]credentials|\.config[/\\]gcloud|\.azure[/\\]|"
            r"\.npmrc|\.pypirc|\.netrc|\.docker[/\\]config\.json|\.kube[/\\]config|"
            r"id_(?:rsa|ed25519|ecdsa|dsa)\b|private[_-]?key\.(?:pem|key)|"
            r"service[_-]?account[^\s'\"]*\.json|credentials\.json|keychain|login data)",
            re.I,
        ),
        "title": "Potential credential or secret access",
        "severity": "high",
        "confidence": "medium",
        "description": "The line references a common credential, private-key, or package-manager configuration location.",
        "impact": "If the code reads these locations and transmits the contents, developer or CI credentials could be exposed.",
        "score": 16,
    },
    {
        "id": "PS-ENV-READ",
        "lang": "any",
        "kind": "code",
        "patterns": {
            "python": re.compile(r"(os\.environ|os\.getenv\s*\(|(?<![.\w])getenv\s*\()"),
            "js": re.compile(r"(process\.env)"),
        },
        "title": "Environment-variable access",
        "severity": "low",
        "confidence": "low",
        "description": "The code accesses environment variables. This is widespread in legitimate software; review whether secrets are accessed or sent elsewhere.",
        "impact": "Could expose CI tokens or other secrets if combined with collection and network transfer.",
        "score": 4,
    },
]

_PYTHON_EXTS = {".py", ".pyi"}
_JS_EXTS = {".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".mts", ".cts"}
# Files that execute automatically at install/build time. Findings inside
# them are higher confidence: the code path is not hypothetical, npm/pip
# will run it. Presence of setup.py itself is also an explicit finding.
_LIFECYCLE_BASENAMES = {
    "setup.py", "install.js", "postinstall.js", "preinstall.js",
    "install.mjs", "postinstall.mjs", "preinstall.mjs", "setup.js",
}
_DOWNLOAD_SHELL = re.compile(
    r"\b(curl|wget)\b|node\s+-e\b|python[0-9.]*\s+-c\b|powershell\b|"
    r"\bsh\s+-c\b|\bbash\s+-c\b|https?://",
    re.I,
)


def _language(path: str, ecosystem: str) -> str | None:
    """Return 'python', 'js', or None for non-code files (docs/data).

    Extension wins over ecosystem: an npm tarball can ship Python helpers
    and a PyPI sdist can ship JS, and each must be judged by its own rules.
    Unknown extensions fall back to the ecosystem for extensionless
    scripts, but known non-code files get no code rules at all.
    """
    lower = path.lower()
    for ext in _PYTHON_EXTS:
        if lower.endswith(ext):
            return "python"
    for ext in _JS_EXTS:
        if lower.endswith(ext):
            return "js"
    if lower.endswith((".md", ".rst", ".txt", ".json", ".toml", ".cfg",
                       ".ini", ".yaml", ".yml", ".html", ".css", ".lock")):
        return None
    return "python" if ecosystem == "pypi" else "js"


def _mask_line(line: str, lang: str, state: dict) -> tuple[str, str]:
    """Return (comment_masked, comment_and_string_masked) views of a line.

    Masked characters become spaces, preserving offsets, so a regex match
    on the raw line can be classified by whether its start offset is
    masked. This is a lexical approximation, not a parser. Known limits:
    JS regex literals containing quotes/comment markers, Python raw and
    f-strings (interpolated expressions are masked, a false-negative
    risk), JS template-literal ${...} expressions (likewise masked),
    and quote characters inside comments of the other language. It errs
    toward suppressing code-rule matches in prose, which is the false-
    positive direction that previously BLOCKed clean packages; evidence
    rules still see string contents.
    """
    comment_masked = list(line)
    full_masked = list(line)
    i, n = 0, len(line)

    def mask(buf: list, start: int, end: int) -> None:
        for j in range(start, min(end, n)):
            buf[j] = " "

    # Continuing a multi-line construct from a previous line?
    if state.get("block_comment"):  # JS /* ... */
        end = line.find("*/")
        if end == -1:
            mask(comment_masked, 0, n); mask(full_masked, 0, n)
            return "".join(comment_masked), "".join(full_masked)
        mask(comment_masked, 0, end + 2); mask(full_masked, 0, end + 2)
        state["block_comment"] = False
        i = end + 2
    if state.get("triple_quote"):  # Python docstring / multiline string
        quote = state["triple_quote"]
        end = line.find(quote)
        if end == -1:
            mask(full_masked, 0, n)
            return "".join(comment_masked), "".join(full_masked)
        mask(full_masked, 0, end + 3)
        state["triple_quote"] = None
        i = end + 3

    while i < n:
        ch = line[i]
        two = line[i:i + 2]
        if lang == "python" and ch == "#":
            mask(comment_masked, i, n); mask(full_masked, i, n)
            break
        if lang == "js" and two == "//":
            mask(comment_masked, i, n); mask(full_masked, i, n)
            break
        if lang == "js" and two == "/*":
            end = line.find("*/", i + 2)
            if end == -1:
                mask(comment_masked, i, n); mask(full_masked, i, n)
                state["block_comment"] = True
                break
            mask(comment_masked, i, end + 2); mask(full_masked, i, end + 2)
            i = end + 2
            continue
        if lang == "python" and line[i:i + 3] in ('"""', "'''"):
            quote = line[i:i + 3]
            end = line.find(quote, i + 3)
            if end == -1:
                mask(full_masked, i, n)
                state["triple_quote"] = quote
                break
            mask(full_masked, i, end + 3)
            i = end + 3
            continue
        if ch in ("'", '"', "`"):
            # Scan the string literal, honouring backslash escapes.
            j = i + 1
            while j < n:
                if line[j] == "\\":
                    j += 2
                    continue
                if line[j] == ch:
                    break
                j += 1
            mask(full_masked, i, min(j + 1, n))
            i = j + 1
            continue
        i += 1
    return "".join(comment_masked), "".join(full_masked)


def _finding(file_path: str, line_number: int, code: str, rule: dict,
             lifecycle: bool = False) -> Finding:
    confidence = "high" if lifecycle else rule["confidence"]
    description = rule["description"]
    if lifecycle:
        description += (" This code is in an install/build-time file, so it "
                        "runs automatically during installation.")
    return Finding(
        rule_id=rule["id"], title=rule["title"], severity=rule["severity"],
        confidence=confidence, description=description,
        potential_impact=rule["impact"], file_path=file_path, line_number=line_number,
        code_snippet=code.strip()[:260], score=rule["score"], source="static",
    )


# Directories that are not part of the installed runtime artifact users
# execute (tests, vendored third-party code in sdists, examples, fixtures,
# benchmarks). Findings there dominated false positives (grpcio sdist:
# 760 findings, mostly third_party/test code). They are excluded from
# scoring and counted in stats instead; install-time hooks in package.json
# and setup files at the package root are still inspected.
NON_RUNTIME_DIRS = {
    "test", "tests", "testing", "third_party", "third-party", "examples",
    "example", "fixtures", "benchmark", "benchmarks", "docs", "doc",
    "samples", "sample", "testdata", "test_data",
}


def _is_non_runtime(path: str) -> bool:
    parts = [part.lower() for part in path.replace("\\", "/").split("/")[:-1]]
    return any(part in NON_RUNTIME_DIRS for part in parts)


# --- Python AST analysis -------------------------------------------------
# Regex masking is lexical; for parseable .py files the AST is ground truth
# for what is code vs comment/docstring/string. AST findings reuse the
# regex rule IDs (same family) with high confidence, and dedupe against
# regex findings on the same rule/file/line so nothing double-counts.
_AST_RULE_META = {rule["id"]: rule for rule in RULES}
_SENSITIVE_PATH = _AST_RULE_META["PS-CREDENTIAL-PATH"]["pattern"]


def _ast_finding(path: str, node: ast.AST, rule_id: str, text: str,
                 lifecycle: bool, detail: str,
                 confidence: str = "high") -> Finding:
    rule = _AST_RULE_META[rule_id]
    segment = ast.get_source_segment(text, node) or ""
    finding = _finding(path, getattr(node, "lineno", 1),
                       segment.splitlines()[0] if segment else detail,
                       rule, lifecycle=lifecycle)
    finding.confidence = confidence
    finding.description += f" Detected by Python AST analysis: {detail}."
    return finding



# --- Indirect / obfuscated-call AST helpers (v0.3.2) ---------------------
# Direct calls are high confidence; indirection that a human reviewer
# would still recognise (getattr with a folded name, aliased builtins,
# __import__('os').system, decode-then-exec, chr()-built strings) is
# medium confidence: suspicious, not proof of malice. Benign getattr /
# base64 / chr use must not fire, so every helper below requires the
# dangerous name or the exec sink to be statically visible.
_DANGEROUS_ATTRS = {
    "eval": "PS-PY-EXEC", "exec": "PS-PY-EXEC", "compile": "PS-PY-EXEC",
    "__import__": "PS-PY-EXEC",
    "system": "PS-PY-SUBPROCESS", "popen": "PS-PY-SUBPROCESS",
    "Popen": "PS-PY-SUBPROCESS", "check_output": "PS-PY-SUBPROCESS",
    "loads": "PS-PY-PICKLE", "load": "PS-PY-PICKLE",
}
_DECODE_CALLS = {
    "base64.b64decode", "base64.decodebytes", "base64.b32decode",
    "base64.b85decode", "codecs.decode", "bytes.fromhex",
    "zlib.decompress", "gzip.decompress", "bz2.decompress",
    "lzma.decompress",
}
_EXEC_SINKS = ("eval", "exec", "compile")


def _const_str(node: ast.AST) -> str | None:
    """Fold a statically-known string: literals, '+' concatenation and
    chr(<int>) calls / chr() concatenation. None if not foldable."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left, right = _const_str(node.left), _const_str(node.right)
        if left is not None and right is not None:
            return left + right
        return None
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) \
            and node.func.id == "chr" and len(node.args) == 1 \
            and isinstance(node.args[0], ast.Constant) \
            and isinstance(node.args[0].value, int) \
            and 0 <= node.args[0].value < 0x110000:
        return chr(node.args[0].value)
    # ''.join([chr(..), chr(..)]) / ''.join(map(chr, [..]))
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) \
            and node.func.attr == "join" and len(node.args) == 1:
        sep = _const_str(node.func.value)
        if sep is None:
            return None
        arg = node.args[0]
        if isinstance(arg, (ast.List, ast.Tuple)):
            parts = [_const_str(elt) for elt in arg.elts]
            if all(part is not None for part in parts):
                return sep.join(parts)  # type: ignore[arg-type]
        if isinstance(arg, ast.Call) and isinstance(arg.func, ast.Name) \
                and arg.func.id == "map" and len(arg.args) == 2 \
                and isinstance(arg.args[0], ast.Name) and arg.args[0].id == "chr" \
                and isinstance(arg.args[1], (ast.List, ast.Tuple)):
            chars = []
            for elt in arg.args[1].elts:
                if not (isinstance(elt, ast.Constant)
                        and isinstance(elt.value, int)
                        and 0 <= elt.value < 0x110000):
                    return None
                chars.append(chr(elt.value))
            return sep.join(chars)
    return None


def _is_chr_built(node: ast.AST) -> bool:
    """True when the expression visibly builds a string from chr()."""
    return any(isinstance(n, ast.Call) and isinstance(n.func, ast.Name)
               and n.func.id == "chr" for n in ast.walk(node)) \
        or (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
            and node.func.attr == "join" and bool(node.args)
            and isinstance(node.args[0], ast.Call)
            and isinstance(node.args[0].func, ast.Name)
            and node.args[0].func.id == "map")


def _getattr_is_dangerous(call: ast.Call, attr: str) -> bool:
    """loads/load are ordinary names (json.loads); via getattr they only
    count when the object hints pickle/marshal or the attribute name was
    assembled (concatenation/chr) rather than written plainly."""
    if attr not in ("loads", "load"):
        return True
    obj = call.args[0] if call.args else None
    hint = ""
    if isinstance(obj, ast.Name):
        hint = obj.id
    elif isinstance(obj, ast.Attribute):
        hint = obj.attr
    if hint in ("pickle", "marshal", "_pickle", "cPickle"):
        return True
    return not (len(call.args) >= 2
                and isinstance(call.args[1], ast.Constant))


def _module_attr_rule(module: str, attr: str) -> str | None:
    """Rule for <dynamically imported module>.<attr>() — module-aware so
    import_module('json').loads() and .run() on benign modules don't fire,
    while import_module('subprocess').run() does."""
    if attr in ("system", "popen") and module in ("os", "posix", "nt"):
        return "PS-PY-SUBPROCESS"
    if attr in ("Popen", "run", "call", "check_call", "check_output") \
            and module == "subprocess":
        return "PS-PY-SUBPROCESS"
    if attr in ("loads", "load", "Unpickler") and module in ("pickle", "marshal", "_pickle"):
        return "PS-PY-PICKLE"
    if attr in _EXEC_SINKS and module in ("builtins", "__builtins__"):
        return "PS-PY-EXEC"
    if attr == "connect" and module == "socket":
        return "PS-NETWORK"
    return None

def _analyze_python_ast(path: str, text: str, lifecycle: bool) -> list[Finding] | None:
    """AST findings for one .py file, or None if it does not parse
    (caller falls back to the regex/masking path only)."""
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError, MemoryError, RecursionError):
        return None
    # Resolve import aliases: `import subprocess as sp`,
    # `from os import system as sh`, `from pickle import loads`.
    module_alias: dict[str, str] = {}
    name_alias: dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                module_alias[alias.asname or alias.name.split(".")[0]] = alias.name
        elif isinstance(node, ast.ImportFrom) and node.module:
            for alias in node.names:
                name_alias[alias.asname or alias.name] = f"{node.module}.{alias.name}"

    def dotted(func: ast.AST) -> str | None:
        parts = []
        cur = func
        while isinstance(cur, ast.Attribute):
            parts.append(cur.attr)
            cur = cur.value
        if not isinstance(cur, ast.Name):
            return None
        parts.append(cur.id)
        parts.reverse()
        if len(parts) == 1:
            return name_alias.get(parts[0], parts[0])
        root = module_alias.get(parts[0], parts[0])
        return ".".join([root, *parts[1:]])

    socket_vars: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign) and isinstance(node.value, ast.Call):
            ctor = dotted(node.value.func)
            if ctor in ("socket.socket", "socket.create_connection"):
                for target in node.targets:
                    if isinstance(target, ast.Name):
                        socket_vars.add(target.id)
    # Simple single-assignment tracking for indirection:
    #   e = eval            -> builtin_alias[e] = "eval"
    #   m = __import__('os') / importlib.import_module('os')
    #                       -> module_vars[m] = "os"
    #   x = base64.b64decode(..) -> decode_vars; x = chr(..)+chr(..)
    #                       -> chr_vars (only relevant feeding exec)
    builtin_alias: dict[str, str] = {}
    module_vars: dict[str, str] = {}
    decode_vars: set[str] = set()
    chr_vars: set[str] = set()

    def dynamic_module(node: ast.AST) -> str | None:
        """Module name from __import__('os') / import_module('os')."""
        if not isinstance(node, ast.Call) or not node.args:
            return None
        callee = dotted(node.func)
        if callee in ("__import__", "importlib.import_module",
                      "import_module"):
            return _const_str(node.args[0])
        return None

    for node in ast.walk(tree):
        if not isinstance(node, ast.Assign) or len(node.targets) != 1 \
                or not isinstance(node.targets[0], ast.Name):
            continue
        target, value = node.targets[0].id, node.value
        if isinstance(value, ast.Name) and value.id in _EXEC_SINKS + ("__import__", "getattr"):
            builtin_alias[target] = value.id
        elif isinstance(value, ast.Attribute) and value.attr in _EXEC_SINKS \
                and isinstance(value.value, ast.Name) \
                and value.value.id in ("builtins", "__builtins__"):
            builtin_alias[target] = value.attr
        mod = dynamic_module(value)
        if mod:
            module_vars[target] = mod
        if isinstance(value, ast.Call) and dotted(value.func) in _DECODE_CALLS:
            decode_vars.add(target)
        if _is_chr_built(value) and _const_str(value) is not None:
            chr_vars.add(target)
    findings: list[Finding] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        name = dotted(node.func)
        # --- Indirect calls (medium confidence) ---
        indirect = None  # (rule_id, detail)
        func = node.func
        if isinstance(func, ast.Call):
            # getattr(obj, 'ev' + 'al')(...) — folded dangerous name.
            inner = dotted(func.func)
            if inner == "getattr" and len(func.args) >= 2:
                attr = _const_str(func.args[1])
                if attr in _DANGEROUS_ATTRS and _getattr_is_dangerous(func, attr):
                    indirect = (_DANGEROUS_ATTRS[attr],
                                f"getattr() with folded name {attr!r} called immediately")
        elif isinstance(func, ast.Attribute):
            # __import__('os').system(..) / import_module('os').system(..)
            mod = dynamic_module(func.value)
            if mod and _module_attr_rule(mod, func.attr):
                indirect = (_module_attr_rule(mod, func.attr),
                            f"dynamic import of {mod!r} then .{func.attr}()")
            elif isinstance(func.value, ast.Name) \
                    and func.value.id in module_vars \
                    and _module_attr_rule(module_vars[func.value.id], func.attr):
                indirect = (_module_attr_rule(module_vars[func.value.id], func.attr),
                            f"{func.value.id} = dynamic import of "
                            f"{module_vars[func.value.id]!r}, then .{func.attr}()")
        if indirect is None and name == "getattr" and len(node.args) >= 2:
            # getattr(x, 'system') even if not called on the same line:
            # fetching a dangerous callable by folded name is the signal.
            # Ordinary attributes (getattr(obj, 'name', None)) don't fire.
            attr = _const_str(node.args[1])
            if attr in _DANGEROUS_ATTRS and _getattr_is_dangerous(node, attr):
                indirect = (_DANGEROUS_ATTRS[attr],
                            f"getattr() fetching dangerous attribute {attr!r} by folded name")
        if indirect is None and name == "importlib.import_module" and node.args:
            mod = _const_str(node.args[0])
            if mod in ("os", "subprocess", "socket", "pickle", "marshal", "pty"):
                indirect = ("PS-PY-EXEC",
                            f"importlib.import_module({mod!r}) dynamic import of a sensitive module")
        if indirect is None and isinstance(func, ast.Name) \
                and func.id in builtin_alias:
            indirect = ("PS-PY-EXEC",
                        f"aliased builtin {func.id} = {builtin_alias[func.id]} called")
        if indirect is not None:
            findings.append(_ast_finding(path, node, indirect[0], text,
                                         lifecycle, indirect[1],
                                         confidence="medium"))
            continue
        if name is None:
            continue
        rule_id = detail = None
        if name in ("eval", "exec", "compile", "__import__"):
            rule_id, detail = "PS-PY-EXEC", f"call to {name}()"
            if name in _EXEC_SINKS and node.args:
                arg = node.args[0]
                if isinstance(arg, ast.Call) and dotted(arg.func) in _DECODE_CALLS:
                    detail += (f" on {dotted(arg.func)}() output "
                               "(decode-then-execute combination)")
                elif isinstance(arg, ast.Name) and arg.id in decode_vars:
                    detail += (f" on decoded variable {arg.id!r} "
                               "(decode-then-execute combination)")
                elif _is_chr_built(arg):
                    detail += " on chr()-built string (obfuscated code)"
                elif isinstance(arg, ast.Name) and arg.id in chr_vars:
                    detail += f" on chr()-built string variable {arg.id!r} (obfuscated code)"
        elif name.startswith("subprocess.") or name in (
                "os.system", "os.popen") or name.startswith(("os.exec", "os.spawn")):
            rule_id, detail = "PS-PY-SUBPROCESS", f"call to {name}()"
        elif name in ("pickle.loads", "pickle.load", "pickle.Unpickler",
                      "marshal.loads", "marshal.load"):
            rule_id, detail = "PS-PY-PICKLE", f"call to {name}()"
        elif name == "yaml.load":
            loader = ""
            for kw in node.keywords:
                if kw.arg == "Loader":
                    loader = ast.unparse(kw.value)
            if "SafeLoader" not in loader:
                rule_id, detail = "PS-PY-PICKLE", "yaml.load() without SafeLoader"
        elif name == "socket.create_connection" or (
                name.rsplit(".", 1)[0] in socket_vars
                and name.rsplit(".", 1)[-1] in ("connect", "connect_ex")):
            rule_id, detail = "PS-NETWORK", f"call to {name}()"
        elif name in ("open", "io.open", "os.open") and node.args:
            arg = node.args[0]
            if isinstance(arg, ast.Constant) and isinstance(arg.value, str) \
                    and _SENSITIVE_PATH.search(arg.value):
                rule_id = "PS-CREDENTIAL-PATH"
                detail = f"{name}() of sensitive path {arg.value!r}"
        if rule_id:
            findings.append(_ast_finding(path, node, rule_id, text, lifecycle, detail))
    return findings


def analyze_files(files: list[SourceFile], ecosystem: str) -> tuple[list[Finding], dict]:
    findings: list[Finding] = []
    ast_findings: list[Finding] = []
    ast_parsed = 0
    ast_failed = 0
    hooks: dict[str, str] = {}
    inspected_lines = 0
    excluded_files = 0
    for source in files:
        if _is_non_runtime(source.path):
            excluded_files += 1
            continue
        basename = source.path.replace("\\", "/").rsplit("/", 1)[-1].lower()
        lifecycle = basename in _LIFECYCLE_BASENAMES
        # npm lifecycle hooks are behavior indicators, not automatic proof of malware.
        if ecosystem == "npm" and source.path.endswith("package.json"):
            try:
                import json
                package_json = json.loads(source.text)
                scripts = package_json.get("scripts") or {}
                for hook in ("preinstall", "install", "postinstall", "prepare"):
                    if hook in scripts:
                        command = str(scripts[hook])
                        hooks[hook] = command[:300]
                        # A hook that downloads or shells out inline is
                        # materially riskier than `node setup.js`.
                        risky = bool(_DOWNLOAD_SHELL.search(command))
                        findings.append(Finding(
                            rule_id="PS-NPM-LIFECYCLE", title=f"npm {hook} lifecycle script",
                            severity="high" if risky else "medium", confidence="high",
                            description=f"The package defines an npm {hook} script that can execute automatically during installation in normal npm workflows."
                            + (" The command downloads from the network or invokes a shell/interpreter inline." if risky else ""),
                            potential_impact="The script can run commands during installation. PackageSentinel runs this only inside the isolated sandbox during analysis.",
                            file_path=source.path, line_number=None,
                            code_snippet=f'"{hook}": {scripts[hook]}', source="metadata",
                            score=20 if risky else 12,
                        ))
            except (ValueError, TypeError):
                pass
        if ecosystem == "pypi" and basename == "setup.py":
            findings.append(Finding(
                rule_id="PS-PY-LIFECYCLE", title="Python setup.py build script",
                severity="medium", confidence="high",
                description="The package ships a setup.py, which executes arbitrary Python during source builds. Review it for network, subprocess and credential access.",
                potential_impact="Code in setup.py runs at build/install time with the installer's privileges.",
                file_path=source.path, line_number=None,
                code_snippet="setup.py present", source="metadata", score=8,
            ))
        lang = _language(source.path, ecosystem)
        if lang == "python" and source.path.lower().endswith((".py", ".pyi")):
            parsed = _analyze_python_ast(source.path, source.text, lifecycle)
            if parsed is None:
                ast_failed += 1  # syntax error: regex/masking path below only
            else:
                ast_parsed += 1
                ast_findings.extend(parsed)
        state: dict = {}
        for line_number, line in enumerate(source.text.splitlines(), start=1):
            inspected_lines += 1
            if not line.strip():
                continue
            if lang is None:
                # Non-code file: only evidence rules in config/data files
                # apply; prose (README/examples) must not score at all.
                if not source.path.lower().endswith(
                        (".json", ".toml", ".cfg", ".ini", ".yaml", ".yml")):
                    continue
                comment_masked = full_masked = line
            else:
                comment_masked, full_masked = _mask_line(line, lang, state)
            for rule in RULES:
                if lang is None and rule["kind"] != "evidence":
                    continue
                if rule["lang"] not in ("any", lang):
                    continue
                pattern = rule.get("patterns", {}).get(lang) or rule.get("pattern")
                if pattern is None:
                    continue
                match = pattern.search(line)
                if not match:
                    continue
                # Classify by where the match starts: code rules must
                # start in code; evidence rules may start in a string
                # but not in a comment.
                masked = full_masked if rule["kind"] == "code" else comment_masked
                if lang is not None and masked[match.start()] == " " and line[match.start()] != " ":
                    continue
                findings.append(_finding(source.path, line_number, line, rule,
                                         lifecycle=lifecycle))
    if ast_findings:
        ast_keys = {(f.rule_id, f.file_path, f.line_number) for f in ast_findings}
        findings = [f for f in findings
                    if (f.rule_id, f.file_path, f.line_number) not in ast_keys]
        findings.extend(ast_findings)
    # Dedupe repeated identical indicators (same rule/file/snippet),
    # keeping the first line reference.
    unique: dict[tuple, Finding] = {}
    for item in findings:
        key = (item.rule_id, item.file_path, " ".join((item.code_snippet or "").split()))
        unique.setdefault(key, item)
    result = list(unique.values())
    counts = dict(Counter(item.severity for item in result))
    return result, {
        "files_inspected": len(files) - excluded_files,
        "files_excluded_non_runtime": excluded_files,
        "lines_inspected": inspected_lines,
        "finding_counts": counts,
        "findings_by_rule": dict(Counter(item.rule_id for item in result)),
        "lifecycle_hooks": hooks,
        "ast_files_parsed": ast_parsed,
        "ast_parse_failures": ast_failed,
    }
