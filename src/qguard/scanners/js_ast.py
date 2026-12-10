"""JavaScript & TypeScript tree-sitter scanner for PQC-vulnerable crypto and PRNG misuse."""

from __future__ import annotations

import re
from pathlib import Path

import tree_sitter_javascript
import tree_sitter_typescript
from tree_sitter import Language, Node, Parser

from qguard.models import AssetType, ContextType, RawFinding
from qguard.scanners.certs import SKIP_DIRS, _infer_context
from qguard.scanners.python_ast import JWT_ASYMMETRIC_ALGOS, _has_sensitive_keyword

JS_EXTENSIONS = {".js", ".mjs", ".cjs", ".jsx"}
TS_EXTENSIONS = {".ts", ".mts", ".cts"}
TSX_EXTENSIONS = {".tsx"}

_LANG_JS = Language(tree_sitter_javascript.language())
_LANG_TS = Language(tree_sitter_typescript.language_typescript())
_LANG_TSX = Language(tree_sitter_typescript.language_tsx())

_MODULUS_RE = re.compile(r"modulusLength\s*:\s*(\d+)")
_JWT_ALG_RE = re.compile(r"""algorithm\s*:\s*['"]([A-Za-z0-9]+)['"]""")


def _get_language(path: Path) -> Language | None:
    ext = path.suffix.lower()
    if ext in JS_EXTENSIONS:
        return _LANG_JS
    if ext in TS_EXTENSIONS:
        return _LANG_TS
    if ext in TSX_EXTENSIONS:
        return _LANG_TSX
    return None


def _node_text(node: Node, source: bytes) -> str:
    return source[node.start_byte : node.end_byte].decode("utf-8", errors="replace")


def _strip_quotes(text: str) -> str:
    if len(text) >= 2 and text[0] in ("'", '"', "`") and text[-1] == text[0]:
        return text[1:-1]
    return text


def _enclosing_context_names(node: Node, source: bytes) -> list[str]:
    names: list[str] = []
    cur = node.parent
    while cur is not None:
        if cur.type in ("function_declaration", "method_definition", "variable_declarator"):
            name_node = cur.child_by_field_name("name")
            if name_node is not None:
                names.append(_node_text(name_node, source))
        elif cur.type == "assignment_expression":
            left = cur.child_by_field_name("left")
            if left is not None:
                names.append(_node_text(left, source))
        cur = cur.parent
    return names


def _walk_calls(node: Node):
    if node.type == "call_expression":
        yield node
    for child in node.children:
        yield from _walk_calls(child)


def _analyze_call(
    call: Node,
    source: bytes,
    path: Path,
    context: ContextType,
) -> RawFinding | None:
    func_node = call.child_by_field_name("function")
    args_node = call.child_by_field_name("arguments")
    if func_node is None or args_node is None:
        return None

    callee = _node_text(func_node, source)
    line = call.start_point[0] + 1
    arg_nodes = [c for c in args_node.children if c.type not in ("(", ")", ",")]

    # 1. Math.random() in security-sensitive context
    if callee == "Math.random":
        ctx_names = _enclosing_context_names(call, source)
        if not ctx_names:
            ctx_names = [path.name]
        if any(_has_sensitive_keyword(n) for n in ctx_names):
            return RawFinding(
                scanner="js_ast_scanner",
                asset_type=AssetType.RANDOMNESS,
                algorithm="Math.random",
                location=str(path),
                line=line,
                context=context,
                summary="Non-cryptographic PRNG Math.random() used in security-sensitive context",
            )
        return None

    # 2. crypto.generateKeyPair / generateKeyPairSync
    if callee.endswith(("generateKeyPair", "generateKeyPairSync")) and arg_nodes:
        raw_algo = _strip_quotes(_node_text(arg_nodes[0], source)).lower()
        algo_map = {"rsa": "RSA", "rsa-pss": "RSA", "ec": "ECDSA", "dsa": "DSA", "dh": "DH", "ed25519": "Ed25519"}
        if raw_algo in algo_map:
            key_size: int | None = None
            args_text = _node_text(args_node, source)
            m = _MODULUS_RE.search(args_text)
            if m:
                key_size = int(m.group(1))
            return RawFinding(
                scanner="js_ast_scanner",
                asset_type=AssetType.ALGORITHM,
                algorithm=algo_map[raw_algo],
                key_size=key_size,
                location=str(path),
                line=line,
                context=context,
                summary=f"Node crypto key generation using {algo_map[raw_algo]} ({key_size or '?'} bits)",
            )

    # 3. crypto.createHash('md5' | 'sha1') / createSign('RSA-SHA256')
    if callee.endswith("createHash") and arg_nodes:
        h = _strip_quotes(_node_text(arg_nodes[0], source)).upper()
        if h in ("MD5", "SHA1", "SHA-1"):
            return RawFinding(
                scanner="js_ast_scanner",
                asset_type=AssetType.ALGORITHM,
                algorithm=h,
                location=str(path),
                line=line,
                context=context,
                summary=f"Classically broken hash function createHash('{h.lower()}')",
            )

    if callee.endswith("createSign") and arg_nodes:
        sig = _strip_quotes(_node_text(arg_nodes[0], source)).upper()
        if "RSA" in sig or "ECDSA" in sig or "DSA" in sig:
            algo = "RSA" if "RSA" in sig else ("ECDSA" if "ECDSA" in sig else "DSA")
            return RawFinding(
                scanner="js_ast_scanner",
                asset_type=AssetType.ALGORITHM,
                algorithm=algo,
                location=str(path),
                line=line,
                context=context,
                summary=f"Quantum-vulnerable signature algorithm createSign('{sig}')",
            )

    # 4. jwt.sign / jwt.verify with RS256/ES256/etc.
    if callee.endswith(("jwt.sign", "jwt.verify")):
        args_text = _node_text(args_node, source)
        m = _JWT_ALG_RE.search(args_text)
        if m and m.group(1) in JWT_ASYMMETRIC_ALGOS:
            alg = m.group(1)
            return RawFinding(
                scanner="js_ast_scanner",
                asset_type=AssetType.ALGORITHM,
                algorithm=JWT_ASYMMETRIC_ALGOS[alg],
                location=str(path),
                line=line,
                context=context,
                summary=f"JWT {callee} uses quantum-vulnerable algorithm {alg}",
            )

    return None


def scan_js_ast(target: Path) -> list[RawFinding]:
    """Scan JS/TS files or directories using tree-sitter."""
    if not target.exists():
        return []

    files: list[Path] = []
    all_exts = JS_EXTENSIONS | TS_EXTENSIONS | TSX_EXTENSIONS
    if target.is_file() and target.suffix.lower() in all_exts:
        files = [target]
    elif target.is_dir():
        for path in target.rglob("*"):
            if any(part in SKIP_DIRS for part in path.parts):
                continue
            if path.is_file() and path.suffix.lower() in all_exts:
                files.append(path)

    findings: list[RawFinding] = []
    for file_path in sorted(files):
        lang = _get_language(file_path)
        if lang is None:
            continue
        try:
            source = file_path.read_bytes()
        except OSError:
            continue

        parser = Parser(lang)
        tree = parser.parse(source)
        context = _infer_context(file_path)

        for call in _walk_calls(tree.root_node):
            finding = _analyze_call(call, source, file_path, context)
            if finding is not None:
                findings.append(finding)

    return findings
