"""Go tree-sitter scanner for PQC-vulnerable cryptography and math/rand misuse."""

from __future__ import annotations

import re
from pathlib import Path

import tree_sitter_go
from tree_sitter import Language, Node, Parser

from qguard.models import AssetType, ContextType, RawFinding
from qguard.scanners.certs import _infer_context, _is_excluded
from qguard.scanners.python_ast import _has_sensitive_keyword

_LANG_GO = Language(tree_sitter_go.language())
_INT_LITERAL_RE = re.compile(r"\b(\d{3,5})\b")


def _node_text(node: Node, source: bytes) -> str:
    return source[node.start_byte : node.end_byte].decode("utf-8", errors="replace")


def _enclosing_go_context(node: Node, source: bytes) -> list[str]:
    names: list[str] = []
    cur = node.parent
    while cur is not None:
        if cur.type in ("function_declaration", "method_declaration"):
            name_node = cur.child_by_field_name("name")
            if name_node is not None:
                names.append(_node_text(name_node, source))
        elif cur.type in ("short_var_declaration", "var_spec"):
            left = cur.child_by_field_name("left") or cur.child_by_field_name("name")
            if left is not None:
                names.append(_node_text(left, source))
        cur = cur.parent
    return names


def _walk_calls(node: Node):
    if node.type == "call_expression":
        yield node
    for child in node.children:
        yield from _walk_calls(child)


def _analyze_go_call(
    call: Node,
    source: bytes,
    path: Path,
    context: ContextType,
    uses_math_rand: bool,
) -> RawFinding | None:
    func_node = call.child_by_field_name("function")
    args_node = call.child_by_field_name("arguments")
    if func_node is None or args_node is None:
        return None

    callee = _node_text(func_node, source)
    line = call.start_point[0] + 1
    args_text = _node_text(args_node, source)

    # 1. rsa.GenerateKey(rand.Reader, 2048)
    if callee in ("rsa.GenerateKey", "rsa.GenerateMultiPrimeKey"):
        m = _INT_LITERAL_RE.search(args_text)
        key_size = int(m.group(1)) if m else None
        return RawFinding(
            scanner="go_ast_scanner",
            asset_type=AssetType.ALGORITHM,
            algorithm="RSA",
            key_size=key_size,
            location=str(path),
            line=line,
            context=context,
            summary=f"Go {callee} ({key_size or '?'} bits)",
        )

    # 2. ecdsa.GenerateKey / dsa.GenerateKey / ed25519.GenerateKey
    if callee == "ecdsa.GenerateKey":
        return RawFinding(
            scanner="go_ast_scanner",
            asset_type=AssetType.ALGORITHM,
            algorithm="ECDSA",
            location=str(path),
            line=line,
            context=context,
            summary="Go ecdsa.GenerateKey detected",
        )
    if callee == "dsa.GenerateKey":
        return RawFinding(
            scanner="go_ast_scanner",
            asset_type=AssetType.ALGORITHM,
            algorithm="DSA",
            location=str(path),
            line=line,
            context=context,
            summary="Go dsa.GenerateKey detected",
        )
    if callee == "ed25519.GenerateKey":
        return RawFinding(
            scanner="go_ast_scanner",
            asset_type=AssetType.ALGORITHM,
            algorithm="Ed25519",
            key_size=256,
            location=str(path),
            line=line,
            context=context,
            summary="Go ed25519.GenerateKey detected",
        )

    # 3. md5 / sha1
    if callee in ("md5.New", "md5.Sum", "sha1.New", "sha1.Sum"):
        algo = "MD5" if callee.startswith("md5.") else "SHA1"
        return RawFinding(
            scanner="go_ast_scanner",
            asset_type=AssetType.ALGORITHM,
            algorithm=algo,
            location=str(path),
            line=line,
            context=context,
            summary=f"Classically broken hash {callee}()",
        )

    # 4. math/rand in security-sensitive context or fixed Seed
    if uses_math_rand and callee.startswith("rand."):
        if callee == "rand.Seed":
            return RawFinding(
                scanner="go_ast_scanner",
                asset_type=AssetType.RANDOMNESS,
                algorithm="math/rand-Seed",
                location=str(path),
                line=line,
                context=context,
                summary="Deterministic math/rand.Seed() call",
            )
        ctx_names = _enclosing_go_context(call, source) or [path.name]
        if any(_has_sensitive_keyword(n) for n in ctx_names):
            return RawFinding(
                scanner="go_ast_scanner",
                asset_type=AssetType.RANDOMNESS,
                algorithm="math/rand",
                location=str(path),
                line=line,
                context=context,
                summary=f"Non-cryptographic {callee}() used in security-sensitive context (use crypto/rand)",
            )

    return None


def scan_go_ast(target: Path, exclude: tuple[str, ...] = ()) -> list[RawFinding]:
    """Scan Go files or directories using tree-sitter-go."""
    if not target.exists():
        return []

    files: list[Path] = []
    if target.is_file() and target.suffix == ".go":
        files = [] if _is_excluded(target, exclude) else [target]
    elif target.is_dir():
        for path in target.rglob("*.go"):
            if _is_excluded(path, exclude):
                continue
            if path.is_file():
                files.append(path)

    findings: list[RawFinding] = []
    for file_path in sorted(files):
        try:
            source = file_path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            continue

        uses_math_rand = '"math/rand"' in source or '"math/rand/v2"' in source
        source_bytes = source.encode("utf-8")
        parser = Parser(_LANG_GO)
        tree = parser.parse(source_bytes)
        context = ContextType.TEST if file_path.name.endswith("_test.go") else _infer_context(file_path)

        for call in _walk_calls(tree.root_node):
            finding = _analyze_go_call(call, source_bytes, file_path, context, uses_math_rand)
            if finding is not None:
                findings.append(finding)

    return findings
