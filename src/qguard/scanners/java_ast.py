"""Identify cryptographic API calls and weak PRNG usage in Java source."""

from __future__ import annotations

import re
from collections.abc import Iterator
from pathlib import Path

import tree_sitter_java
from tree_sitter import Language, Node, Parser

from qguard.models import AssetType, ContextType, RawFinding
from qguard.scanners.certs import _infer_context, _is_excluded, iter_scannable_files
from qguard.scanners.python_ast import SENSITIVE_KEYWORDS

_LANG_JAVA = Language(tree_sitter_java.language())
_COMMENTS = {"line_comment", "block_comment"}
_QUALIFIED_NAME_NODES = _COMMENTS | {"scoped_identifier", "scoped_type_identifier", "field_access"}
_TYPE_DECLARATIONS = {
    "class_declaration",
    "interface_declaration",
    "enum_declaration",
    "record_declaration",
    "annotation_type_declaration",
}

_SIGNATURE = "java.security.Signature"
_CIPHER = "javax.crypto.Cipher"
_MATH = "java.lang.Math"
_THREAD_LOCAL_RANDOM = "java.util.concurrent.ThreadLocalRandom"
_PRNG_CONSTRUCTORS = {"java.util.Random", "java.util.SplittableRandom"}
_SIGNATURE_ALGORITHMS = {
    "RSA": "RSA",
    "RSASSA-PSS": "RSA",
    "DSA": "DSA",
    "ECDSA": "ECDSA",
    "EDDSA": "EdDSA",
    "ED25519": "Ed25519",
    "ED448": "Ed448",
}
_KEY_AGREEMENT_ALGORITHMS = {
    "DH": "DH",
    "DIFFIEHELLMAN": "DH",
    "ECDH": "ECDH",
    "XDH": "XDH",
    "X25519": "X25519",
    "X448": "X448",
}
_KEY_ALGORITHMS = _SIGNATURE_ALGORITHMS | _KEY_AGREEMENT_ALGORITHMS | {"EC": "EC"}
_FACTORY_ALGORITHMS = {
    "java.security.KeyPairGenerator": _KEY_ALGORITHMS,
    "java.security.KeyFactory": _KEY_ALGORITHMS,
    _SIGNATURE: _SIGNATURE_ALGORITHMS | {"RSAANDMGF1": "RSA"},
    "javax.crypto.KeyAgreement": _KEY_AGREEMENT_ALGORITHMS,
    _CIPHER: {"RSA": "RSA", "DES": "DES", "DESEDE": "3DES", "TRIPLEDES": "3DES", "RC4": "RC4", "ARCFOUR": "RC4"},
    "java.security.MessageDigest": {"MD5": "MD5", "SHA": "SHA-1", "SHA1": "SHA-1", "SHA-1": "SHA-1"},
}
_KNOWN_TYPES = _FACTORY_ALGORITHMS.keys() | _PRNG_CONSTRUCTORS | {_THREAD_LOCAL_RANDOM, _MATH}

_SENSITIVE_WORDS = set(SENSITIVE_KEYWORDS) | {"authenticate", "authentication", "encrypt", "signing", "signature"}
_IDENTIFIER_WORDS = re.compile(r"[A-Z]+(?=[A-Z][a-z]|[^A-Za-z]|$)|[A-Z]?[a-z]+")


def _text(node: Node | None) -> str:
    return (node.text or b"").decode("utf-8", errors="replace") if node is not None else ""


def _walk(node: Node) -> Iterator[Node]:
    pending = [node]
    while pending:
        current = pending.pop()
        yield current
        pending.extend(reversed(current.named_children))


def _qualified_name(node: Node | None) -> str:
    if node is None:
        return ""
    parts = []
    for child in _walk(node):
        if child.type in {"identifier", "type_identifier"}:
            parts.append(_text(child))
        elif child.type not in _QUALIFIED_NAME_NODES:
            return ""
    return ".".join(parts)


def _imports(root: Node) -> tuple[dict[str, str], str]:
    packages = {"java.lang"}
    explicit = {}
    static_factories = set()
    for node in root.named_children:
        if node.type != "import_declaration":
            continue
        children = [child for child in node.named_children if child.type not in _COMMENTS]
        if not children:
            continue
        qualified = _qualified_name(children[0])
        owner, _, name = qualified.rpartition(".")
        wildcard = children[-1].type == "asterisk"
        if any(child.type == "static" for child in node.children):
            if wildcard and qualified in _FACTORY_ALGORITHMS:
                static_factories.add(qualified)
            elif name == "getInstance":
                static_factories.add(owner)
        elif wildcard:
            packages.add(qualified)
        else:
            explicit[name] = qualified

    types = {}
    for qualified in _KNOWN_TYPES:
        package, _, name = qualified.rpartition(".")
        if package in packages:
            types[name] = qualified
    static_factory = next(iter(static_factories)) if len(static_factories) == 1 else ""
    return types | explicit, static_factory


def _security_context(node: Node) -> bool:
    current = node.parent
    while current is not None:
        if current.type in {"method_declaration", "constructor_declaration", "variable_declarator"}:
            name = _text(current.child_by_field_name("name"))
        elif current.type == "assignment_expression":
            name = _text(current.child_by_field_name("left"))
        else:
            name = ""
        if any(word.lower() in _SENSITIVE_WORDS for word in _IDENTIFIER_WORDS.findall(name)):
            return True
        current = current.parent
    return False


def _first_string_argument(call: Node) -> str:
    args = call.child_by_field_name("arguments")
    if args is None:
        return ""
    values = [child for child in args.named_children if child.type not in _COMMENTS]
    while values and values[0].type == "parenthesized_expression":
        values = [child for child in values[0].named_children if child.type not in _COMMENTS]
    if not values or values[0].type != "string_literal" or values[0].has_error:
        return ""
    value = _text(values[0])
    return value[1:-1] if value.startswith('"') and value.endswith('"') and not value.startswith('"""') else ""


def _factory_finding(call: Node, owner: str, path: Path, context: ContextType) -> RawFinding | None:
    algorithms = _FACTORY_ALGORITHMS.get(owner)
    if algorithms is None:
        return None
    value = _first_string_argument(call)
    name = value.upper()
    if owner == _CIPHER:
        name = name.split("/", 1)[0].strip()
    elif owner == _SIGNATURE:
        name = name.removesuffix("INP1363FORMAT").split("WITH", 1)[-1]
    algorithm = algorithms.get(name)
    if algorithm is None:
        return None
    return RawFinding(
        scanner="java_ast_scanner",
        asset_type=AssetType.ALGORITHM,
        algorithm=algorithm,
        location=str(path),
        line=call.start_point.row + 1,
        context=context,
        summary=f'Java {owner.rsplit(".", 1)[-1]}.getInstance("{value}") uses {algorithm}',
    )


def _analyze_node(
    node: Node, types: dict[str, str], static_factory: str, path: Path, context: ContextType
) -> RawFinding | None:
    if node.type == "object_creation_expression":
        name = _qualified_name(node.child_by_field_name("type"))
        owner = types.get(name, name)
        if owner not in _PRNG_CONSTRUCTORS:
            return None
        prng = owner
    else:
        method = _text(node.child_by_field_name("name"))
        receiver = node.child_by_field_name("object")
        name = _qualified_name(receiver)
        owner = types.get(name, name) if receiver is not None else static_factory
        if method == "getInstance":
            return _factory_finding(node, owner, path, context)
        if (owner, method) not in {(_MATH, "random"), (_THREAD_LOCAL_RANDOM, "current")}:
            return None
        prng = f"{owner}.{method}()"
    if not _security_context(node):
        return None
    return RawFinding(
        scanner="java_ast_scanner",
        asset_type=AssetType.RANDOMNESS,
        algorithm=prng,
        location=str(path),
        line=node.start_point.row + 1,
        context=context,
        summary=f"Non-cryptographic {prng} used in a security-sensitive context",
    )


def scan_java_ast(target: Path, exclude: tuple[str, ...] = ()) -> list[RawFinding]:
    """Scan Java source files with tree-sitter, without compiling or running them."""
    parser = Parser(_LANG_JAVA)
    findings: list[RawFinding] = []
    for path in iter_scannable_files(target, {".java"}):
        if _is_excluded(path, exclude):
            continue
        try:
            source = path.read_bytes()
        except OSError:
            continue

        root = parser.parse(source).root_node
        types, static_factory = _imports(root)
        candidates = []
        for node in _walk(root):
            if node.type in {"method_invocation", "object_creation_expression"}:
                candidates.append(node)
            elif node.type in _TYPE_DECLARATIONS:
                types.pop(_text(node.child_by_field_name("name")), None)
            elif node.type == "method_declaration" and _text(node.child_by_field_name("name")) == "getInstance":
                static_factory = ""
        context = _infer_context(path)
        for node in candidates:
            finding = _analyze_node(node, types, static_factory, path, context)
            if finding is not None:
                findings.append(finding)
    return findings
