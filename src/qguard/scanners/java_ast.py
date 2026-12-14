"""Identify cryptographic API calls and weak PRNG usage in Java source."""

from __future__ import annotations

import re
from collections.abc import Iterator
from pathlib import Path

import tree_sitter_java
from tree_sitter import Language, Node, Parser

from qguard.models import AssetType, ContextType, RawFinding
from qguard.scanners.certs import _infer_context, _is_excluded, iter_scannable_files
from qguard.scanners.java_values import (
    TYPE_DECLARATIONS,
    JavaImports,
    JavaSources,
    JavaValues,
    node_text,
    qualified_name,
    read_imports,
    walk,
)
from qguard.scanners.python_ast import SENSITIVE_KEYWORDS

_LANG_JAVA = Language(tree_sitter_java.language())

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
    "java.security.MessageDigest": {"MD5": "MD5", "SHA": "SHA1", "SHA1": "SHA1", "SHA-1": "SHA1"},
}
_KNOWN_TYPES = _FACTORY_ALGORITHMS.keys() | _PRNG_CONSTRUCTORS | {_THREAD_LOCAL_RANDOM, _MATH}

_SENSITIVE_WORDS = set(SENSITIVE_KEYWORDS) | {"authenticate", "authentication", "encrypt", "signing", "signature"}
_IDENTIFIER_WORDS = re.compile(r"[A-Z]+(?=[A-Z][a-z]|[^A-Za-z]|$)|[A-Z]?[a-z]+")


def _jdk_imports(imports: JavaImports) -> tuple[dict[str, str], str]:
    types = {}
    for qualified in _KNOWN_TYPES:
        package, _, name = qualified.rpartition(".")
        if package in imports.wildcard_packages:
            types[name] = qualified
    static_factories = (imports.static_wildcards & _FACTORY_ALGORITHMS.keys()) | {
        member.rsplit(".", 1)[0] for member in imports.static_members if member.endswith(".getInstance")
    }
    static_factory = next(iter(static_factories)) if len(static_factories) == 1 else ""
    return types | imports.types, static_factory


def _security_context(node: Node) -> bool:
    current = node.parent
    while current is not None:
        if current.type in {"method_declaration", "constructor_declaration", "variable_declarator"}:
            name = node_text(current.child_by_field_name("name"))
        elif current.type == "assignment_expression":
            name = node_text(current.child_by_field_name("left"))
        else:
            name = ""
        if any(word.lower() in _SENSITIVE_WORDS for word in _IDENTIFIER_WORDS.findall(name)):
            return True
        current = current.parent
    return False


def _factory_finding(
    call: Node, site: Node, owner: str, value: str, path: Path, context: ContextType
) -> RawFinding | None:
    name = value.upper()
    if owner == _CIPHER:
        name = name.split("/", 1)[0].strip()
    elif owner == _SIGNATURE:
        name = name.removesuffix("INP1363FORMAT").split("WITH", 1)[-1]
    algorithm = _FACTORY_ALGORITHMS[owner].get(name)
    if algorithm is None:
        return None
    api = owner.rsplit(".", 1)[-1]
    via = f" via {node_text(site.child_by_field_name('name'))}()" if site != call else ""
    return RawFinding(
        scanner="java_ast_scanner",
        asset_type=AssetType.ALGORITHM,
        algorithm=algorithm,
        location=str(path),
        line=site.start_point.row + 1,
        context=context,
        summary=f'Java {api}.getInstance("{value}"){via} uses {algorithm}',
    )


def _analyze_node(
    node: Node, types: dict[str, str], static_factory: str, values: JavaValues, path: Path, context: ContextType
) -> Iterator[RawFinding]:
    if node.type == "object_creation_expression":
        name = qualified_name(node.child_by_field_name("type"))
        owner = types.get(name, name)
        if owner not in _PRNG_CONSTRUCTORS:
            return
        prng = owner
    else:
        method = node_text(node.child_by_field_name("name"))
        receiver = node.child_by_field_name("object")
        name = qualified_name(receiver)
        owner = types.get(name, name) if receiver is not None else static_factory
        if method == "getInstance" and owner in _FACTORY_ALGORITHMS:
            for value, site in values.factory_arguments(node):
                finding = _factory_finding(node, site, owner, value, path, context)
                if finding is not None:
                    yield finding
            return
        if (owner, method) not in {(_MATH, "random"), (_THREAD_LOCAL_RANDOM, "current")}:
            return
        prng = f"{owner}.{method}()"
    if not _security_context(node):
        return
    yield RawFinding(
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
    paths = [path for path in iter_scannable_files(target, {".java"}) if not _is_excluded(path, exclude)]
    sources = JavaSources(paths, parser)
    findings: list[RawFinding] = []
    for path in paths:
        try:
            source = path.read_bytes()
        except OSError:
            continue

        root = parser.parse(source).root_node
        imports = read_imports(root)
        types, static_factory = _jdk_imports(imports)
        candidates = []
        for node in walk(root):
            if node.type in {"method_invocation", "object_creation_expression"}:
                candidates.append(node)
            elif node.type in TYPE_DECLARATIONS:
                types.pop(node_text(node.child_by_field_name("name")), None)
            elif node.type == "method_declaration" and node_text(node.child_by_field_name("name")) == "getInstance":
                static_factory = ""
        context = _infer_context(path, root=target)
        values = JavaValues(root, imports, sources, [node for node in candidates if node.type == "method_invocation"])
        for node in candidates:
            findings.extend(_analyze_node(node, types, static_factory, values, path, context))
    return findings
