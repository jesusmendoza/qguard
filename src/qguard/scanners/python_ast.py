"""Python AST scanner for quantum-vulnerable cryptography and contextual PRNG misuse."""

from __future__ import annotations

import ast
from pathlib import Path

from qguard.models import AssetType, ContextType, RawFinding
from qguard.scanners.certs import SKIP_DIRS, _infer_context

SENSITIVE_KEYWORDS = (
    "token",
    "secret",
    "key",
    "nonce",
    "iv",
    "salt",
    "password",
    "passwd",
    "otp",
    "session",
    "csrf",
    "auth",
    "crypt",
    "sign",
    "pin",
)

PRNG_FUNCS = {
    "random",
    "randint",
    "randrange",
    "choice",
    "choices",
    "sample",
    "getrandbits",
    "randbytes",
    "uniform",
}

JWT_ASYMMETRIC_ALGOS: dict[str, str] = {
    "RS256": "RSA",
    "RS384": "RSA",
    "RS512": "RSA",
    "PS256": "RSA",
    "PS384": "RSA",
    "PS512": "RSA",
    "ES256": "ECDSA",
    "ES384": "ECDSA",
    "ES512": "ECDSA",
    "EdDSA": "Ed25519",
}


def _has_sensitive_keyword(text: str) -> bool:
    lower = text.lower()
    return any(kw in lower for kw in SENSITIVE_KEYWORDS)


def _extract_int_kwarg_or_arg(node: ast.Call, kw_name: str, pos_index: int) -> int | None:
    for kw in node.keywords:
        if kw.arg == kw_name and isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, int):
            return kw.value.value
    if len(node.args) > pos_index:
        arg = node.args[pos_index]
        if isinstance(arg, ast.Constant) and isinstance(arg.value, int):
            return arg.value
    return None


def _extract_str_kwarg(node: ast.Call, kw_name: str) -> str | None:
    for kw in node.keywords:
        if kw.arg == kw_name and isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, str):
            return kw.value.value
    return None


def _get_call_name(node: ast.Call) -> tuple[str | None, str | None]:
    """Return (object_or_module, method_or_func_name) for a Call node."""
    func = node.func
    if isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name):
        return func.value.id, func.attr
    if isinstance(func, ast.Name):
        return None, func.id
    return None, None


class _PythonCryptoVisitor(ast.NodeVisitor):
    def __init__(self, path: Path, context: ContextType) -> None:
        self.path = path
        self.context = context
        self.findings: list[RawFinding] = []
        self.imported_random_module: set[str] = set()
        self.imported_random_funcs: set[str] = set()
        self.imported_rsa: set[str] = set()
        self.imported_ec: set[str] = set()
        self.imported_dsa: set[str] = set()
        self.imported_dh: set[str] = set()
        self.imported_jwt: set[str] = set()
        self.imported_hashlib: set[str] = set()
        self._func_stack: list[str] = []
        self._assign_stack: list[str] = []

    def visit_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            as_name = alias.asname or alias.name.split(".")[0]
            if alias.name == "random":
                self.imported_random_module.add(as_name)
            elif alias.name == "rsa":
                self.imported_rsa.add(as_name)
            elif alias.name == "ecdsa":
                self.imported_ec.add(as_name)
            elif alias.name == "jwt":
                self.imported_jwt.add(as_name)
            elif alias.name == "hashlib":
                self.imported_hashlib.add(as_name)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        mod = node.module or ""
        for alias in node.names:
            as_name = alias.asname or alias.name
            if mod == "random" and alias.name in PRNG_FUNCS | {"seed"}:
                self.imported_random_funcs.add(as_name)
            elif "asymmetric" in mod or mod == "Crypto.PublicKey":
                if alias.name.lower() == "rsa":
                    self.imported_rsa.add(as_name)
                elif alias.name.lower() in {"ec", "ecc"}:
                    self.imported_ec.add(as_name)
                elif alias.name.lower() == "dsa":
                    self.imported_dsa.add(as_name)
                elif alias.name.lower() == "dh":
                    self.imported_dh.add(as_name)

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        self._func_stack.append(node.name)
        self.generic_visit(node)
        self._func_stack.pop()

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        self._func_stack.append(node.name)
        self.generic_visit(node)
        self._func_stack.pop()

    def visit_Assign(self, node: ast.Assign) -> None:
        targets = [t.id for t in node.targets if isinstance(t, ast.Name)]
        self._assign_stack.extend(targets)
        self.generic_visit(node)
        for _ in targets:
            self._assign_stack.pop()

    def _emit(
        self,
        asset_type: AssetType,
        algorithm: str,
        line: int,
        summary: str,
        key_size: int | None = None,
    ) -> None:
        self.findings.append(
            RawFinding(
                scanner="python_ast_scanner",
                asset_type=asset_type,
                algorithm=algorithm,
                key_size=key_size,
                location=str(self.path),
                line=line,
                context=self.context,
                summary=summary,
            )
        )

    def visit_Call(self, node: ast.Call) -> None:
        obj, func_name = _get_call_name(node)

        # 1. RSA key generation
        if obj in self.imported_rsa and func_name in {"generate_private_key", "generate"}:
            key_size = _extract_int_kwarg_or_arg(node, "key_size", 0)
            self._emit(
                AssetType.ALGORITHM,
                "RSA",
                node.lineno,
                f"RSA key generation detected ({key_size or '?'} bits)",
                key_size=key_size,
            )

        # 2. EC / ECC key generation
        elif obj in self.imported_ec and func_name in {"generate_private_key", "generate"}:
            self._emit(
                AssetType.ALGORITHM,
                "ECDSA",
                node.lineno,
                "Elliptic-curve key generation detected",
            )

        # 3. DSA / DH key generation
        elif obj in self.imported_dsa and func_name in {"generate_private_key", "generate"}:
            key_size = _extract_int_kwarg_or_arg(node, "key_size", 0)
            self._emit(AssetType.ALGORITHM, "DSA", node.lineno, "DSA key generation detected", key_size=key_size)
        elif obj in self.imported_dh and func_name == "generate_parameters":
            key_size = _extract_int_kwarg_or_arg(node, "key_size", 1)
            self._emit(AssetType.ALGORITHM, "DH", node.lineno, "Diffie-Hellman parameters detected", key_size=key_size)

        # 4. JWT asymmetric signing/verification
        elif obj in self.imported_jwt and func_name in {"encode", "decode"}:
            alg = _extract_str_kwarg(node, "algorithm")
            if alg and alg in JWT_ASYMMETRIC_ALGOS:
                self._emit(
                    AssetType.ALGORITHM,
                    JWT_ASYMMETRIC_ALGOS[alg],
                    node.lineno,
                    f"JWT {func_name} uses quantum-vulnerable algorithm {alg}",
                )

        # 5. Broken hashes (MD5 / SHA-1)
        elif obj in self.imported_hashlib and func_name in {"md5", "sha1"}:
            self._emit(
                AssetType.ALGORITHM,
                func_name.upper(),
                node.lineno,
                f"Classically broken hash function hashlib.{func_name}()",
            )

        # 6. Contextual PRNG / Entropy audit
        elif (obj in self.imported_random_module and func_name in PRNG_FUNCS | {"seed"}) or (
            obj is None and func_name in self.imported_random_funcs
        ):
            if func_name == "seed" and node.args and isinstance(node.args[0], ast.Constant):
                self._emit(
                    AssetType.RANDOMNESS,
                    "MT19937-FixedSeed",
                    node.lineno,
                    f"Constant seed passed to random.seed({node.args[0].value!r}) makes PRNG deterministic",
                )
            elif func_name in PRNG_FUNCS:
                if self._func_stack:
                    ctx_strings = [*self._func_stack, *self._assign_stack]
                else:
                    ctx_strings = [self.path.name, *self._assign_stack]
                if any(_has_sensitive_keyword(s) for s in ctx_strings):
                    self._emit(
                        AssetType.RANDOMNESS,
                        "MT19937",
                        node.lineno,
                        f"Non-cryptographic PRNG random.{func_name}() used in security-sensitive context",
                    )

        self.generic_visit(node)


def scan_python_ast(target: Path) -> list[RawFinding]:
    """Scan a Python file or directory using the standard-library AST."""
    if not target.exists():
        return []

    files: list[Path] = []
    if target.is_file() and target.suffix == ".py":
        files = [target]
    elif target.is_dir():
        for path in target.rglob("*.py"):
            if any(part in SKIP_DIRS for part in path.parts):
                continue
            if path.is_file():
                files.append(path)

    findings: list[RawFinding] = []
    for file_path in sorted(files):
        try:
            source = file_path.read_text(encoding="utf-8")
            tree = ast.parse(source, filename=str(file_path))
        except (OSError, SyntaxError, UnicodeDecodeError):
            continue

        visitor = _PythonCryptoVisitor(file_path, _infer_context(file_path))
        visitor.visit(tree)
        findings.extend(visitor.findings)

    return findings
