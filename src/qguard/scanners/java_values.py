"""Resolve string arguments used by Java cryptographic factories."""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import NamedTuple

from tree_sitter import Node, Parser

_COMMENTS = {"line_comment", "block_comment"}
_QUALIFIED_NAME_NODES = _COMMENTS | {"scoped_identifier", "scoped_type_identifier", "field_access"}
TYPE_DECLARATIONS = {
    "class_declaration",
    "interface_declaration",
    "enum_declaration",
    "record_declaration",
    "annotation_type_declaration",
}
_METHOD_DECLARATIONS = {"method_declaration", "constructor_declaration"}
_STRING_TYPES = {"String", "java.lang.String"}
_MAX_ALGORITHM_LENGTH = 256


def node_text(node: Node | None) -> str:
    return (node.text or b"").decode("utf-8", errors="replace") if node is not None else ""


def code_children(node: Node | None) -> list[Node]:
    return [child for child in node.named_children if child.type not in _COMMENTS] if node is not None else []


def walk(node: Node) -> Iterator[Node]:
    pending = [node]
    while pending:
        current = pending.pop()
        yield current
        pending.extend(reversed(current.named_children))


def qualified_name(node: Node | None) -> str:
    if node is None:
        return ""
    parts = []
    for child in walk(node):
        if child.type in {"identifier", "type_identifier"}:
            parts.append(node_text(child))
        elif child.type not in _QUALIFIED_NAME_NODES:
            return ""
    return ".".join(parts)


def _name(node: Node) -> str:
    return node_text(node.child_by_field_name("name"))


def _modifiers(node: Node) -> set[str]:
    modifiers = next((child for child in node.named_children if child.type == "modifiers"), None)
    return {child.type for child in modifiers.children} if modifiers is not None else set()


def _enclosing_type(node: Node) -> Node | None:
    while (node := node.parent) is not None:
        if node.type in TYPE_DECLARATIONS:
            return node
        if node.type == "class_body" and node.parent is not None and node.parent.type not in TYPE_DECLARATIONS:
            return None  # Anonymous class.
    return None


def _enclosing_method(node: Node) -> Node | None:
    while (node := node.parent) is not None:
        if node.type in _METHOD_DECLARATIONS:
            return node
        if node.type in TYPE_DECLARATIONS or node.type == "class_body":
            return None
    return None


@dataclass
class JavaImports:
    package: str = ""
    types: dict[str, str] = field(default_factory=dict)
    wildcard_packages: set[str] = field(default_factory=lambda: {"java.lang"})
    static_members: set[str] = field(default_factory=set)
    static_wildcards: set[str] = field(default_factory=set)


def read_imports(root: Node) -> JavaImports:
    imports = JavaImports()
    for node in root.named_children:
        if node.type == "package_declaration":
            name = next(
                (child for child in node.named_children if child.type in {"identifier", "scoped_identifier"}), None
            )
            imports.package = qualified_name(name)
        if node.type != "import_declaration":
            continue
        children = code_children(node)
        if not children:
            continue
        name = qualified_name(children[0])
        wildcard = children[-1].type == "asterisk"
        if any(child.type == "static" for child in node.children):
            (imports.static_wildcards if wildcard else imports.static_members).add(name)
        elif wildcard:
            imports.wildcard_packages.add(name)
        else:
            imports.types[name.rsplit(".", 1)[-1]] = name
    return imports


class _TypeSource(NamedTuple):
    declaration: Node
    imports: JavaImports


def _top_level_types(root: Node, imports: JavaImports) -> dict[str, _TypeSource]:
    prefix = f"{imports.package}." if imports.package else ""
    return {
        prefix + _name(node): _TypeSource(node, imports)
        for node in root.named_children
        if node.type in TYPE_DECLARATIONS
    }


class JavaSources:
    """Load constant declarations from peer source files when referenced."""

    def __init__(self, paths: list[Path], parser: Parser) -> None:
        self._parser = parser
        self._paths: dict[str, list[Path]] = defaultdict(list)
        for path in paths:
            self._paths[path.stem].append(path)
        self._cache: dict[str, _TypeSource | None] = {}

    def find_type(self, qualified: str) -> _TypeSource | None:
        if qualified not in self._cache:
            matches = []
            for path in self._paths.get(qualified.rsplit(".", 1)[-1], []):
                try:
                    source = path.read_bytes()
                except OSError:
                    continue
                root = self._parser.parse(source).root_node
                found = _top_level_types(root, read_imports(root)).get(qualified)
                if found is not None:
                    matches.append(found)
            self._cache[qualified] = matches[0] if len(matches) == 1 else None
        return self._cache[qualified]


def _field(owner: Node, name: str) -> Node | None:
    for declaration in code_children(owner.child_by_field_name("body")):
        if declaration.type in {"field_declaration", "constant_declaration"}:
            for variable in declaration.children_by_field_name("declarator"):
                if _name(variable) == name:
                    return variable
    return None


def _parameters(method: Node) -> list[Node]:
    return [
        parameter
        for parameter in code_children(method.child_by_field_name("parameters"))
        if parameter.type == "formal_parameter"
    ]


def _arguments(call: Node) -> list[Node]:
    return code_children(call.child_by_field_name("arguments"))


class _Parameter(NamedTuple):
    method: Node
    index: int


@dataclass
class _Bindings:
    parameters: dict[str, _Parameter]
    variables: dict[str, list[Node]]
    assigned: set[str]


class JavaValues:
    """Follow constant strings and explicit calls to helpers in the same class."""

    def __init__(self, root: Node, imports: JavaImports, sources: JavaSources, calls: list[Node]) -> None:
        self._imports = imports
        self._sources = sources
        self._types = _top_level_types(root, imports)
        self._calls = calls
        self._bindings: dict[Node, _Bindings] = {}
        self._methods: dict[Node, dict[str, list[Node]]] = {}
        self._callers: dict[Node, list[Node]] = {}
        self._resolved: dict[Node, str | _Parameter] = {}

    def _get_bindings(self, method: Node) -> _Bindings:
        if method not in self._bindings:
            parameters = {_name(p): _Parameter(method, i) for i, p in enumerate(_parameters(method))}
            variables = defaultdict(list)
            assigned = set()
            body = method.child_by_field_name("body")
            if body is not None:
                for node in walk(body):
                    if node.type in {
                        "variable_declarator",
                        "formal_parameter",
                        "catch_formal_parameter",
                        "enhanced_for_statement",
                        "type_pattern",
                    }:
                        variables[_name(node)].append(node)
                    elif node.type == "assignment_expression":
                        left = node.child_by_field_name("left")
                        if left is not None and left.type == "identifier":
                            assigned.add(node_text(left))
                    elif node.type == "lambda_expression":
                        declared = node.child_by_field_name("parameters")
                        if declared is not None and declared.type in {"identifier", "inferred_parameters"}:
                            for parameter in walk(declared):
                                if parameter.type == "identifier":
                                    variables[node_text(parameter)].append(parameter)
            self._bindings[method] = _Bindings(parameters, variables, assigned)
        return self._bindings[method]

    def _helper(self, call: Node) -> Node | None:
        owner = _enclosing_type(call)
        if owner is None:
            return None
        receiver = call.child_by_field_name("object")
        if receiver is not None and receiver.type != "this":
            if qualified_name(receiver) != _name(owner):
                return None
            method = _enclosing_method(call)
            if method is not None:
                bindings = self._get_bindings(method)
                if _name(owner) in bindings.variables or _name(owner) in bindings.parameters:
                    return None
            if _field(owner, _name(owner)) is not None:
                return None
        if owner not in self._methods:
            methods = defaultdict(list)
            for declaration in code_children(owner.child_by_field_name("body")):
                if declaration.type == "method_declaration":
                    methods[_name(declaration)].append(declaration)
            self._methods[owner] = methods
        arity = len(_arguments(call))
        matches = []
        for method in self._methods[owner].get(_name(call), []):
            parameters = code_children(method.child_by_field_name("parameters"))
            if any(parameter.type == "spread_parameter" for parameter in parameters):
                return None  # Leave variable-arity overload resolution to the compiler.
            if len(_parameters(method)) == arity:
                matches.append(method)
        if len(matches) != 1:
            return None
        method = matches[0]
        if _modifiers(method) & {"private", "static", "final"} or "final" in _modifiers(owner):
            return method
        return None

    def _lookup_type(self, name: str, imports: JavaImports) -> _TypeSource | None:
        if "." in name or name in imports.types:
            qualified = imports.types.get(name, name)
            return self._types.get(qualified) or self._sources.find_type(qualified)
        qualified = f"{imports.package}.{name}" if imports.package else name
        local = self._types.get(qualified) or self._sources.find_type(qualified)
        if local is not None:
            return local
        resolved = [
            match for package in imports.wildcard_packages if (match := self._sources.find_type(f"{package}.{name}"))
        ]
        return resolved[0] if len(resolved) == 1 else None

    def _constant(
        self, variable: Node, imports: JavaImports, active: frozenset[Node], *, require_static: bool = False
    ) -> str | _Parameter | None:
        declaration = variable.parent
        if declaration is None or qualified_name(declaration.child_by_field_name("type")) not in _STRING_TYPES:
            return None
        if declaration.type != "constant_declaration":
            modifiers = _modifiers(declaration)
            if "final" not in modifiers or (require_static and "static" not in modifiers):
                return None
        return self._resolve(variable.child_by_field_name("value"), imports, active)

    def _identifier(self, node: Node, imports: JavaImports, active: frozenset[Node]) -> str | _Parameter | None:
        name = node_text(node)
        method = _enclosing_method(node)
        if method is not None:
            bindings = self._get_bindings(method)
            if name in bindings.parameters:
                parameter = bindings.parameters[name]
                kind = _parameters(method)[parameter.index].child_by_field_name("type")
                return parameter if name not in bindings.assigned and qualified_name(kind) in _STRING_TYPES else None
            if name in bindings.variables:
                for local in bindings.variables[name]:
                    declaration = local.parent
                    block = declaration.parent if declaration is not None else None
                    if (
                        local.type == "variable_declarator"
                        and declaration is not None
                        and declaration.type == "local_variable_declaration"
                        and block is not None
                        and block.type == "block"
                        and block.start_byte <= node.start_byte < block.end_byte
                        and local.end_byte <= node.start_byte
                    ):
                        return self._constant(local, imports, active)
                return None
        owner = _enclosing_type(node)
        if owner is not None and (variable := _field(owner, name)) is not None:
            return self._constant(variable, imports, active)

        explicit = {member.rsplit(".", 1)[0] for member in imports.static_members if member.endswith("." + name)}
        candidates = explicit or imports.static_wildcards
        fields = []
        for candidate in candidates:
            source = self._lookup_type(candidate, imports)
            if source is not None and (variable := _field(source.declaration, name)) is not None:
                fields.append((variable, source.imports))
        if len(fields) == 1 and len(explicit) <= 1:
            variable, declaration_imports = fields[0]
            return self._constant(variable, declaration_imports, active, require_static=True)
        return None

    def _qualified_constant(self, node: Node, imports: JavaImports, active: frozenset[Node]) -> str | _Parameter | None:
        receiver = node.child_by_field_name("object")
        name = node_text(node.child_by_field_name("field"))
        owner = _enclosing_type(node)
        if receiver is not None and receiver.type == "this" and owner is not None:
            variable = _field(owner, name)
            return self._constant(variable, imports, active) if variable is not None else None
        qualifier = qualified_name(receiver)
        if not qualifier:
            return None
        first = qualifier.split(".", 1)[0]
        method = _enclosing_method(node)
        if method is not None:
            bindings = self._get_bindings(method)
            if first in bindings.variables or first in bindings.parameters:
                return None
        if owner is not None and _field(owner, first) is not None:
            return None
        source = (
            _TypeSource(owner, imports)
            if owner is not None and qualifier == _name(owner)
            else self._lookup_type(qualifier, imports)
        )
        if source is not None and (variable := _field(source.declaration, name)) is not None:
            return self._constant(variable, source.imports, active, require_static=True)
        return None

    def _return_value(self, call: Node, imports: JavaImports, active: frozenset[Node]) -> str | _Parameter | None:
        method = self._helper(call)
        if method is None or qualified_name(method.child_by_field_name("type")) not in _STRING_TYPES:
            return None
        body = code_children(method.child_by_field_name("body"))
        if len(body) != 1 or body[0].type != "return_statement":
            return None
        values = code_children(body[0])
        if len(values) != 1:
            return None
        value = self._resolve(values[0], imports, active)
        if isinstance(value, _Parameter) and value.method == method:
            return self._resolve(_arguments(call)[value.index], imports, active)
        return value

    def _resolve(
        self, node: Node | None, imports: JavaImports, active: frozenset[Node] = frozenset()
    ) -> str | _Parameter | None:
        if node is None or node in active or len(active) >= 64:
            return None
        if node not in self._resolved:
            result = self._resolve_value(node, imports, active | {node})
            if result is not None:
                self._resolved[node] = result
        return self._resolved.get(node)

    def _resolve_value(self, node: Node, imports: JavaImports, active: frozenset[Node]) -> str | _Parameter | None:
        if node.type == "string_literal" and not node.has_error:
            text = node_text(node)
            if len(text) <= _MAX_ALGORITHM_LENGTH + 2 and text.startswith('"') and not text.startswith('"""'):
                return text[1:-1]
            return None
        if node.type == "parenthesized_expression":
            children = code_children(node)
            return self._resolve(children[0], imports, active) if len(children) == 1 else None
        if node.type == "identifier":
            return self._identifier(node, imports, active)
        if node.type == "field_access":
            return self._qualified_constant(node, imports, active)
        if node.type == "method_invocation":
            return self._return_value(node, imports, active)
        if node.type == "binary_expression" and node_text(node.child_by_field_name("operator")) == "+":
            left = self._resolve(node.child_by_field_name("left"), imports, active)
            if isinstance(left, str):
                right = self._resolve(node.child_by_field_name("right"), imports, active)
                if isinstance(right, str) and len(left) + len(right) <= _MAX_ALGORITHM_LENGTH:
                    return left + right
        return None

    def _calls_to(self, method: Node) -> list[Node]:
        if method not in self._callers:
            name = _name(method)
            self._callers[method] = [
                call for call in self._calls if _name(call) == name and self._helper(call) == method
            ]
        return self._callers[method]

    def factory_arguments(self, call: Node) -> Iterator[tuple[str, Node]]:
        """Yield a known algorithm and the call site that supplies it."""
        args = _arguments(call)
        if not args:
            return
        pending = [(self._resolve(args[0], self._imports), call)]
        visited: set[_Parameter] = set()
        while pending:
            value, site = pending.pop()
            if isinstance(value, str):
                yield value, site
            elif isinstance(value, _Parameter) and value not in visited:
                visited.add(value)
                for caller in reversed(self._calls_to(value.method)):
                    argument = _arguments(caller)[value.index]
                    pending.append((self._resolve(argument, self._imports), caller))
