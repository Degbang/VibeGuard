"""CWE-89: Improper Neutralization of Special Elements used in an SQL Command.

Flags a call to a SQL execution API whose SQL argument is assembled at
runtime instead of being a constant with bound parameters: concatenation
with a non-constant value, ``String.format``/``String.join``,
``.formatted()``/``.concat()``, a ``StringBuilder``/``StringBuffer`` with
non-constant appends, or a local variable built in one of those ways.
Replaced CWE-1035 as the fifth target category on 2026-10-28 (see
IMPLEMENTATION_LOG.md for the measured reason).

Same coarse, pattern-based philosophy as the other rule modules: this is
a candidate signal, not taint analysis. It does not prove that request
input reaches the string, only that the SQL text is not fixed at compile
time - the shape every classic injection takes and that parameterised
queries never need. Deliberate limits, stated rather than implied away:

- Only local variables of the same method are followed, at most three
  assignments deep. A field, a parameter used as the whole query, or a
  helper method that returns SQL is not followed, so SQL built elsewhere
  is a false negative.
- Upper-snake-case names (``TABLE_NAME``) are treated as constants by
  Java convention, without checking that they are ``static final``.
- A local variable or parameter declared as a number or boolean
  (``int``, ``Integer``, ``long``, ``BigDecimal``...) is treated as safe:
  its text can never contain SQL syntax. A value of unknown type - a
  method call such as ``pet.getId()``, or a ``String`` holding an id - is
  still flagged, because the rule cannot see what it holds (found on
  spring-petclinic-rest, 2026-10-28).
- An ``ORDER BY`` column checked against an allowlist before being
  concatenated is still flagged - the check is invisible to this rule,
  and the message asks the reader to verify.
- SQL in annotations (``@Query``) and in MyBatis XML is out of scope;
  annotation values are compile-time constants anyway.

Both parser paths are implemented (Section 1 of CLAUDE.md): javalang
first, Tree-sitter when javalang could not parse the file.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path

import javalang
from tree_sitter import Node

from vibeguard.layer1_static._java_literals import decode_java_string_literal
from vibeguard.layer1_static._tree_sitter_java import (
    child_by_field as ts_child_by_field,
)
from vibeguard.layer1_static._tree_sitter_java import (
    named_children as ts_named_children,
)
from vibeguard.layer1_static._tree_sitter_java import (
    node_line as ts_node_line,
)
from vibeguard.layer1_static._tree_sitter_java import (
    node_text as ts_node_text,
)
from vibeguard.layer1_static._tree_sitter_java import (
    string_literal_value as ts_string_literal_value,
)
from vibeguard.layer1_static._tree_sitter_java import (
    walk as ts_walk,
)
from vibeguard.layer1_static.ast_parser import ParsedFile
from vibeguard.layer1_static.rules._finding import Finding

CWE_ID = "CWE-89"

# Calls whose first argument is always SQL or JPQL text: JDBC Statement and
# Connection, JPA EntityManager, Hibernate Session, Spring JdbcTemplate.
_SQL_SINKS = frozenset(
    {
        "executeQuery",
        "executeUpdate",
        "executeLargeUpdate",
        "addBatch",
        "prepareStatement",
        "prepareCall",
        "nativeSQL",
        "createQuery",
        "createNativeQuery",
        "createSQLQuery",
        "createMutationQuery",
        "createNativeMutationQuery",
        "createSelectionQuery",
        "queryForObject",
        "queryForList",
        "queryForMap",
        "queryForRowSet",
        "queryForStream",
        "batchUpdate",
    }
)
# Generic names that also take SQL first (JdbcTemplate.query/update/execute,
# JdbcClient/DatabaseClient.sql, Panache find/list/stream/count/delete) but
# are common outside SQL too, so they are flagged only when the string's
# literal parts look like SQL.
_AMBIGUOUS_SQL_SINKS = frozenset(
    {"execute", "query", "update", "sql", "find", "list", "stream", "count", "delete"}
)
_ALL_SINKS = _SQL_SINKS | _AMBIGUOUS_SQL_SINKS
# SQL *structure*, not single keywords: a word like "from" or "where" alone also
# appears in plain English passed to a generic call such as audit.execute(...).
# Literal fragments are joined with newlines, so each fragment end is a "$".
# The DDL/DCL patterns were added after the WebGoat review found
# ``jdbcTemplate.execute("CREATE SCHEMA \"" + username + ...)`` missed
# (2026-10-28).
_SQL_TEXT = re.compile(
    r"\bselect\b[\s\S]*\bfrom\b"
    r"|\binsert\s+into\b|\bupdate\s+\S+\s+set\b|\bdelete\s+from\b"
    r"|\b(order|group)\s+by\b"
    r"|\bwhere\b[\s\S]*(=|<>|<|>|\blike\b|\bin\b)"
    r"|(=|<>|<|>|\blike)\s*'?\s*$"
    r"|\b(create|alter|drop|truncate)\s+(schema|table|user|index|view|database|sequence)\b"
    r"|\bset\s+(schema|search_path|role)\b|\b(grant|revoke)\s+\w+[\s\S]*\bon\b",
    re.IGNORECASE | re.MULTILINE,
)
_CONSTANT_NAME = re.compile(r"^[A-Z][A-Z0-9_]*$")
_STRING_BUILDERS = frozenset({"StringBuilder", "StringBuffer"})
# Declared types whose text can never carry SQL syntax. ``char`` is left out
# on purpose: a single character can be a quote.
_NON_INJECTABLE_TYPES = frozenset(
    {
        "int",
        "long",
        "short",
        "byte",
        "double",
        "float",
        "boolean",
        "Integer",
        "Long",
        "Short",
        "Byte",
        "Double",
        "Float",
        "Boolean",
        "BigDecimal",
        "BigInteger",
    }
)
_BUILDER_APPENDS = frozenset({"append", "insert"})
_MAX_LOCAL_DEPTH = 3
_TREE_SITTER_LITERALS = frozenset(
    {
        "string_literal",
        "character_literal",
        "decimal_integer_literal",
        "hex_integer_literal",
        "decimal_floating_point_literal",
        "true",
        "false",
        "null_literal",
    }
)

_MESSAGE = (
    "SQL passed to '{sink}' is built at runtime ({how}) - if any part comes from "
    "request input, the query is injectable; pass values as bound parameters "
    "(? or :name placeholders) instead of building the SQL string"
)


@dataclass
class _LocalValues:
    """What one method assigns and appends to each of its local variables.

    Holds javalang nodes or Tree-sitter nodes, never both: each parser path
    builds its own. ``source`` is only set on the Tree-sitter path, which
    needs the file bytes to read node text.
    """

    assigned: dict[str, list[object]] = field(default_factory=dict)
    appended: dict[str, list[object]] = field(default_factory=dict)
    builders: set[str] = field(default_factory=set)
    typed_safe: set[str] = field(default_factory=set)
    source: bytes = b""


_NonConstant = Callable[[object, _LocalValues, int], bool]


def detect_in_java(parsed_file: ParsedFile) -> tuple[Finding, ...]:
    """Find SQL execution calls whose SQL text is assembled at runtime.

    Args:
        parsed_file: A Layer 1 parse result. A file that failed to parse
            (no tree on either parser path) yields no findings; that
            failure is already reported by the parse report.

    Returns:
        One finding per flagged call, deduplicated by line and call.
    """
    if parsed_file.tree_sitter is not None:
        return _detect_in_tree_sitter_java(parsed_file)
    if parsed_file.tree is None:
        return ()
    this_qualifiers = _javalang_this_qualifiers(parsed_file.tree)
    findings: dict[tuple[int | None, str], Finding] = {}
    for owner in _javalang_bodies(parsed_file.tree):
        values = _javalang_local_values(owner)
        for _path, call in owner.filter(javalang.tree.MethodInvocation):
            finding = _check_javalang_call(parsed_file.path, call, values, this_qualifiers)
            if finding is not None:
                findings.setdefault((finding.line, finding.identifier), finding)
    return tuple(findings.values())


# --- shared by both parser paths -------------------------------------------


def _is_non_constant_name(
    name: str, values: _LocalValues, depth: int, is_non_constant: _NonConstant
) -> bool:
    """Whether a bare name refers to a value not fixed at compile time.

    An unknown name (a parameter, a field, a lambda argument) counts as
    non-constant: it is exactly the shape an injected value takes. A local
    variable is constant only if everything assigned or appended to it is.
    """
    if _CONSTANT_NAME.match(name) or name in values.typed_safe:
        return False
    contributions = values.assigned.get(name, []) + values.appended.get(name, [])
    if not contributions or depth >= _MAX_LOCAL_DEPTH:
        return True
    return any(is_non_constant(value, values, depth + 1) for value in contributions)


def _builder_has_non_constant_append(
    name: str, values: _LocalValues, depth: int, is_non_constant: _NonConstant
) -> bool:
    if name not in values.builders:
        return False
    contributions = values.assigned.get(name, []) + values.appended.get(name, [])
    return any(is_non_constant(value, values, depth) for value in contributions)


def _looks_like_sql(texts: Sequence[str]) -> bool:
    return _SQL_TEXT.search("\n".join(texts)) is not None


def _sink_name(qualifier: str | None, member: str) -> str:
    if not qualifier:
        return member
    return f"{qualifier.split('.')[-1]}.{member}"


def _finding(file_path: Path, line: int | None, sink: str, how: str) -> Finding:
    return Finding(
        cwe_id=CWE_ID,
        file_path=file_path,
        line=line,
        identifier=sink,
        message=_MESSAGE.format(sink=sink, how=how),
    )


# --- javalang path -----------------------------------------------------------


def _javalang_bodies(tree: javalang.tree.CompilationUnit) -> Iterator[javalang.ast.Node]:
    for node_type in (javalang.tree.MethodDeclaration, javalang.tree.ConstructorDeclaration):
        for _path, node in tree.filter(node_type):
            yield node


def _javalang_this_qualifiers(tree: javalang.tree.CompilationUnit) -> dict[int, str]:
    """Map each ``this.field.call()`` invocation to its field name.

    javalang represents ``this.jdbcTemplate.query(...)`` as a ``This`` node
    whose selectors are the field reference and then the call, with no
    qualifier on the call itself.
    """
    qualifiers: dict[int, str] = {}
    for _path, this_node in tree.filter(javalang.tree.This):
        selectors = this_node.selectors or []
        for previous, selector in zip(selectors, selectors[1:], strict=False):
            if isinstance(selector, javalang.tree.MethodInvocation) and isinstance(
                previous, javalang.tree.MemberReference
            ):
                qualifiers[id(selector)] = previous.member
    return qualifiers


def _javalang_local_values(owner: javalang.ast.Node) -> _LocalValues:
    values = _LocalValues()
    for parameter in getattr(owner, "parameters", None) or []:
        if _javalang_is_non_injectable_type(parameter.type):
            values.typed_safe.add(parameter.name)
    for _path, declaration in owner.filter(javalang.tree.LocalVariableDeclaration):
        declared_type = getattr(declaration.type, "name", "")
        for declarator in declaration.declarators:
            if _javalang_is_non_injectable_type(declaration.type):
                values.typed_safe.add(declarator.name)
            initializer = declarator.initializer
            created_type = getattr(getattr(initializer, "type", None), "name", "")
            if declared_type in _STRING_BUILDERS or (
                isinstance(initializer, javalang.tree.ClassCreator)
                and created_type in _STRING_BUILDERS
            ):
                values.builders.add(declarator.name)
            if initializer is not None:
                values.assigned.setdefault(declarator.name, []).append(initializer)
    for _path, assignment in owner.filter(javalang.tree.Assignment):
        target = assignment.expressionl
        if not isinstance(target, javalang.tree.MemberReference) or target.qualifier:
            continue
        bucket = values.appended if assignment.type == "+=" else values.assigned
        bucket.setdefault(target.member, []).append(assignment.value)
    for _path, call in owner.filter(javalang.tree.MethodInvocation):
        if call.member in _BUILDER_APPENDS and call.qualifier and call.arguments:
            values.appended.setdefault(call.qualifier, []).append(call.arguments[-1])
    return values


def _javalang_is_non_injectable_type(type_node: object) -> bool:
    if getattr(type_node, "dimensions", None):
        return False
    return getattr(type_node, "name", "") in _NON_INJECTABLE_TYPES


def _check_javalang_call(
    file_path: Path,
    call: javalang.tree.MethodInvocation,
    values: _LocalValues,
    this_qualifiers: Mapping[int, str],
) -> Finding | None:
    if call.member not in _ALL_SINKS or not call.arguments:
        return None
    sql_argument = call.arguments[0]
    how = _javalang_dynamic_reason(sql_argument, values, 0)
    if how is None:
        return None
    if call.member in _AMBIGUOUS_SQL_SINKS and not _looks_like_sql(
        _javalang_literal_texts(sql_argument, values, 0)
    ):
        return None
    sink = _sink_name(call.qualifier or this_qualifiers.get(id(call)), call.member)
    return _finding(file_path, call.position.line if call.position else None, sink, how)


def _javalang_dynamic_reason(expr: object, values: _LocalValues, depth: int) -> str | None:
    """Why ``expr`` builds SQL text at runtime, or ``None`` if it does not."""
    selector_reason = _javalang_selector_reason(expr, values, depth)
    if selector_reason is not None:
        return selector_reason
    if isinstance(expr, javalang.tree.BinaryOperation):
        if expr.operator == "+" and _javalang_is_non_constant(expr, values, depth):
            return "string concatenation"
        return None
    if isinstance(expr, javalang.tree.MethodInvocation):
        return _javalang_call_reason(expr, values, depth)
    if isinstance(expr, javalang.tree.ClassCreator):
        return _javalang_builder_chain_reason(expr, values, depth)
    if isinstance(expr, javalang.tree.MemberReference) and not expr.qualifier:
        if _CONSTANT_NAME.match(expr.member) or depth >= _MAX_LOCAL_DEPTH:
            return None
        for value in values.assigned.get(expr.member, []):
            reason = _javalang_dynamic_reason(value, values, depth + 1)
            if reason is not None:
                return f"variable '{expr.member}' built by {reason}"
        if any(
            _javalang_is_non_constant(value, values, depth + 1)
            for value in values.appended.get(expr.member, [])
        ):
            return f"variable '{expr.member}' built by appending"
    return None


def _javalang_selector_reason(expr: object, values: _LocalValues, depth: int) -> str | None:
    """``"...".formatted(x)``, ``"...".concat(x)`` or ``sql.formatted(x)``."""
    for selector in getattr(expr, "selectors", None) or []:
        if not isinstance(selector, javalang.tree.MethodInvocation):
            continue
        if selector.member == "formatted" and selector.arguments:
            return "formatted()"
        if selector.member == "concat" and any(
            _javalang_is_non_constant(argument, values, depth) for argument in selector.arguments
        ):
            return "concat()"
    return None


def _javalang_call_reason(
    call: javalang.tree.MethodInvocation, values: _LocalValues, depth: int
) -> str | None:
    if call.qualifier == "String" and call.member == "format" and len(call.arguments) > 1:
        return "String.format"
    if call.qualifier == "String" and call.member == "join":
        if any(_javalang_is_non_constant(argument, values, depth) for argument in call.arguments):
            return "String.join"
        return None
    if call.member == "toString" and call.qualifier:
        if _builder_has_non_constant_append(
            call.qualifier, values, depth, _javalang_is_non_constant
        ):
            return f"StringBuilder '{call.qualifier}'"
    return None


def _javalang_builder_chain_reason(
    creator: javalang.tree.ClassCreator, values: _LocalValues, depth: int
) -> str | None:
    """``new StringBuilder(...).append(x)...toString()`` in one expression."""
    if getattr(creator.type, "name", "") not in _STRING_BUILDERS:
        return None
    selectors = creator.selectors or []
    if not any(getattr(selector, "member", None) == "toString" for selector in selectors):
        return None
    contributions = list(creator.arguments or []) + [
        selector.arguments[-1]
        for selector in selectors
        if isinstance(selector, javalang.tree.MethodInvocation)
        and selector.member in _BUILDER_APPENDS
        and selector.arguments
    ]
    if any(_javalang_is_non_constant(value, values, depth) for value in contributions):
        return "StringBuilder"
    return None


def _javalang_is_non_constant(expr: object, values: _LocalValues, depth: int) -> bool:
    """Whether ``expr`` carries a value not fixed at compile time."""
    if _javalang_selector_reason(expr, values, depth) is not None:
        return True
    if isinstance(expr, javalang.tree.Literal):
        return False
    if isinstance(expr, javalang.tree.BinaryOperation):
        return _javalang_is_non_constant(expr.operandl, values, depth) or _javalang_is_non_constant(
            expr.operandr, values, depth
        )
    if isinstance(expr, javalang.tree.TernaryExpression):
        return _javalang_is_non_constant(expr.if_true, values, depth) or _javalang_is_non_constant(
            expr.if_false, values, depth
        )
    if isinstance(expr, javalang.tree.MemberReference) and not expr.qualifier:
        return _is_non_constant_name(expr.member, values, depth, _javalang_is_non_constant)
    if isinstance(expr, javalang.tree.MemberReference):
        return not _CONSTANT_NAME.match(expr.member)
    return True


def _javalang_literal_texts(expr: object, values: _LocalValues, depth: int) -> list[str]:
    """Every string-literal fragment that contributes to ``expr``'s text."""
    if not isinstance(expr, javalang.ast.Node):
        return []
    texts: list[str] = []
    for _path, node in expr.filter(javalang.ast.Node):
        if isinstance(node, javalang.tree.Literal):
            decoded = decode_java_string_literal(node.value)
            if decoded is not None:
                texts.append(decoded)
        elif depth < _MAX_LOCAL_DEPTH:
            # A bare variable, or the qualifier of a call on one (``sb`` in
            # ``sb.toString()``, which javalang keeps as a plain string).
            name = _javalang_local_name(node)
            for value in values.assigned.get(name, []) + values.appended.get(name, []):
                texts.extend(_javalang_literal_texts(value, values, depth + 1))
    return texts


def _javalang_local_name(node: object) -> str:
    if isinstance(node, javalang.tree.MemberReference) and not node.qualifier:
        return str(node.member)
    if isinstance(node, javalang.tree.MethodInvocation) and node.qualifier:
        return str(node.qualifier)
    return ""


# --- Tree-sitter fallback path -----------------------------------------------


def _detect_in_tree_sitter_java(parsed_file: ParsedFile) -> tuple[Finding, ...]:
    """Tree-sitter fallback counterpart to the javalang path in ``detect_in_java``."""
    parsed = parsed_file.tree_sitter
    if parsed is None:
        return ()
    findings: dict[tuple[int | None, str], Finding] = {}
    for owner in ts_walk(parsed.tree.root_node):
        if owner.type not in ("method_declaration", "constructor_declaration"):
            continue
        body = ts_child_by_field(owner, "body")
        if body is None:
            continue
        values = _tree_sitter_local_values(parsed.source, body)
        _record_tree_sitter_parameters(owner, values)
        for node in ts_walk(body):
            if node.type != "method_invocation":
                continue
            finding = _check_tree_sitter_call(parsed_file.path, node, values)
            if finding is not None:
                findings.setdefault((finding.line, finding.identifier), finding)
    return tuple(findings.values())


def _tree_sitter_local_values(source: bytes, body: Node) -> _LocalValues:
    values = _LocalValues(source=source)
    for node in ts_walk(body):
        if node.type == "local_variable_declaration":
            _record_tree_sitter_declaration(node, values)
        elif node.type == "assignment_expression":
            left = ts_child_by_field(node, "left")
            right = ts_child_by_field(node, "right")
            operator = ts_child_by_field(node, "operator")
            if left is None or right is None or left.type != "identifier":
                continue
            plus_assign = operator is not None and _text(values, operator) == "+="
            bucket = values.appended if plus_assign else values.assigned
            bucket.setdefault(_text(values, left), []).append(right)
        elif node.type == "method_invocation":
            name = ts_child_by_field(node, "name")
            target = ts_child_by_field(node, "object")
            arguments = _tree_sitter_arguments(node)
            if name is None or target is None or target.type != "identifier" or not arguments:
                continue
            if _text(values, name) in _BUILDER_APPENDS:
                values.appended.setdefault(_text(values, target), []).append(arguments[-1])
    return values


def _record_tree_sitter_parameters(owner: Node, values: _LocalValues) -> None:
    parameters = ts_child_by_field(owner, "parameters")
    for parameter in ts_named_children(parameters) if parameters is not None else ():
        type_node = ts_child_by_field(parameter, "type")
        name_node = ts_child_by_field(parameter, "name")
        if type_node is None or name_node is None:
            continue
        if _text(values, type_node) in _NON_INJECTABLE_TYPES:
            values.typed_safe.add(_text(values, name_node))


def _record_tree_sitter_declaration(declaration: Node, values: _LocalValues) -> None:
    type_node = ts_child_by_field(declaration, "type")
    declared_type = _text(values, type_node) if type_node is not None else ""
    for declarator in ts_named_children(declaration):
        if declarator.type != "variable_declarator":
            continue
        name_node = ts_child_by_field(declarator, "name")
        if name_node is None:
            continue
        name = _text(values, name_node)
        if declared_type in _NON_INJECTABLE_TYPES:
            values.typed_safe.add(name)
        value = ts_child_by_field(declarator, "value")
        if declared_type in _STRING_BUILDERS or (
            value is not None
            and value.type == "object_creation_expression"
            and _tree_sitter_created_type(value, values) in _STRING_BUILDERS
        ):
            values.builders.add(name)
        if value is not None:
            values.assigned.setdefault(name, []).append(value)


def _check_tree_sitter_call(file_path: Path, call: Node, values: _LocalValues) -> Finding | None:
    name_node = ts_child_by_field(call, "name")
    arguments = _tree_sitter_arguments(call)
    if name_node is None or not arguments:
        return None
    member = _text(values, name_node)
    if member not in _ALL_SINKS:
        return None
    how = _tree_sitter_dynamic_reason(arguments[0], values, 0)
    if how is None:
        return None
    if member in _AMBIGUOUS_SQL_SINKS and not _looks_like_sql(
        _tree_sitter_literal_texts(arguments[0], values, 0)
    ):
        return None
    sink = _sink_name(_tree_sitter_qualifier(call, values), member)
    return _finding(file_path, ts_node_line(call), sink, how)


def _tree_sitter_dynamic_reason(node: object, values: _LocalValues, depth: int) -> str | None:
    """Tree-sitter counterpart to ``_javalang_dynamic_reason``."""
    if not isinstance(node, Node):
        return None
    node = _unwrap_parentheses(node)
    if node.type == "binary_expression":
        operator = ts_child_by_field(node, "operator")
        if (
            operator is not None
            and _text(values, operator) == "+"
            and _tree_sitter_is_non_constant(node, values, depth)
        ):
            return "string concatenation"
        return None
    if node.type == "method_invocation":
        return _tree_sitter_call_reason(node, values, depth)
    if node.type == "identifier":
        name = _text(values, node)
        if _CONSTANT_NAME.match(name) or depth >= _MAX_LOCAL_DEPTH:
            return None
        for value in values.assigned.get(name, []):
            reason = _tree_sitter_dynamic_reason(value, values, depth + 1)
            if reason is not None:
                return f"variable '{name}' built by {reason}"
        if any(
            _tree_sitter_is_non_constant(value, values, depth + 1)
            for value in values.appended.get(name, [])
        ):
            return f"variable '{name}' built by appending"
    return None


def _tree_sitter_call_reason(call: Node, values: _LocalValues, depth: int) -> str | None:
    name_node = ts_child_by_field(call, "name")
    member = _text(values, name_node) if name_node is not None else ""
    target = ts_child_by_field(call, "object")
    target_text = _text(values, target) if target is not None else ""
    arguments = _tree_sitter_arguments(call)
    if member == "formatted" and arguments:
        return "formatted()"
    if member == "concat" and any(
        _tree_sitter_is_non_constant(a, values, depth) for a in arguments
    ):
        return "concat()"
    if target_text == "String" and member == "format" and len(arguments) > 1:
        return "String.format"
    if target_text == "String" and member == "join":
        if any(_tree_sitter_is_non_constant(a, values, depth) for a in arguments):
            return "String.join"
        return None
    if member == "toString" and target is not None:
        if target.type == "identifier" and _builder_has_non_constant_append(
            target_text, values, depth, _tree_sitter_is_non_constant
        ):
            return f"StringBuilder '{target_text}'"
        if _tree_sitter_builder_chain_is_dynamic(target, values, depth):
            return "StringBuilder"
    return None


def _tree_sitter_builder_chain_is_dynamic(node: Node, values: _LocalValues, depth: int) -> bool:
    """``new StringBuilder(...).append(x)...`` below a ``.toString()`` call."""
    contributions: list[Node] = []
    current: Node | None = node
    while current is not None and current.type == "method_invocation":
        name_node = ts_child_by_field(current, "name")
        arguments = _tree_sitter_arguments(current)
        if name_node is None or _text(values, name_node) not in _BUILDER_APPENDS:
            return False
        if arguments:
            contributions.append(arguments[-1])
        current = ts_child_by_field(current, "object")
    if current is None or current.type != "object_creation_expression":
        return False
    if _tree_sitter_created_type(current, values) not in _STRING_BUILDERS:
        return False
    contributions.extend(_tree_sitter_arguments(current))
    return any(_tree_sitter_is_non_constant(value, values, depth) for value in contributions)


def _tree_sitter_is_non_constant(node: object, values: _LocalValues, depth: int) -> bool:
    """Tree-sitter counterpart to ``_javalang_is_non_constant``."""
    if not isinstance(node, Node):
        return True
    node = _unwrap_parentheses(node)
    if node.type in _TREE_SITTER_LITERALS:
        return False
    if node.type == "binary_expression":
        return _tree_sitter_is_non_constant(
            ts_child_by_field(node, "left"), values, depth
        ) or _tree_sitter_is_non_constant(ts_child_by_field(node, "right"), values, depth)
    if node.type == "ternary_expression":
        return _tree_sitter_is_non_constant(
            ts_child_by_field(node, "consequence"), values, depth
        ) or _tree_sitter_is_non_constant(ts_child_by_field(node, "alternative"), values, depth)
    if node.type == "identifier":
        return _is_non_constant_name(
            _text(values, node), values, depth, _tree_sitter_is_non_constant
        )
    if node.type == "field_access":
        field_node = ts_child_by_field(node, "field")
        return field_node is None or not _CONSTANT_NAME.match(_text(values, field_node))
    return True


def _tree_sitter_literal_texts(node: object, values: _LocalValues, depth: int) -> list[str]:
    """Tree-sitter counterpart to ``_javalang_literal_texts``."""
    if not isinstance(node, Node):
        return []
    texts: list[str] = []
    for descendant in ts_walk(node):
        if descendant.type == "string_literal":
            decoded = ts_string_literal_value(values.source, descendant)
            if decoded is not None:
                texts.append(decoded)
        elif descendant.type == "identifier" and depth < _MAX_LOCAL_DEPTH:
            name = _text(values, descendant)
            for value in values.assigned.get(name, []) + values.appended.get(name, []):
                texts.extend(_tree_sitter_literal_texts(value, values, depth + 1))
    return texts


def _tree_sitter_qualifier(call: Node, values: _LocalValues) -> str | None:
    target = ts_child_by_field(call, "object")
    if target is None:
        return None
    if target.type == "identifier":
        return _text(values, target)
    if target.type == "field_access":
        field_node = ts_child_by_field(target, "field")
        return _text(values, field_node) if field_node is not None else None
    return None


def _tree_sitter_created_type(creation: Node, values: _LocalValues) -> str:
    type_node = ts_child_by_field(creation, "type")
    return _text(values, type_node) if type_node is not None else ""


def _tree_sitter_arguments(call: Node) -> tuple[Node, ...]:
    arguments = ts_child_by_field(call, "arguments")
    return ts_named_children(arguments) if arguments is not None else ()


def _unwrap_parentheses(node: Node) -> Node:
    while node.type == "parenthesized_expression" and node.named_children:
        node = node.named_children[0]
    return node


def _text(values: _LocalValues, node: Node) -> str:
    return ts_node_text(values.source, node).strip()
