"""CWE-89: Improper Neutralization of Special Elements used in an SQL Command.

Flags a call to a SQL execution API whose SQL argument is assembled at
runtime instead of being a constant with bound parameters: concatenation
with a non-constant value, ``String.format``/``String.join``,
``.formatted()``/``.concat()`` with a non-constant part, a
``StringBuilder``/``StringBuffer`` with a non-constant constructor
argument or append, or a local variable built in one of those ways.
Replaced CWE-1035 as the fifth target category on 2026-10-28 (see
IMPLEMENTATION_LOG.md for the measured reason).

Same coarse, pattern-based philosophy as the other rule modules: this is
a candidate signal, not taint analysis. It does not prove that request
input reaches the string, only that the SQL text is not fixed at compile
time - the shape every classic injection takes and that parameterised
queries never need. Deliberate limits, stated rather than implied away:

- Only local variables and parameters of the same method or constructor
  are followed (through any number of assignments, with a cycle guard).
  A field, a parameter used as the whole query, SQL built in another
  method, and code in initializer blocks are not followed, so SQL built
  there is a false negative.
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
- Two identical calls on the same line produce one finding (Layer 2
  deduplicates on CWE, file, line and identifier in any case).

Both parser paths are implemented (Section 1 of CLAUDE.md): javalang
first, Tree-sitter when javalang could not parse the file. Each local
variable's properties are computed once per method (memoised), so long
assignment chains cost linear, not cubic, time (independent QA,
2026-10-28), and so do assignment cycles under a fan-out of references
(independent re-check, 2026-10-29).
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, TypeVar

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
# literal parts have SQL structure (``_looks_like_sql``).
_AMBIGUOUS_SQL_SINKS = frozenset(
    {"execute", "query", "update", "sql", "find", "list", "stream", "count", "delete"}
)
_ALL_SINKS = _SQL_SINKS | _AMBIGUOUS_SQL_SINKS

# SQL *structure*, never a lone keyword: "from" or "where" alone also appears
# in plain English passed to a generic call such as audit.execute(...).
# Literal fragments are joined with newlines, so each fragment end is a "$".
# A comparison at a fragment end needs a word and a space before it
# ("name = '"), so URLs ("?id="), LDAP filters ("(uid=") and keys
# ("session=") do not count. DDL/DCL was added after the WebGoat review
# found ``jdbcTemplate.execute("CREATE SCHEMA \\"" + username + ...)``
# missed. No pattern spans the text with ``.*``: two-part shapes ("SELECT
# ... FROM") are checked as two linear searches in ``_looks_like_sql``,
# because a single ``select[\\s\\S]*from`` backtracks quadratically.
_SQL_PHRASES = re.compile(
    r"\binsert\s+into\b|\bupdate\s+\S+\s+set\b|\bdelete\s+from\b|\b(?:order|group)\s+by\b"
    r"|\b(?:create|alter|drop|truncate)\s+(?:schema|table|user|index|view|database|sequence)\b"
    r"|\bset\s+(?:schema|search_path|role)\b"
    r"|\b\w+\s+(?:=|<>|<|>|like)\s*'?\s*$",
    re.IGNORECASE | re.MULTILINE,
)
_SQL_PAIRS = (
    (re.compile(r"\bselect\b", re.IGNORECASE), re.compile(r"\bfrom\b", re.IGNORECASE)),
    (
        re.compile(r"\bwhere\b", re.IGNORECASE),
        re.compile(r"=|<>|<|>|\blike\b|\bin\s*\(", re.IGNORECASE),
    ),
    (re.compile(r"\b(?:grant|revoke)\s+\w+", re.IGNORECASE), re.compile(r"\bon\b", re.IGNORECASE)),
)
_CONSTANT_NAME = re.compile(r"^[A-Z][A-Z0-9_]*$")
_STRING_BUILDERS = frozenset({"StringBuilder", "StringBuffer"})
_BUILDER_APPENDS = frozenset({"append", "insert"})
_STRING_JOINERS = frozenset({"formatted", "concat"})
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
_TREE_SITTER_LITERALS = frozenset(
    {
        "string_literal",
        "character_literal",
        "decimal_integer_literal",
        "hex_integer_literal",
        "octal_integer_literal",
        "binary_integer_literal",
        "decimal_floating_point_literal",
        "hex_floating_point_literal",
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

_T = TypeVar("_T")


def _take_complete(name: str, own: Any, complete: Any) -> Any:
    return complete


def _own_reason_first(name: str, own: str | None, complete: str | None) -> str | None:
    # A member's own reason is kept. Without one, the member is built from
    # the component's first name, whose reason is complete, so whether a
    # reason exists stays exact.
    if own is not None or complete is None:
        return own
    return f"variable '{name}' built by {complete}"


def _own_texts_first(name: str, own: tuple[str, ...], complete: tuple[str, ...]) -> tuple[str, ...]:
    # Same fragments as the component (the union is shared), in the order
    # the member itself reached them first.
    return tuple(dict.fromkeys(own + complete))


@dataclass
class _Memo:
    """One per-variable property, computed once per method, exact on cycles.

    The names a property depends on can form cycles (``sql = sql + "..."``,
    or two variables built from each other). Every property here is an OR
    or a union over all reachable names, so all names in one strongly
    connected component share one answer. ``resolve`` finds the components
    as it goes (Tarjan's algorithm). A name revisited while its component is
    still open returns its answer so far, which adds nothing new. When the
    component's first name finishes, its result is complete, and every
    other member is settled from it with ``settle(name, own, complete)``. Each
    name is computed once, even under a fan-out of references above a
    cycle; caching only cycle-free results was exponential there
    (independent re-check, 2026-10-29).
    """

    settle: Callable[[str, Any, Any], Any] = _take_complete
    results: dict[str, Any] = field(default_factory=dict)
    open_index: dict[str, int] = field(default_factory=dict)
    partial: dict[str, Any] = field(default_factory=dict)
    open_names: list[str] = field(default_factory=list)
    next_index: int = 0
    low: int = 0

    def resolve(self, name: str, compute: Callable[[], _T], on_cycle: _T) -> _T:
        """Return ``name``'s cached property, computing it on first use."""
        if name in self.results:
            cached: _T = self.results[name]
            return cached
        if name in self.open_index:
            self.low = min(self.low, self.open_index[name])
            revisited: _T = self.partial.get(name, on_cycle)
            return revisited
        index = self.next_index
        self.next_index += 1
        self.open_index[name] = index
        self.open_names.append(name)
        caller_low, self.low = self.low, index
        try:
            result = compute()
        except BaseException:
            self._close(name, None, keep=False)
            self.low = caller_low
            raise
        if self.low < index:
            # A caller's component is still open: keep this partial answer.
            self.partial[name] = result
            self.low = min(caller_low, self.low)
        else:
            self._close(name, result, keep=True)
            self.low = caller_low
        return result

    def _close(self, first: str, complete: Any, keep: bool) -> None:
        """Settle every member of ``first``'s component, or forget them on error."""
        while True:
            member = self.open_names.pop()
            del self.open_index[member]
            own = self.partial.pop(member, complete)
            if keep:
                self.results[member] = (
                    complete if member == first else self.settle(member, own, complete)
                )
            if member == first:
                return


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
    non_constant: _Memo = field(default_factory=_Memo)
    reasons: _Memo = field(default_factory=lambda: _Memo(settle=_own_reason_first))
    texts: _Memo = field(default_factory=lambda: _Memo(settle=_own_texts_first))

    def contributions(self, name: str) -> list[object]:
        """Every value assigned or appended to ``name``."""
        return self.assigned.get(name, []) + self.appended.get(name, [])


_NonConstant = Callable[[object, _LocalValues], bool]
_Reason = Callable[[object, _LocalValues], "str | None"]
_Texts = Callable[[object, _LocalValues], "tuple[str, ...]"]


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


def _name_is_non_constant(name: str, values: _LocalValues, is_non_constant: _NonConstant) -> bool:
    """Whether a bare name refers to a value not fixed at compile time.

    An unknown name (a parameter, a field, a lambda argument) counts as
    non-constant: it is exactly the shape an injected value takes. A local
    variable is constant only if everything assigned or appended to it is.
    """
    if _CONSTANT_NAME.match(name) or name in values.typed_safe:
        return False
    contributions = values.contributions(name)
    if not contributions:
        return True
    return values.non_constant.resolve(
        name, lambda: any(is_non_constant(value, values) for value in contributions), False
    )


def _name_reason(
    name: str, values: _LocalValues, reason_of: _Reason, is_non_constant: _NonConstant
) -> str | None:
    """Why a local variable's text is built at runtime, or ``None``."""
    if _CONSTANT_NAME.match(name) or name in values.typed_safe:
        return None

    def compute() -> str | None:
        for value in values.assigned.get(name, []):
            reason = reason_of(value, values)
            if reason is not None:
                return f"variable '{name}' built by {reason}"
        if any(is_non_constant(value, values) for value in values.appended.get(name, [])):
            return f"variable '{name}' built by appending"
        return None

    return values.reasons.resolve(name, compute, None)


def _name_texts(name: str, values: _LocalValues, texts_of: _Texts) -> tuple[str, ...]:
    """Every literal fragment that flows into a local variable."""

    def compute() -> tuple[str, ...]:
        # Distinct fragments only: a fragment reached through many references
        # would otherwise be copied once per reference, at every level.
        return tuple(
            dict.fromkeys(
                text for value in values.contributions(name) for text in texts_of(value, values)
            )
        )

    return values.texts.resolve(name, compute, ())


def _looks_like_sql(texts: Sequence[str]) -> bool:
    """Whether literal fragments have SQL structure, in linear time."""
    text = "\n".join(texts)
    if _SQL_PHRASES.search(text):
        return True
    for first, second in _SQL_PAIRS:
        match = first.search(text)
        if match is not None and second.search(text, match.end()):
            return True
    return False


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
        _record_javalang_declaration(declaration, values)
    for _path, assignment in owner.filter(javalang.tree.Assignment):
        target = assignment.expressionl
        if not isinstance(target, javalang.tree.MemberReference) or target.qualifier:
            continue
        bucket = values.appended if assignment.type == "+=" else values.assigned
        bucket.setdefault(target.member, []).append(assignment.value)
    for _path, call in owner.filter(javalang.tree.MethodInvocation):
        if call.qualifier and call.member in _BUILDER_APPENDS and call.arguments:
            # sb.append(a).append(b): javalang keeps the later appends as
            # selectors of the first call, with no qualifier of their own.
            appended = values.appended.setdefault(call.qualifier, [])
            appended.append(call.arguments[-1])
            appended.extend(_javalang_chained_appends(call))
    return values


def _record_javalang_declaration(
    declaration: javalang.tree.LocalVariableDeclaration, values: _LocalValues
) -> None:
    declared_type = getattr(declaration.type, "name", "")
    for declarator in declaration.declarators:
        initializer = declarator.initializer
        if _javalang_is_non_injectable_type(declaration.type):
            values.typed_safe.add(declarator.name)
        if declared_type in _STRING_BUILDERS or _javalang_is_builder_creation(initializer):
            values.builders.add(declarator.name)
        if initializer is not None:
            values.assigned.setdefault(declarator.name, []).append(initializer)


def _javalang_is_non_injectable_type(type_node: object) -> bool:
    # An array (or varargs) of numbers holds only numbers, so its elements
    # are as safe as a single one.
    return getattr(type_node, "name", "") in _NON_INJECTABLE_TYPES


def _javalang_is_builder_creation(expr: object) -> bool:
    return (
        isinstance(expr, javalang.tree.ClassCreator)
        and getattr(expr.type, "name", "") in _STRING_BUILDERS
    )


def _javalang_chained_appends(node: object) -> list[object]:
    return [
        selector.arguments[-1]
        for selector in getattr(node, "selectors", None) or []
        if isinstance(selector, javalang.tree.MethodInvocation)
        and selector.member in _BUILDER_APPENDS
        and selector.arguments
    ]


def _check_javalang_call(
    file_path: Path,
    call: javalang.tree.MethodInvocation,
    values: _LocalValues,
    this_qualifiers: Mapping[int, str],
) -> Finding | None:
    if call.member not in _ALL_SINKS or not call.arguments:
        return None
    sql_argument = call.arguments[0]
    how = _javalang_dynamic_reason(sql_argument, values)
    if how is None:
        return None
    if call.member in _AMBIGUOUS_SQL_SINKS and not _looks_like_sql(
        _javalang_literal_texts(sql_argument, values)
    ):
        return None
    sink = _sink_name(call.qualifier or this_qualifiers.get(id(call)), call.member)
    return _finding(file_path, call.position.line if call.position else None, sink, how)


def _javalang_dynamic_reason(expr: object, values: _LocalValues) -> str | None:
    """Why ``expr`` builds SQL text at runtime, or ``None`` if it does not."""
    selector_reason = _javalang_selector_reason(expr, values)
    if selector_reason is not None:
        return selector_reason
    if isinstance(expr, javalang.tree.BinaryOperation):
        if expr.operator == "+" and _javalang_is_non_constant(expr, values):
            return "string concatenation"
        return None
    if isinstance(expr, javalang.tree.TernaryExpression):
        return _javalang_dynamic_reason(expr.if_true, values) or _javalang_dynamic_reason(
            expr.if_false, values
        )
    if isinstance(expr, javalang.tree.Cast):
        return _javalang_dynamic_reason(expr.expression, values)
    if isinstance(expr, javalang.tree.MethodInvocation):
        return _javalang_call_reason(expr, values)
    if isinstance(expr, javalang.tree.ClassCreator):
        return _javalang_builder_chain_reason(expr, values)
    if isinstance(expr, javalang.tree.MemberReference) and not expr.qualifier:
        return _name_reason(
            expr.member, values, _javalang_dynamic_reason, _javalang_is_non_constant
        )
    return None


def _javalang_selector_reason(expr: object, values: _LocalValues) -> str | None:
    """``"...".formatted(x)`` or ``"...".concat(x)`` with a non-constant part."""
    for selector in getattr(expr, "selectors", None) or []:
        if (
            isinstance(selector, javalang.tree.MethodInvocation)
            and selector.member in _STRING_JOINERS
            and any(_javalang_is_non_constant(argument, values) for argument in selector.arguments)
        ):
            return f"{selector.member}()"
    return None


def _javalang_call_reason(call: javalang.tree.MethodInvocation, values: _LocalValues) -> str | None:
    arguments = list(call.arguments or [])
    if call.qualifier == "String" and call.member in ("format", "join"):
        checked = arguments[1:] if call.member == "format" else arguments
        if any(_javalang_is_non_constant(argument, values) for argument in checked):
            return f"String.{call.member}"
        return None
    if call.member in _STRING_JOINERS and call.qualifier:
        # Q.formatted(x), tpl.formatted(x), base.concat(x): javalang parses
        # a call on a name as a qualified invocation, not as selectors.
        if _javalang_qualifier_is_non_constant(call.qualifier, values) or any(
            _javalang_is_non_constant(argument, values) for argument in arguments
        ):
            return f"{call.member}()"
        return None
    if call.member == "toString" and call.qualifier in values.builders:
        if _name_is_non_constant(call.qualifier, values, _javalang_is_non_constant):
            return f"StringBuilder '{call.qualifier}'"
    return None


def _javalang_qualifier_is_non_constant(qualifier: str, values: _LocalValues) -> bool:
    if "." in qualifier:
        return not _CONSTANT_NAME.match(qualifier.split(".")[-1])
    return _name_is_non_constant(qualifier, values, _javalang_is_non_constant)


def _javalang_builder_chain_reason(
    creator: javalang.tree.ClassCreator, values: _LocalValues
) -> str | None:
    """``new StringBuilder(...).append(x)...toString()`` in one expression."""
    if not _javalang_is_builder_creation(creator):
        return None
    if not any(
        getattr(selector, "member", None) == "toString" for selector in creator.selectors or []
    ):
        return None
    if _javalang_builder_is_non_constant(creator, values):
        return "StringBuilder"
    return None


def _javalang_builder_is_non_constant(
    creator: javalang.tree.ClassCreator, values: _LocalValues
) -> bool:
    parts = list(creator.arguments or []) + _javalang_chained_appends(creator)
    return any(_javalang_is_non_constant(part, values) for part in parts)


def _javalang_is_non_constant(expr: object, values: _LocalValues) -> bool:
    """Whether ``expr`` carries a value not fixed at compile time."""
    if _javalang_selector_reason(expr, values) is not None:
        return True
    if isinstance(expr, javalang.tree.Literal):
        return False
    if isinstance(expr, javalang.tree.BinaryOperation):
        return any(_javalang_is_non_constant(part, values) for part in _javalang_operands(expr))
    if isinstance(expr, javalang.tree.TernaryExpression):
        return _javalang_is_non_constant(expr.if_true, values) or _javalang_is_non_constant(
            expr.if_false, values
        )
    if isinstance(expr, javalang.tree.Cast):
        return _javalang_is_non_constant(expr.expression, values)
    if isinstance(expr, javalang.tree.MemberReference) and not expr.qualifier:
        return _name_is_non_constant(expr.member, values, _javalang_is_non_constant)
    if isinstance(expr, javalang.tree.MemberReference):
        return not _CONSTANT_NAME.match(expr.member)
    if isinstance(expr, javalang.tree.ClassCreator) and _javalang_is_builder_creation(expr):
        return _javalang_builder_is_non_constant(expr, values)
    if isinstance(expr, javalang.tree.MethodInvocation) and _javalang_builds_string(expr, values):
        return _javalang_call_reason(expr, values) is not None
    return True


def _javalang_operands(expr: javalang.tree.BinaryOperation) -> list[object]:
    """The leaves of a binary expression tree, gathered iteratively.

    A long concatenation is a binary tree one level deep per operator, so a
    recursive descent can exceed Python's recursion limit.
    """
    operands: list[object] = []
    stack: list[object] = [expr]
    while stack:
        current = stack.pop()
        if isinstance(current, javalang.tree.BinaryOperation):
            stack.extend((current.operandr, current.operandl))
        else:
            operands.append(current)
    return operands


def _javalang_builds_string(call: javalang.tree.MethodInvocation, values: _LocalValues) -> bool:
    """Calls whose result is constant whenever their inputs are."""
    if call.qualifier == "String" and call.member in ("format", "join"):
        return True
    if call.member in _STRING_JOINERS and call.qualifier:
        return True
    return call.member == "toString" and call.qualifier in values.builders


def _javalang_literal_texts(expr: object, values: _LocalValues) -> tuple[str, ...]:
    """Every string-literal fragment that contributes to ``expr``'s text."""
    if not isinstance(expr, javalang.ast.Node):
        return ()
    texts: list[str] = []
    for _path, node in expr.filter(javalang.ast.Node):
        if isinstance(node, javalang.tree.Literal):
            decoded = decode_java_string_literal(node.value)
            if decoded is not None:
                texts.append(decoded)
            continue
        # A bare variable, or the qualifier of a call on one (``sb`` in
        # ``sb.toString()``, which javalang keeps as a plain string).
        name = _javalang_local_name(node)
        if name:
            texts.extend(_name_texts(name, values, _javalang_literal_texts))
    return tuple(dict.fromkeys(texts))


def _javalang_local_name(node: object) -> str:
    if isinstance(node, javalang.tree.MemberReference) and not node.qualifier:
        return str(node.member)
    if isinstance(node, javalang.tree.MethodInvocation) and node.qualifier:
        if "." not in node.qualifier:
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
        values = _tree_sitter_local_values(parsed.source, owner, body)
        for node in ts_walk(body):
            if node.type != "method_invocation":
                continue
            finding = _check_tree_sitter_call(parsed_file.path, node, values)
            if finding is not None:
                findings.setdefault((finding.line, finding.identifier), finding)
    return tuple(findings.values())


def _tree_sitter_local_values(source: bytes, owner: Node, body: Node) -> _LocalValues:
    values = _LocalValues(source=source)
    _record_tree_sitter_parameters(owner, values)
    for node in ts_walk(body):
        if node.type == "local_variable_declaration":
            _record_tree_sitter_declaration(node, values)
        elif node.type == "assignment_expression":
            _record_tree_sitter_assignment(node, values)
        elif node.type == "method_invocation":
            name = ts_child_by_field(node, "name")
            arguments = _tree_sitter_arguments(node)
            if name is None or not arguments or _text(values, name) not in _BUILDER_APPENDS:
                continue
            # sb.append(a).append(b): each call's object chain ends at sb.
            root = _tree_sitter_append_root(node, values)
            if root is not None and root.type == "identifier":
                values.appended.setdefault(_text(values, root), []).append(arguments[-1])
    return values


def _record_tree_sitter_parameters(owner: Node, values: _LocalValues) -> None:
    parameters = ts_child_by_field(owner, "parameters")
    for parameter in ts_named_children(parameters) if parameters is not None else ():
        type_node, name_node = _tree_sitter_parameter_parts(parameter)
        if type_node is None or name_node is None:
            continue
        if _element_type(_text(values, type_node)) in _NON_INJECTABLE_TYPES:
            values.typed_safe.add(_text(values, name_node))


def _tree_sitter_parameter_parts(parameter: Node) -> tuple[Node | None, Node | None]:
    """Type and name of a parameter, including varargs (``int... ids``).

    Tree-sitter gives a varargs ``spread_parameter`` no ``type``/``name``
    fields: its first named child is the type and its declarator holds the
    name.
    """
    if parameter.type == "spread_parameter":
        children = ts_named_children(parameter)
        declarator = next((c for c in children if c.type == "variable_declarator"), None)
        name = ts_child_by_field(declarator, "name") if declarator is not None else None
        return (children[0] if children else None), name
    return ts_child_by_field(parameter, "type"), ts_child_by_field(parameter, "name")


def _element_type(type_text: str) -> str:
    while type_text.endswith("[]"):
        type_text = type_text[:-2].rstrip()
    return type_text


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
        if _element_type(declared_type) in _NON_INJECTABLE_TYPES:
            values.typed_safe.add(name)
        value = ts_child_by_field(declarator, "value")
        if declared_type in _STRING_BUILDERS or _tree_sitter_is_builder_creation(value, values):
            values.builders.add(name)
        if value is not None:
            values.assigned.setdefault(name, []).append(value)


def _record_tree_sitter_assignment(assignment: Node, values: _LocalValues) -> None:
    left = ts_child_by_field(assignment, "left")
    right = ts_child_by_field(assignment, "right")
    operator = ts_child_by_field(assignment, "operator")
    if left is None or right is None or left.type != "identifier":
        return
    plus_assign = operator is not None and _text(values, operator) == "+="
    bucket = values.appended if plus_assign else values.assigned
    bucket.setdefault(_text(values, left), []).append(right)


def _tree_sitter_append_root(call: Node, values: _LocalValues) -> Node | None:
    current = ts_child_by_field(call, "object")
    while current is not None and current.type == "method_invocation":
        name = ts_child_by_field(current, "name")
        if name is None or _text(values, name) not in _BUILDER_APPENDS:
            return current
        current = ts_child_by_field(current, "object")
    return current


def _check_tree_sitter_call(file_path: Path, call: Node, values: _LocalValues) -> Finding | None:
    name_node = ts_child_by_field(call, "name")
    arguments = _tree_sitter_arguments(call)
    if name_node is None or not arguments:
        return None
    member = _text(values, name_node)
    if member not in _ALL_SINKS:
        return None
    how = _tree_sitter_dynamic_reason(arguments[0], values)
    if how is None:
        return None
    if member in _AMBIGUOUS_SQL_SINKS and not _looks_like_sql(
        _tree_sitter_literal_texts(arguments[0], values)
    ):
        return None
    sink = _sink_name(_tree_sitter_qualifier(call, values), member)
    return _finding(file_path, ts_node_line(call), sink, how)


def _tree_sitter_dynamic_reason(node: object, values: _LocalValues) -> str | None:
    """Tree-sitter counterpart to ``_javalang_dynamic_reason``."""
    if not isinstance(node, Node):
        return None
    node = _unwrap(node)
    if node.type == "binary_expression":
        operator = ts_child_by_field(node, "operator")
        if (
            operator is not None
            and _text(values, operator) == "+"
            and _tree_sitter_is_non_constant(node, values)
        ):
            return "string concatenation"
        return None
    if node.type == "ternary_expression":
        return _tree_sitter_dynamic_reason(
            ts_child_by_field(node, "consequence"), values
        ) or _tree_sitter_dynamic_reason(ts_child_by_field(node, "alternative"), values)
    if node.type == "cast_expression":
        return _tree_sitter_dynamic_reason(ts_child_by_field(node, "value"), values)
    if node.type == "method_invocation":
        return _tree_sitter_call_reason(node, values)
    if node.type == "identifier":
        return _name_reason(
            _text(values, node), values, _tree_sitter_dynamic_reason, _tree_sitter_is_non_constant
        )
    return None


def _tree_sitter_call_reason(call: Node, values: _LocalValues) -> str | None:
    name_node = ts_child_by_field(call, "name")
    member = _text(values, name_node) if name_node is not None else ""
    target = ts_child_by_field(call, "object")
    target_text = _text(values, target) if target is not None else ""
    arguments = _tree_sitter_arguments(call)
    if target_text == "String" and member in ("format", "join"):
        checked = arguments[1:] if member == "format" else arguments
        if any(_tree_sitter_is_non_constant(argument, values) for argument in checked):
            return f"String.{member}"
        return None
    if member in _STRING_JOINERS and target is not None:
        # "...".concat(n).concat("'"): the receiver can be another such call.
        if _tree_sitter_is_non_constant(target, values) or any(
            _tree_sitter_is_non_constant(argument, values) for argument in arguments
        ):
            return f"{member}()"
        return None
    if member == "toString" and target is not None:
        if target.type == "identifier" and target_text in values.builders:
            if _name_is_non_constant(target_text, values, _tree_sitter_is_non_constant):
                return f"StringBuilder '{target_text}'"
            return None
        if _tree_sitter_builder_chain_is_non_constant(target, values):
            return "StringBuilder"
    return None


def _tree_sitter_builder_chain_is_non_constant(node: Node, values: _LocalValues) -> bool:
    """``new StringBuilder(...).append(x)...`` below a ``.toString()`` call."""
    parts: list[Node] = []
    current: Node | None = node
    while current is not None and current.type == "method_invocation":
        name_node = ts_child_by_field(current, "name")
        arguments = _tree_sitter_arguments(current)
        if name_node is None or _text(values, name_node) not in _BUILDER_APPENDS:
            return False
        if arguments:
            parts.append(arguments[-1])
        current = ts_child_by_field(current, "object")
    if current is None or not _tree_sitter_is_builder_creation(current, values):
        return False
    parts.extend(_tree_sitter_arguments(current))
    return any(_tree_sitter_is_non_constant(part, values) for part in parts)


def _tree_sitter_is_non_constant(node: object, values: _LocalValues) -> bool:
    """Tree-sitter counterpart to ``_javalang_is_non_constant``."""
    if not isinstance(node, Node):
        return True
    node = _unwrap(node)
    if node.type in _TREE_SITTER_LITERALS:
        return False
    if node.type == "binary_expression":
        return any(
            _tree_sitter_is_non_constant(part, values) for part in _tree_sitter_operands(node)
        )
    if node.type == "ternary_expression":
        return any(
            _tree_sitter_is_non_constant(ts_child_by_field(node, branch), values)
            for branch in ("consequence", "alternative")
        )
    if node.type == "unary_expression":
        return _tree_sitter_is_non_constant(ts_child_by_field(node, "operand"), values)
    if node.type == "cast_expression":
        return _tree_sitter_is_non_constant(ts_child_by_field(node, "value"), values)
    if node.type == "array_access":
        return _tree_sitter_is_non_constant(ts_child_by_field(node, "array"), values)
    if node.type == "identifier":
        return _name_is_non_constant(_text(values, node), values, _tree_sitter_is_non_constant)
    if node.type == "field_access":
        field_node = ts_child_by_field(node, "field")
        return field_node is None or not _CONSTANT_NAME.match(_text(values, field_node))
    if _tree_sitter_is_builder_creation(node, values):
        return any(
            _tree_sitter_is_non_constant(argument, values)
            for argument in _tree_sitter_arguments(node)
        )
    if node.type == "method_invocation" and _tree_sitter_builds_string(node, values):
        return _tree_sitter_call_reason(node, values) is not None
    return True


def _tree_sitter_operands(node: Node) -> list[Node | None]:
    """Tree-sitter counterpart to ``_javalang_operands``."""
    operands: list[Node | None] = []
    stack: list[Node | None] = [node]
    while stack:
        current = stack.pop()
        if current is not None:
            current = _unwrap(current)
        if current is not None and current.type == "binary_expression":
            stack.extend((ts_child_by_field(current, "right"), ts_child_by_field(current, "left")))
        else:
            operands.append(current)
    return operands


def _tree_sitter_builds_string(call: Node, values: _LocalValues) -> bool:
    """Tree-sitter counterpart to ``_javalang_builds_string``."""
    name_node = ts_child_by_field(call, "name")
    member = _text(values, name_node) if name_node is not None else ""
    target = ts_child_by_field(call, "object")
    if target is None:
        return False
    if _text(values, target) == "String" and member in ("format", "join"):
        return True
    if member in _STRING_JOINERS:
        return True
    if member != "toString":
        return False
    if target.type == "identifier":
        return _text(values, target) in values.builders
    root = _tree_sitter_append_root(call, values)
    return root is not None and _tree_sitter_is_builder_creation(root, values)


def _tree_sitter_literal_texts(node: object, values: _LocalValues) -> tuple[str, ...]:
    """Tree-sitter counterpart to ``_javalang_literal_texts``."""
    if not isinstance(node, Node):
        return ()
    texts: list[str] = []
    for descendant in ts_walk(node):
        if descendant.type == "string_literal":
            decoded = ts_string_literal_value(values.source, descendant)
            if decoded is not None:
                texts.append(decoded)
        elif descendant.type == "identifier":
            texts.extend(_name_texts(_text(values, descendant), values, _tree_sitter_literal_texts))
    return tuple(dict.fromkeys(texts))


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


def _tree_sitter_is_builder_creation(node: Node | None, values: _LocalValues) -> bool:
    if node is None or node.type != "object_creation_expression":
        return False
    type_node = ts_child_by_field(node, "type")
    return type_node is not None and _text(values, type_node) in _STRING_BUILDERS


def _tree_sitter_arguments(call: Node) -> tuple[Node, ...]:
    arguments = ts_child_by_field(call, "arguments")
    return ts_named_children(arguments) if arguments is not None else ()


def _unwrap(node: Node) -> Node:
    while node.type == "parenthesized_expression" and node.named_children:
        node = node.named_children[0]
    return node


def _text(values: _LocalValues, node: Node) -> str:
    return ts_node_text(values.source, node).strip()
