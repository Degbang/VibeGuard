"""Pre-parse text rewriting for Java syntax javalang cannot parse.

``javalang`` 0.13.0 predates Java 16 and cannot parse several
Java 16-21 constructs at all. Rather than a parser migration (a much
larger undertaking - see IMPLEMENTATION_LOG.md for why that was
deferred), each construct below is rewritten into javalang-parseable
equivalent source text before parsing, the same technique already
proven for records.

Current coverage, and why each one either is or isn't handled this way:

- **Records** (empty-bodied): rewritten into an equivalent class with
  one field per component. The dominant modern DTO/config-value
  pattern in AI-generated Spring/Quarkus code - too common a gap to
  leave unsupported. A record with a non-empty body (compact
  constructor, extra methods) is left untouched rather than guessed
  at incorrectly.
- **Sealed classes/interfaces**: the ``sealed``/``non-sealed``
  modifier and trailing ``permits ...`` clause are stripped, leaving
  an ordinary class/interface declaration. Low risk: this only touches
  the type's header, never its body, and permits-list information
  isn't needed by any current CWE rule.
- **Pattern-matching ``instanceof``** (``o instanceof String s``): the
  bound variable is stripped, leaving a plain ``instanceof`` check.
  Low risk for the same reason - javalang has no semantic/symbol
  resolution, so a later reference to the now-unbound variable name
  still parses fine (javalang never checks whether an identifier was
  declared); no current CWE rule needs the binding itself.
- **Text blocks** (triple-double-quote delimited): re-emitted as an
  equivalent escaped single-line string literal, implementing the JEP 378
  indentation-stripping algorithm directly (minimum common indentation
  across content lines, trailing whitespace stripped per line).
  Handled carefully, not skipped, specifically because getting a
  string's *value* wrong is worse than not supporting it at all for
  CWE-798, which reasons about literal string values - a wrong value
  could produce a wrong hardcoded-secret verdict, silently. Verified
  against JEP 378's own canonical example, not just "does it parse."
  The two escapes that only exist inside text blocks - ``\\s`` (an
  explicit trailing space that would otherwise be stripped) and a
  backslash immediately followed by a line terminator (line
  continuation, suppressing that line break) - are interpreted before
  the standard string-literal escaping runs, the same order real
  ``javac`` resolves them in.
- **Arrow-style ``switch`` cases with a single label** (``case X ->
  stmt;``, ``case X -> { ... }``, ``case X -> throw ...;``,
  ``default -> ...``): rewritten to colon-style (``case X: stmt;
  break;``) rather than left unhandled. Narrower than it looks, and
  deliberately so: a *comma-separated* multi-label case (``case A, B
  -> ...``) is never matched by this rewrite at all (colon-style has
  no equivalent single-label-list syntax, so expanding it correctly
  would need real understanding of the label structure) and falls
  through to the Tree-sitter path unchanged, exactly as before this
  entry. The remaining risk the original, blanket version of this note
  worried about - silently misreading a *switch expression* (one
  whose value is assigned, returned, or passed, e.g. ``int x =
  switch(y) { case 1 -> 5; ... };``) - was checked directly, not
  assumed safe: ``javalang`` 0.13.0 cannot parse a switch used as an
  expression at all, colon-style bodies included, so this rewrite is a
  no-op there (still fails to parse, falls through to Tree-sitter,
  exactly as before) rather than ever producing a successfully-parsed
  but wrong AST - confirmed with `switch (y) { case 1: 5; break; ... }`
  used as an assignment RHS, which still raises `JavaSyntaxError`.
  Built after real-world QA (IMPLEMENTATION_LOG.md, 2026-10-22) found
  this exact single-label switch-*statement* shape in Apache Syncope's
  `ProvisioningImpl.java` reliably crashing the native Tree-sitter
  binding at scale - the same risk class as the type-use-annotation
  fix above, closed the same way (widen what javalang can parse
  directly, rather than relying on the fallback more than necessary).
- **Multi-label arrow-style ``switch`` cases** (``case A, B -> stmt;``):
  rewritten to repeated colon-style labels sharing one body
  (``case A: case B: stmt; break;``) - not a guess at an equivalence,
  this is literally how JEP 441 defines a comma-separated label list:
  sugar for the classic fall-through idiom of multiple labels in a row
  with no code between them. Complements, rather than widens, the
  single-label rewrite above: that rewrite's own trigger scan finds a
  comma before any ``:``/``->`` and deliberately never matches, so the
  two rewrites operate on disjoint case arms within the same switch
  statement - confirmed directly against a real switch in Apache
  Syncope's `Neo4jAnySearchDAO.java` that mixes both shapes in one
  switch body (IMPLEMENTATION_LOG.md, 2026-10-22). As narrow as its
  single-label sibling in the same way: a label list containing the
  bare word ``null`` or ``default`` (JEP 441's ``case null, default
  ->`` null-handling label - a distinct, newer construct colon-style
  switch has no direct equivalent for) leaves the *whole* case arm
  untouched rather than rewriting part of it, and this rewrite is a
  no-op for a switch used as an *expression*, verified directly the
  same way as the single-label rewrite.
- **Pattern-matching ``switch`` with type-pattern case labels**
  (``case User user -> ...``, Java 21): rewritten into the semantically
  equivalent sequential ``if (SUBJECT instanceof User user) { ... }
  else if (...) { ... } else { ... }`` chain - this is not a guess at
  an equivalence, it is literally how the JLS defines this construct's
  behavior (sequential type-pattern matching, first match wins, no
  fall-through between arms). A materially bigger rewrite than the
  constant-label switch-statement one above (restructuring the whole
  statement, not swapping one delimiter), so scoped deliberately
  narrowly and conservatively: the subject must be a simple identifier
  or dotted field path (no method call, so it is safe to repeat
  textually in every generated ``instanceof`` check without risking a
  double side effect); every arm must be a plain type pattern, bare
  ``null``, ``default``, or ``null, default`` together - a guarded
  pattern (``case T t when cond -> ...``) or any other label shape
  bails out of rewriting the *whole* switch, left untouched, rather
  than guessing at a partial translation. Composes with the existing
  pattern-matching-``instanceof`` stripper above rather than
  duplicating it: this rewrite emits ``instanceof TYPE binding``
  directly and leaves stripping that binding to the already-shipped,
  already-tested pass later in the same `preprocess()` call - confirmed
  directly that the combination parses, not assumed from each piece
  working in isolation. Found needed scanning every file in Apache
  Syncope individually after the constant-label fix still left the
  full repo crashing (IMPLEMENTATION_LOG.md, 2026-10-22). A type
  pattern's type may itself be an array type (``case byte[] bytea ->
  ...``) - the type-pattern arm matcher accepts an optional ``[]``
  run after the type name for exactly this reason, reusing the same
  array-dimension support the pattern-matching-``instanceof`` stripper
  above already has (confirmed directly that the generated ``instanceof
  byte[] bytea`` text, once that same already-tested stripper removes
  the binding, parses fine - not a new risk, just extending an
  existing matcher's own vocabulary to a shape it had not yet been
  asked to recognize). Found scanning `AbstractAnyMatchDAO.java`
  (IMPLEMENTATION_LOG.md, 2026-10-22): without this, the constant-
  label rewrite above independently rewrote every arrow in the same
  switch regardless (each arm matches at most one of the two triggers,
  the same disjointness already relied on for the multi-label fix),
  producing a safe no-op rather than a crash, but still not the
  working parse this widening achieves.
- **Array constructor method references** (``String[]::new``):
  rewritten to the equivalent lambda, ``(n) -> new String[n]`` - this
  is not a guess at an equivalence, it is literally how the JLS
  (15.13.3) defines an array constructor reference's meaning. A
  multi-dimensional array reference (``String[][]::new``) becomes
  ``(n) -> new String[n][]``: only the first dimension is sized by the
  generated parameter, the rest stay empty, again matching the JLS's
  own definition rather than an invented shape. Confirmed directly
  (not assumed) that ``javalang`` 0.13.0 parses a plain, non-array
  constructor reference (``String::new``) fine and fails *specifically*
  on the array form - a genuinely new parse gap, not a variant of one
  already documented above. The synthesized parameter name is
  deliberately unusual to avoid any realistic shadowing, though - like
  every rewrite in this module - ``javalang`` has no semantic/scope
  resolution at all, so even a hypothetical collision could never
  produce a wrong AST, only an oddly-named parameter. Found scanning
  Apache Syncope's `ConnectorFacadeProxy.java` (IMPLEMENTATION_LOG.md,
  2026-10-22) still crashing after four other real-world fixes already
  closed in the same investigation.
- **Generic type arguments on a method/constructor reference's
  qualifying type** (``Task<?>::getKey``, ``Task<String>::new``): the
  ``<...>`` span is dropped entirely, leaving the plain, already-
  parseable form (``Task::getKey``). Confirmed directly that any
  generic argument list before ``::`` breaks ``javalang`` 0.13.0 -
  not just a wildcard (``<?>``); a plain, non-generic qualifier
  already parses fine. Safe to drop for the same reason the type-use
  annotation stripper below is: no semantic resolution, no current
  CWE rule reads a method reference's generic type witness. Found
  scanning Apache Syncope's `JPATaskDAO.java` (IMPLEMENTATION_LOG.md,
  2026-10-22), a fifth, independent trigger discovered the same
  session as the array-constructor-reference fix above - genuinely
  different syntax (a qualifier's own generic arguments, not an array
  dimension), not a variant of it.
- **Type-use annotations on generic type arguments** (JSR 308, e.g.
  ``List<@NotBlank String>``, the dominant Hibernate Validator
  field-validation pattern): the annotation(s) are stripped, leaving
  the bare type argument. Not just a parse-coverage gap - real-world
  QA (IMPLEMENTATION_LOG.md, 2026-10-20, scanning Netflix/genie) found
  the Tree-sitter fallback this syntax otherwise forces natively
  crashes at a ~90% rate on a realistically-sized file, a risk never
  measured at this file size when the two-parser fallback design was
  first built and verified. Safe to drop for the same reason pattern-
  matching bindings are: javalang has no semantic resolution, and no
  current CWE rule reads a validation annotation's own presence as a
  signal, so losing it changes nothing any rule observes.
"""

from __future__ import annotations

import re
from collections.abc import Callable

_ARRAY_CONSTRUCTOR_REFERENCE = re.compile(r"([A-Za-z_][\w.]*(?:<[^<>]*>)?)((?:\[\])+)\s*::\s*new\b")
_ARRAY_CTOR_LAMBDA_PARAM = "__vibeguardArrayLength"

_SEALED_MODIFIER_PATTERN = re.compile(r"\b(?:non-sealed|sealed)\s+")
_PERMITS_CLAUSE_PATTERN = re.compile(
    r"\bpermits\s+[A-Za-z_$][\w.$]*(?:\s*,\s*[A-Za-z_$][\w.$]*)*\s*(?=\{)"
)
_PATTERN_INSTANCEOF_PATTERN = re.compile(
    r"(instanceof)\s+(?:final\s+)?([A-Za-z_][\w.]*(?:<[^>]*>)?(?:\[\])*)\s+[A-Za-z_]\w*"
    r"(?=\s*(?:[)&|;,?:{]|$))"
)
_TEXT_BLOCK_PATTERN = re.compile(r'"""[ \t]*\r?\n(?P<content>.*?)"""', re.DOTALL)
_GENERIC_ANNOTATION_TRIGGER = re.compile(r"<(?=\s*@)")
_TYPE_USE_ANNOTATION_RUN = re.compile(r"\s*(?:@[A-Za-z_][\w.]*(?:\([^()]*\))?\s*)+")

_RECORD_PATTERN = re.compile(
    r"""
    (?P<modifiers>(?:(?:public|private|protected|static|final|abstract)\s+)*)
    record\s+
    (?P<name>[A-Za-z_]\w*)
    (?P<type_params><[^>{]*>)?
    \s*\(\s*(?P<params>[^()]*)\)\s*
    (?P<implements>implements\s+[^{]+)?
    \{\s*\}
    """,
    re.VERBOSE,
)


def desugar_simple_records(source: str) -> str:
    """Rewrite empty-bodied ``record`` declarations into equivalent classes.

    Preserves the file's total newline count exactly, so line numbers
    reported for anything after a rewritten record stay correct. It
    also preserves *per-field* line numbers within a multiline record:
    each synthesized field declaration is placed on the same relative
    line as the original component it came from, rather than
    compressing every field onto the record's first line - a CWE rule
    reporting a finding on a specific record field must still point at
    the field's real source line.
    """
    return _sub_outside_protected(source, _RECORD_PATTERN, _rewrite_match)


def _rewrite_match(match: re.Match[str]) -> str:
    modifiers = match.group("modifiers") or ""
    name = match.group("name")
    type_params = match.group("type_params") or ""
    implements = match.group("implements")
    implements_clause = f"{implements} " if implements else ""

    total_lines = match.group(0).count("\n") + 1
    output_lines = ["" for _ in range(total_lines)]
    output_lines[0] = f"{modifiers}class {name}{type_params} {implements_clause}{{"

    for line_index, declarations in _fields_by_relative_line(match).items():
        joined = " ".join(declarations)
        output_lines[line_index] = f"{output_lines[line_index]} {joined}".strip()

    output_lines[-1] = f"{output_lines[-1]} }}".strip()
    return "\n".join(output_lines)


def _fields_by_relative_line(match: re.Match[str]) -> dict[int, list[str]]:
    """Map each record component to the line (relative to the match
    start) its parameter actually began on in the original source.

    javalang reports a FieldDeclaration's line from whatever text it
    was actually given; placing a synthesized field on the wrong line
    would make that reported line wrong too. This walks the params
    text tracking newlines precisely, rather than assuming every field
    lives on the record's opening line.
    """
    full_text = match.group(0)
    params_text = match.group("params")
    params_local_start = match.start("params") - match.start()
    base_line = full_text[:params_local_start].count("\n")

    fields_by_line: dict[int, list[str]] = {}
    for local_offset, raw_component in _split_top_level(params_text, ","):
        stripped = raw_component.strip()
        if not stripped:
            continue
        field_type, field_name = _split_type_and_name(stripped)
        if field_name is None:
            continue
        leading_whitespace = len(raw_component) - len(raw_component.lstrip())
        newlines_before = params_text[: local_offset + leading_whitespace].count("\n")
        line_index = base_line + newlines_before
        fields_by_line.setdefault(line_index, []).append(
            f"private final {field_type} {field_name};"
        )
    return fields_by_line


def _split_top_level(text: str, separator: str) -> list[tuple[int, str]]:
    """Split ``text`` on ``separator`` (ignoring separators nested in
    ``<>``/``()``/``[]``), returning each segment with its start offset.
    """
    parts: list[tuple[int, str]] = []
    depth = 0
    start = 0
    current: list[str] = []
    for index, char in enumerate(text):
        if char in "<([":
            depth += 1
        elif char in ">)]":
            depth -= 1
        if char == separator and depth == 0:
            parts.append((start, "".join(current)))
            current = []
            start = index + 1
        else:
            current.append(char)
    parts.append((start, "".join(current)))
    return parts


def _split_type_and_name(component: str) -> tuple[str, str | None]:
    """Split ``"Type name"`` into ``(type, name)``, stripping leading annotations."""
    component = re.sub(r"@\w+(\([^)]*\))?\s+", "", component).strip()
    if " " not in component:
        return component, None
    field_type, field_name = component.rsplit(None, 1)
    field_type = field_type.strip()
    if field_type.endswith("..."):
        field_type = field_type[:-3].strip() + "[]"
    return field_type, field_name.strip()


def desugar_array_constructor_references(source: str) -> str:
    """Rewrite an array constructor method reference to an equivalent lambda.

    See the module docstring for the full discussion. In short:
    ``String[]::new`` becomes ``(n) -> new String[n]`` and
    ``String[][]::new`` becomes ``(n) -> new String[n][]`` - the JLS's
    own definition of what an array constructor reference means, not
    an invented equivalence.
    """
    return _sub_outside_protected(
        source, _ARRAY_CONSTRUCTOR_REFERENCE, _rewrite_array_constructor_reference
    )


def _rewrite_array_constructor_reference(match: re.Match[str]) -> str:
    type_name = match.group(1)
    remaining_dimensions = match.group(2)[2:]
    replacement = (
        f"({_ARRAY_CTOR_LAMBDA_PARAM}) -> new {type_name}"
        f"[{_ARRAY_CTOR_LAMBDA_PARAM}]{remaining_dimensions}"
    )
    return replacement + "\n" * match.group(0).count("\n")


def preprocess(source: str) -> str:
    """Apply every modern-Java rewrite in a safe order, then hand off to javalang.

    Text blocks are desugared *first*, before any other rewrite touches
    the source: a text block's raw content could otherwise coincidentally
    contain something that looks like a sealed-class header or a
    pattern-matching ``instanceof`` to the other regexes, corrupting the
    string's value. Once text blocks are gone, the remaining rewrites
    only ever operate on genuine code.
    """
    source = desugar_text_blocks(source)
    source = desugar_array_constructor_references(source)
    source = strip_generic_method_reference_qualifiers(source)
    source = strip_generic_type_annotations(source)
    # Type-pattern switches must be rewritten *before* the constant-label
    # switch-statement rewrite below: both trigger on the same bare "->",
    # and the constant-label rewrite's scan has no way to tell a type
    # pattern's label apart from a constant one - it would otherwise
    # convert a type-pattern arrow to a colon first, consuming the arrow
    # this pass needs to see, leaving a safely-inert (still unparseable,
    # confirmed - never a wrong AST) but also still-uncorrected switch.
    source = desugar_type_pattern_switch_statements(source)
    source = desugar_arrow_style_switch_statements(source)
    source = desugar_multi_label_constant_switch_cases(source)
    source = strip_sealed_modifiers(source)
    source = strip_pattern_matching_bindings(source)
    return desugar_simple_records(source)


def _blank_out(match: re.Match[str]) -> str:
    """Replace a match with nothing but its newlines, preserving line count."""
    return "\n" * match.group(0).count("\n")


def _keep_instanceof_and_type(match: re.Match[str]) -> str:
    """Rebuild ``instanceof TYPE`` from groups 1/2, preserving newline count.

    Unlike a simple prefix-trim, this discards whatever sits *between*
    ``instanceof`` and the type too (an optional ``final`` modifier on
    the pattern variable, e.g. ``instanceof final String s``), not just
    the trailing bound variable name - ``final`` alone, without the
    variable it would modify, isn't valid Java either, so it must go
    too, not just be kept alongside a dropped binding.
    """
    kept = f"{match.group(1)} {match.group(2)}"
    return kept + "\n" * match.group(0).count("\n")


def strip_sealed_modifiers(source: str) -> str:
    """Strip ``sealed``/``non-sealed`` modifiers and trailing ``permits`` clauses.

    Only touches a type's header, never its body - javalang doesn't
    need the ``permits`` list to parse the rest of the file, and no
    current CWE rule needs it either. A real-world ``permits`` clause
    can itself span multiple lines (a long list of permitted types);
    deleting it outright would shift every subsequent line number, so
    each match is replaced with a run of blank lines matching however
    many newlines it contained, same as every other rewrite here.
    """
    without_modifier = _sub_outside_protected(source, _SEALED_MODIFIER_PATTERN, _blank_out)
    return _sub_outside_protected(without_modifier, _PERMITS_CLAUSE_PATTERN, _blank_out)


def strip_pattern_matching_bindings(source: str) -> str:
    """Strip the bound variable from a pattern-matching ``instanceof`` check.

    ``o instanceof String s`` becomes ``o instanceof String``, and
    ``o instanceof final String s`` (the pattern variable marked
    ``final``, a real, found-in-the-wild shape - see
    IMPLEMENTATION_LOG.md 2026-10-22) becomes the same thing, dropping
    ``final`` too rather than leaving it stranded with nothing left to
    modify. Safe because javalang has no semantic/symbol resolution: a
    later reference to the now-unbound variable name still parses fine
    (it never checks whether an identifier was actually declared), and
    no current CWE rule needs the binding itself. The (rare) case of a
    line break anywhere inside the stripped span is still newline-
    count-safe, same as every other rewrite here.
    """
    return _sub_outside_protected(source, _PATTERN_INSTANCEOF_PATTERN, _keep_instanceof_and_type)


def _sub_outside_protected(
    source: str, pattern: re.Pattern[str], replacement: str | Callable[[re.Match[str]], str]
) -> str:
    """Apply a regex substitution only to real code, not strings/comments.

    Regex-based Java rewrites are only safe if they cannot mutate text
    inside string literals, char literals, or comments. The mask keeps
    source indexes and newlines identical while replacing protected
    characters with spaces, so match spans can be applied back to the
    original source without shifting line numbers.
    """
    masked = _mask_protected_regions(source)
    pieces: list[str] = []
    last_end = 0
    for match in pattern.finditer(masked):
        pieces.append(source[last_end : match.start()])
        pieces.append(replacement(match) if callable(replacement) else replacement)
        last_end = match.end()
    pieces.append(source[last_end:])
    return "".join(pieces)


def _mask_protected_regions(source: str) -> str:
    """Blank string/char literals and comments while preserving indexes/newlines."""
    result = list(source)
    index = 0
    while index < len(source):
        if source.startswith("//", index):
            index = _blank_until_line_end(result, source, index)
        elif source.startswith("/*", index):
            index = _blank_until_block_comment_end(result, source, index)
        elif source[index] == '"':
            index = _blank_until_quoted_literal_end(result, source, index, '"')
        elif source[index] == "'":
            index = _blank_until_quoted_literal_end(result, source, index, "'")
        else:
            index += 1
    return "".join(result)


def _blank_char(result: list[str], source: str, index: int) -> None:
    if source[index] != "\n":
        result[index] = " "


def _blank_until_line_end(result: list[str], source: str, start: int) -> int:
    index = start
    while index < len(source) and source[index] != "\n":
        _blank_char(result, source, index)
        index += 1
    return index


def _blank_until_block_comment_end(result: list[str], source: str, start: int) -> int:
    index = start
    while index < len(source):
        _blank_char(result, source, index)
        if source.startswith("*/", index):
            _blank_char(result, source, index + 1)
            return index + 2
        index += 1
    return index


def _blank_until_quoted_literal_end(result: list[str], source: str, start: int, quote: str) -> int:
    _blank_char(result, source, start)
    index = start + 1
    escaped = False
    while index < len(source):
        char = source[index]
        _blank_char(result, source, index)
        if escaped:
            escaped = False
        elif char == "\\":
            escaped = True
        elif char == quote:
            return index + 1
        index += 1
    return index


def strip_generic_type_annotations(source: str) -> str:
    """Strip JSR 308 type-use annotations from generic type arguments.

    ``List<@NotBlank String>`` is syntax javalang 0.13.0 cannot parse at
    all - the ``<`` immediately followed by ``@`` (modulo whitespace) is
    unambiguous Java: nowhere else can an annotation legally follow a
    ``<``, since that would require it to appear as an operand of a
    less-than comparison. Each matched generic span is scanned once
    more, depth-tracked on nested ``<``/``>``, to also strip an
    annotation run immediately after any comma that sits at that span's
    own top level (``Map<@Valid A, @NotEmpty B>``) - never a bare comma
    elsewhere, so a parameter-declaration annotation
    (``foo(String a, @NotNull String b)``) is left untouched, since
    that comma was never found inside a confirmed generic span to begin
    with. A nested generic's own leading annotation
    (``Set<@Valid Cluster>`` inside ``Map<..., Set<@Valid Cluster>>``)
    is handled independently by its own, separately-triggered match -
    depth-tracking means an outer span's own comma scan never looks
    inside a nested one, so the two never double-process the same text.
    Dropping the matched text (rather than blanking it to spaces, like
    every other rewrite in this module) is still newline-count-safe:
    the replacement is exactly as many ``\\n`` characters as the
    dropped text contained, nothing more.
    """
    masked = _mask_protected_regions(source)
    spans = _type_use_annotation_spans(masked)
    if not spans:
        return source
    pieces: list[str] = []
    last_end = 0
    for start, end in spans:
        pieces.append(source[last_end:start])
        pieces.append("\n" * source.count("\n", start, end))
        last_end = end
    pieces.append(source[last_end:])
    return "".join(pieces)


def _type_use_annotation_spans(masked: str) -> list[tuple[int, int]]:
    spans: list[tuple[int, int]] = []
    for trigger in _GENERIC_ANNOTATION_TRIGGER.finditer(masked):
        open_index = trigger.start()
        close_index = _find_matching_angle_bracket(masked, open_index)
        if close_index is None:
            continue
        spans.extend(_annotation_runs_at_span_top_level(masked, open_index + 1, close_index))
    return spans


def _find_matching_angle_bracket(masked: str, open_index: int) -> int | None:
    depth = 1
    index = open_index + 1
    while index < len(masked):
        char = masked[index]
        if char == "<":
            depth += 1
        elif char == ">":
            depth -= 1
            if depth == 0:
                return index
        index += 1
    return None


def _annotation_runs_at_span_top_level(masked: str, start: int, end: int) -> list[tuple[int, int]]:
    """Find annotation-run spans at this generic span's own top level.

    "Top level" means: right at ``start`` (immediately after the
    span's own opening ``<``), or immediately after a comma found at
    depth 0 relative to this span - never inside a nested ``<...>``
    found along the way, which this function steps over without
    looking inside (that nested span gets its own independent match
    from ``_type_use_annotation_spans``'s own top-level scan instead).
    """
    spans: list[tuple[int, int]] = []
    index = _consume_annotation_run_if_present(masked, start, spans)
    depth = 0
    while index < end:
        char = masked[index]
        if char == "<":
            depth += 1
        elif char == ">":
            depth -= 1
        elif char == "," and depth == 0:
            index = _consume_annotation_run_if_present(masked, index + 1, spans)
            continue
        index += 1
    return spans


def _consume_annotation_run_if_present(
    masked: str, position: int, spans: list[tuple[int, int]]
) -> int:
    match = _TYPE_USE_ANNOTATION_RUN.match(masked, position)
    if match is None:
        return position
    spans.append((position, match.end()))
    return match.end()


_GENERIC_METHOD_REF_TRIGGER = re.compile(r"(?<=[\w.])<")


def strip_generic_method_reference_qualifiers(source: str) -> str:
    """Strip generic type arguments from a method/constructor reference's qualifying type.

    ``Task<?>::getKey`` and ``Task<String>::new`` have no ``javalang``
    grammar at all - confirmed directly that a plain, non-generic
    qualifier (``Task::getKey``) already parses fine, so this is
    specifically about the generic-argument form, not method
    references in general. Safe to drop for the same reason the
    type-use annotation stripper above is: ``javalang`` has no
    semantic/symbol resolution, and no current CWE rule reads a method
    reference's generic type witness, so losing it changes nothing any
    rule observes. The closing ``>`` immediately followed by ``::``
    (modulo whitespace) is unambiguous Java, the same reasoning already
    used for the annotation stripper's own ``<@`` trigger: nowhere else
    does a generic argument list close directly into a method/
    constructor reference operator. Found scanning Apache Syncope's
    `JPATaskDAO.java` (IMPLEMENTATION_LOG.md, 2026-10-22).
    """
    masked = _mask_protected_regions(source)
    spans = _generic_method_reference_spans(masked)
    if not spans:
        return source
    pieces: list[str] = []
    last_end = 0
    for start, end in spans:
        pieces.append(source[last_end:start])
        pieces.append("\n" * source.count("\n", start, end))
        last_end = end
    pieces.append(source[last_end:])
    return "".join(pieces)


def _generic_method_reference_spans(masked: str) -> list[tuple[int, int]]:
    spans: list[tuple[int, int]] = []
    for trigger in _GENERIC_METHOD_REF_TRIGGER.finditer(masked):
        open_index = trigger.start()
        close_index = _find_matching_angle_bracket(masked, open_index)
        if close_index is None:
            continue
        after = close_index + 1
        while after < len(masked) and masked[after] in " \t\r\n":
            after += 1
        if masked.startswith("::", after):
            spans.append((open_index, close_index + 1))
    return spans


def desugar_text_blocks(source: str) -> str:
    """Rewrite triple-double-quote text blocks into equivalent escaped string literals.

    Implements JEP 378's indentation-stripping algorithm directly
    (minimum common leading whitespace across content lines, trailing
    whitespace stripped per line) and preserves the file's total
    newline count, the same line-preservation approach
    ``desugar_simple_records`` already uses, so nothing after a
    rewritten text block has its reported line number shifted.
    """
    pieces: list[str] = []
    scratch = list(source)
    index = last_end = 0
    while index < len(source):
        if source.startswith("//", index):
            index = _blank_until_line_end(scratch, source, index)
        elif source.startswith("/*", index):
            index = _blank_until_block_comment_end(scratch, source, index)
        elif match := _TEXT_BLOCK_PATTERN.match(source, index):
            pieces.extend((source[last_end:index], _rewrite_text_block(match)))
            index = last_end = match.end()
        elif source[index] in ('"', "'"):
            index = _blank_until_quoted_literal_end(scratch, source, index, source[index])
        else:
            index += 1
    pieces.append(source[last_end:])
    return "".join(pieces)


def _rewrite_text_block(match: re.Match[str]) -> str:
    lines = match.group("content").split("\n")
    stripped_lines = _strip_text_block_indentation(lines)
    value = "\n".join(stripped_lines)
    value = _interpret_text_block_escapes(value)
    literal = _escape_for_string_literal(value)

    total_lines = match.group(0).count("\n") + 1
    padding = "\n" * (total_lines - 1)
    return f'"{literal}"{padding}'


def _strip_text_block_indentation(lines: list[str]) -> list[str]:
    """Apply JEP 378's whitespace rules: strip the minimum common leading

    indentation (spaces/tabs only, per the JLS) found across every
    non-blank line, then strip trailing whitespace from every line.
    A blank final entry (present when the closing delimiter sat on its
    own line) naturally becomes an empty string, which - once the
    lines are rejoined with ``\n`` - reproduces the trailing newline
    that case is supposed to have.
    """

    def leading_whitespace(line: str) -> int:
        return len(line) - len(line.lstrip(" \t"))

    non_blank_lines = [line for line in lines if line.strip() != ""]
    min_indent = min((leading_whitespace(line) for line in non_blank_lines), default=0)
    return [line[min_indent:].rstrip() for line in lines]


def _interpret_text_block_escapes(value: str) -> str:
    """Resolve the two escape sequences that only exist inside text blocks.

    ``\\s`` marks a literal trailing space that JEP 378's trailing-
    whitespace stripping would otherwise remove - by the time this
    runs, stripping has already happened (``\\s`` isn't itself a
    whitespace character, so it survives ``rstrip``), so it's safe to
    resolve it to a real space here. A backslash immediately followed
    by an actual newline (a line-continuation, joining what was two
    source lines into one) is dropped entirely - both characters are
    consumed and nothing is emitted for them. Removing that ``\\n``
    only changes the text block's *value*, not the surrounding file's
    line count: the newline being consumed here is a value-internal
    joiner produced by ``"\\n".join(stripped_lines)``, not one of the
    real source newlines ``_rewrite_text_block``'s padding preserves.

    Every other backslash sequence (``\\"``, ``\\\\``, an already-
    present ``\\n`` escape, ...) is passed through untouched for
    ``_escape_for_string_literal`` to resolve afterward, in the same
    order real ``javac`` processes text-block escapes ahead of
    standard string escaping.
    """
    result: list[str] = []
    index = 0
    while index < len(value):
        char = value[index]
        if char == "\\" and index + 1 < len(value):
            next_char = value[index + 1]
            if next_char == "s":
                result.append(" ")
                index += 2
                continue
            if next_char == "\n":
                index += 2
                continue
            result.append(char)
            result.append(next_char)
            index += 2
            continue
        result.append(char)
        index += 1
    return "".join(result)


def _escape_for_string_literal(value: str) -> str:
    """Escape a text block's stripped value for embedding as a normal string literal.

    Walks the string tracking escape state so an already-escaped
    character (part of an existing ``\\"``, ``\\n``, ``\\\\``, ...
    sequence already present in the original text block) is left
    untouched - Java processes escape sequences identically in text
    blocks and normal strings, so re-escaping an already-escaped
    character would corrupt the value (turning ``\\"`` into ``\\\\"``,
    which means something different). Only a genuinely *raw*,
    unescaped double quote or an actual newline character (introduced
    by joining what was multi-line content into one line) gets
    escaped - those are the two characters a normal string literal
    can't contain raw.

    Text-block-only escapes (``\\s``, line-continuation) are already
    resolved by ``_interpret_text_block_escapes`` before this function
    ever runs, so by the time a backslash reaches here it's always a
    standard Java escape (``\\"``, ``\\\\``, an already-present
    ``\\n``, ...) to pass through unchanged.
    """
    result: list[str] = []
    previous_was_unescaped_backslash = False
    for char in value:
        if previous_was_unescaped_backslash:
            result.append(char)
            previous_was_unescaped_backslash = False
            continue
        if char == "\\":
            result.append(char)
            previous_was_unescaped_backslash = True
            continue
        if char == '"':
            result.append('\\"')
        elif char == "\n":
            result.append("\\n")
        else:
            result.append(char)
    return "".join(result)


_CASE_OR_DEFAULT_KEYWORD = re.compile(r"\bcase\b|\bdefault\b")
_CASE_BOUNDARY_CHAR = re.compile(r"[,:]|->")


def desugar_arrow_style_switch_statements(source: str) -> str:
    """Rewrite a single-label arrow-style ``switch`` case to colon-style.

    ``case X -> stmt;`` becomes ``case X: stmt; break;`` (likewise for
    ``default ->`` and for a block or ``throw`` body) - see the module
    docstring for why this is safe and deliberately narrower than it
    looks: a comma-separated multi-label case is never matched here at
    all, and this rewrite is a no-op (still fails to parse, falls
    through to the Tree-sitter path unchanged) for a switch used as an
    *expression*, since javalang cannot parse that at all regardless of
    which case-body style is used.
    """
    masked = _mask_protected_regions(source)
    pieces: list[str] = []
    last_end = 0
    for arrow_start, arrow_end in _find_switch_arrow_triggers(masked):
        if arrow_start < last_end:
            continue
        body_end = _find_arrow_case_body_end(masked, arrow_end)
        if body_end is None:
            continue
        pieces.append(source[last_end:arrow_start])
        pieces.append(":")
        pieces.append(source[arrow_end:body_end])
        pieces.append(" break;")
        last_end = body_end
    pieces.append(source[last_end:])
    return "".join(pieces)


def _find_switch_arrow_triggers(masked: str) -> list[tuple[int, int]]:
    """Find each genuine single-label switch-case arrow's (start, end).

    Scans forward from every ``case``/``default`` keyword (both are
    reserved words - unambiguous wherever they appear in valid Java) to
    whichever of ``,``/``:``/``->`` comes first. A comma means a multi-
    label case (left untouched - colon-style has no equivalent single-
    label-list syntax); a colon means it is already colon-style
    (nothing to do); only an arrow found first is a trigger.
    """
    triggers: list[tuple[int, int]] = []
    for keyword in _CASE_OR_DEFAULT_KEYWORD.finditer(masked):
        boundary = _CASE_BOUNDARY_CHAR.search(masked, keyword.end())
        if boundary is not None and boundary.group() == "->":
            triggers.append((boundary.start(), boundary.end()))
    return triggers


def _find_arrow_case_body_end(masked: str, body_start: int) -> int | None:
    """Find the index just past an arrow-case body, or ``None`` if unclear.

    A block body (``{ ... }``) ends at its own matching ``}``. Anything
    else (a single statement, a ``throw``) ends at the first ``;`` found
    at bracket depth 0 - tracking ``(``/``[``/``{`` depth so a nested
    lambda's own ``->`` or a ``for(init; cond; update)``'s own
    semicolons are never mistaken for the body's own terminator. Returns
    ``None`` on anything unexpected (e.g. a closing bracket with no
    matching open one) rather than guessing.
    """
    index = body_start
    length = len(masked)
    while index < length and masked[index] in " \t\r\n":
        index += 1
    if index < length and masked[index] == "{":
        depth = 1
        index += 1
        while index < length and depth > 0:
            if masked[index] == "{":
                depth += 1
            elif masked[index] == "}":
                depth -= 1
            index += 1
        return index if depth == 0 else None
    depth = 0
    while index < length:
        char = masked[index]
        if char in "([{":
            depth += 1
        elif char in ")]}":
            if depth == 0:
                return None
            depth -= 1
        elif char == ";" and depth == 0:
            return index + 1
        index += 1
    return None


_SWITCH_HEADER_TRIGGER = re.compile(r"\bswitch\s*\(")
_SIMPLE_SUBJECT = re.compile(r"^[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*$")
_NULL_DEFAULT_ARM = re.compile(r"\s*null\s*,\s*default\s*->")
_NULL_ARM = re.compile(r"\s*null\s*->")
_TYPE_PATTERN_ARM = re.compile(r"\s*([A-Za-z_][\w.]*(?:<[^<>]*>)?(?:\[\])*)\s+([A-Za-z_]\w*)\s*->")
_DEFAULT_ARM = re.compile(r"\s*->")
_STATEMENT_POSITION_PRECEDING_CHARS = frozenset({"{", "}", ";", ":"})


def _looks_like_a_statement_position(masked: str, index: int) -> bool:
    """Whether ``switch`` at ``index`` is used as a statement, not a value.

    Defense in depth on top of the already-confirmed-safe-no-op finding
    below: this rewrite is a full control-flow restructuring, more
    invasive than the constant-label one, so it is worth affirmatively
    detecting a switch *expression* (``int x = switch(y) {...}``,
    a `return switch(y) {...}`, a method argument, ...) and skipping it
    outright, rather than relying only on the already-verified fact
    that the resulting ``if``/``else`` text still fails to parse there
    too (confirmed directly - see IMPLEMENTATION_LOG.md 2026-10-22 -
    but this check means that fact is never the *only* thing standing
    between this rewrite and a wrong AST).
    """
    cursor = index - 1
    while cursor >= 0 and masked[cursor] in " \t\r\n":
        cursor -= 1
    return cursor < 0 or masked[cursor] in _STATEMENT_POSITION_PRECEDING_CHARS


def desugar_type_pattern_switch_statements(source: str) -> str:
    """Rewrite a type-pattern ``switch`` statement to an ``if``/``else`` chain.

    See the module docstring for the full scope/safety discussion. In
    short: only rewritten when the subject is a simple identifier/
    dotted path (safe to repeat in every generated ``instanceof``
    check) and every arm is a plain type pattern, bare ``null``,
    ``default``, or ``null, default`` together, with ``default``/
    ``null, default`` only ever the *last* arm if present at all - any
    other shape (a guarded pattern, a constant label, a misplaced
    default, an unresolvable subject or body boundary) leaves the
    *whole* switch untouched rather than guessing at a partial
    translation.
    """
    masked = _mask_protected_regions(source)
    pieces: list[str] = []
    last_end = 0
    for switch_match in _SWITCH_HEADER_TRIGGER.finditer(masked):
        switch_start = switch_match.start()
        if switch_start < last_end or not _looks_like_a_statement_position(masked, switch_start):
            continue
        rewritten = _try_rewrite_type_pattern_switch(
            source, masked, switch_start, switch_match.end() - 1
        )
        if rewritten is None:
            continue
        replacement, span_end = rewritten
        pieces.append(source[last_end:switch_start])
        pieces.append(replacement)
        last_end = span_end
    pieces.append(source[last_end:])
    return "".join(pieces)


def _try_rewrite_type_pattern_switch(
    source: str, masked: str, switch_start: int, paren_open: int
) -> tuple[str, int] | None:
    paren_close = _find_matching_close(masked, paren_open, "(", ")")
    if paren_close is None:
        return None
    subject = source[paren_open + 1 : paren_close].strip()
    if not _SIMPLE_SUBJECT.match(subject):
        return None
    brace_open = paren_close + 1
    while brace_open < len(masked) and masked[brace_open] in " \t\r\n":
        brace_open += 1
    if brace_open >= len(masked) or masked[brace_open] != "{":
        return None
    brace_close = _find_matching_close(masked, brace_open, "{", "}")
    if brace_close is None:
        return None
    arms = _parse_type_pattern_arms(masked, brace_open + 1, brace_close)
    if arms is None:
        return None
    original_span = source[switch_start : brace_close + 1]
    replacement = _build_if_else_chain(source, subject, arms, switch_start, brace_close)
    if original_span.count("\n") != replacement.count("\n"):
        return None
    return replacement, brace_close + 1


def _find_matching_close(
    masked: str, open_index: int, open_char: str, close_char: str
) -> int | None:
    depth = 1
    index = open_index + 1
    length = len(masked)
    while index < length:
        if masked[index] == open_char:
            depth += 1
        elif masked[index] == close_char:
            depth -= 1
            if depth == 0:
                return index
        index += 1
    return None


def _parse_type_pattern_arms(
    masked: str, body_start: int, body_end: int
) -> list[tuple[str, str | None, str | None, int, int, int]] | None:
    """Classify every case/default arm between ``body_start``/``body_end``.

    Returns ``None`` (bail on the whole switch) if any arm isn't one of
    the understood shapes, or if a ``default``/``null, default`` arm
    appears anywhere but last, or if *every* arm is ``default``/``null,
    default`` (no type/``null`` arm at all - independent QA review,
    IMPLEMENTATION_LOG.md 2026-10-22, found this produced a dangling
    ``else`` with no preceding ``if``: safe, since it still fails to
    parse and falls through to Tree-sitter, but an avoidable fallback
    for a shape this rewrite can simply decline instead). Advances its
    own cursor past each arm's full span (not a blind ``finditer`` over
    the whole range) - a bare ``default`` keyword occurring *inside* an
    already-classified ``case null, default ->`` label must never be
    found again as if it were a second, separate arm. Each arm's own
    ``case``/``default`` keyword start is kept (not just where its
    ``->`` ends) so the caller can preserve the exact source text
    *between* one arm and the next, rather than only each arm's body.
    """
    arms: list[tuple[str, str | None, str | None, int, int, int]] = []
    cursor = body_start
    while True:
        keyword = _CASE_OR_DEFAULT_KEYWORD.search(masked, cursor, body_end)
        if keyword is None:
            break
        is_default_keyword = masked[keyword.start() : keyword.end()] == "default"
        arm = _classify_one_arm(masked, keyword.end(), is_default_keyword)
        if arm is None:
            return None
        kind, type_text, binding_text, arrow_end = arm
        body_end_index = _find_arrow_case_body_end(masked, arrow_end)
        if body_end_index is None or body_end_index > body_end:
            return None
        arms.append((kind, type_text, binding_text, keyword.start(), arrow_end, body_end_index))
        cursor = body_end_index
    if not arms:
        return None
    for non_final_arm in arms[:-1]:
        if non_final_arm[0] == "else":
            return None
    if all(arm[0] == "else" for arm in arms):
        return None
    return arms


def _classify_one_arm(
    masked: str, start: int, is_default_keyword: bool
) -> tuple[str, str | None, str | None, int] | None:
    if is_default_keyword:
        match = _DEFAULT_ARM.match(masked, start)
        return ("else", None, None, match.end()) if match else None
    match = _NULL_DEFAULT_ARM.match(masked, start)
    if match is not None:
        return ("else", None, None, match.end())
    match = _NULL_ARM.match(masked, start)
    if match is not None:
        return ("null", None, None, match.end())
    match = _TYPE_PATTERN_ARM.match(masked, start)
    if match is not None:
        return ("type", match.group(1), match.group(2), match.end())
    return None


def _build_if_else_chain(
    source: str,
    subject: str,
    arms: list[tuple[str, str | None, str | None, int, int, int]],
    switch_start: int,
    brace_close: int,
) -> str:
    """Rebuild the switch's full span as an ``if``/``else if``/``else`` chain.

    Preserves every byte of source *between* the synthesized headers -
    comments, blank lines, the gap after the switch's own header, the
    trailing gap before the switch's closing brace - by copying it
    through verbatim, rather than keeping only each arm's body text and
    dumping the whole newline deficit as padding at the very end. Each
    synthesized header (``if (...)``, ``else if (...)``, ``else``) is
    itself padded to match the newline count of the original
    ``case``/``default`` clause it replaces, so a per-statement line
    number *inside* the rewritten switch - not just the file's total
    newline count - stays correct. Found needed by independent QA
    review (IMPLEMENTATION_LOG.md, 2026-10-22): the previous version
    only kept each arm's own body text, silently dropping every
    inter-arm gap - safe (never a wrong AST) but wrong for line-number
    traceability, confirmed on the real file this rewrite was built
    for (`DefaultNotificationManager.java`).
    """
    pieces: list[str] = [_replace_preserving_newlines(source[switch_start : arms[0][3]], "")]
    for index, (kind, type_text, binding_text, keyword_start, arrow_end, body_end) in enumerate(
        arms
    ):
        if index > 0:
            previous_body_end = arms[index - 1][5]
            pieces.append(source[previous_body_end:keyword_start])
        if kind == "type":
            condition = f"{subject} instanceof {type_text} {binding_text}"
            header = f"if ({condition})" if index == 0 else f"else if ({condition})"
        elif kind == "null":
            condition = f"{subject} == null"
            header = f"if ({condition})" if index == 0 else f"else if ({condition})"
        else:
            header = "else"
        pieces.append(_replace_preserving_newlines(source[keyword_start:arrow_end], header))
        pieces.append(" ")
        pieces.append(source[arrow_end:body_end])
    last_body_end = arms[-1][5]
    pieces.append(_replace_preserving_newlines(source[last_body_end : brace_close + 1], ""))
    return "".join(pieces)


def _replace_preserving_newlines(original_span: str, replacement: str) -> str:
    """Replace a span with ``replacement``, padded to the same newline count."""
    return replacement + "\n" * original_span.count("\n")


_CASE_KEYWORD = re.compile(r"\bcase\b")
_UNSAFE_CONSTANT_LABEL = re.compile(r"^\s*(?:null|default)\s*$")


def desugar_multi_label_constant_switch_cases(source: str) -> str:
    """Rewrite a multi-label constant arrow-style case to repeated colon labels.

    See the module docstring for the full scope/safety discussion. In
    short: ``case A, B, C -> stmt;`` becomes ``case A: case B: case C:
    stmt; break;`` - every label's own original text is reused
    byte-for-byte, so this can never alter a label's value, and the
    body is kept verbatim (not re-derived), the same approach already
    proven safe by the single-label rewrite above.
    """
    masked = _mask_protected_regions(source)
    pieces: list[str] = []
    last_end = 0
    for case_start, labels, arrow_end in _find_multi_label_arrow_triggers(masked):
        if case_start < last_end:
            continue
        if any(_is_unsafe_constant_label(source[start:end]) for start, end in labels):
            continue
        body_end = _find_arrow_case_body_end(masked, arrow_end)
        if body_end is None:
            continue
        pieces.append(source[last_end:case_start])
        pieces.append(_rewrite_multi_label_header(source, case_start, labels))
        pieces.append(source[arrow_end:body_end])
        pieces.append(" break;")
        last_end = body_end
    pieces.append(source[last_end:])
    return "".join(pieces)


def _is_unsafe_constant_label(label_text: str) -> bool:
    return bool(_UNSAFE_CONSTANT_LABEL.match(label_text))


def _rewrite_multi_label_header(source: str, case_start: int, labels: list[tuple[int, int]]) -> str:
    """Rebuild ``case A, B, C ->`` as ``case A: case B: case C :``.

    Only the delimiters change - every label's own original text
    (including any internal whitespace) is reused verbatim, so this
    never alters a label's value and never changes the span's newline
    count (a comma and an arrow are both single-line tokens, same as
    the colon and space replacing them).
    """
    parts: list[str] = [source[case_start : labels[0][1]]]
    for start, end in labels[1:]:
        parts.append(" : case")
        parts.append(source[start:end])
    parts.append(":")
    return "".join(parts)


def _find_multi_label_arrow_triggers(
    masked: str,
) -> list[tuple[int, list[tuple[int, int]], int]]:
    """Find each multi-label arrow-style case: its labels and arrow end.

    Scans forward from every ``case`` keyword, splitting on bracket-
    depth-0 commas (depth-tracked in case a label is itself a
    parenthesized constant expression) until the first ``:``/``->``
    boundary. A colon found first means this is already colon-style
    (nothing to do); fewer than two labels means this is a
    single-label case, left for `desugar_arrow_style_switch_statements`
    instead - the two rewrites' triggers are disjoint by construction.
    A bracket going negative (an unexpected shape, e.g. the keyword
    wasn't really inside a label position) bails this keyword's scan
    without recording a trigger, rather than guessing. The arrow's own
    *start* is never returned separately - it is always exactly the
    last label's end, already in ``labels``.
    """
    triggers: list[tuple[int, list[tuple[int, int]], int]] = []
    length = len(masked)
    for keyword in _CASE_KEYWORD.finditer(masked):
        labels: list[tuple[int, int]] = []
        label_start = keyword.end()
        index = label_start
        depth = 0
        while index < length:
            char = masked[index]
            if char in "([{":
                depth += 1
                index += 1
                continue
            if char in ")]}":
                depth -= 1
                if depth < 0:
                    break
                index += 1
                continue
            if depth == 0 and char == ",":
                labels.append((label_start, index))
                label_start = index + 1
                index += 1
                continue
            if depth == 0 and char == ":":
                break
            if depth == 0 and masked.startswith("->", index):
                labels.append((label_start, index))
                if len(labels) > 1:
                    triggers.append((keyword.start(), labels, index + 2))
                break
            index += 1
    return triggers
