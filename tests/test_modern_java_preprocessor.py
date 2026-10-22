"""Tests for vibeguard.layer1_static._modern_java_preprocessor."""

from __future__ import annotations

from pathlib import Path

import javalang
import pytest

from vibeguard.layer1_static._modern_java_preprocessor import (
    desugar_array_constructor_references,
    desugar_arrow_style_switch_statements,
    desugar_multi_label_constant_switch_cases,
    desugar_simple_records,
    desugar_text_blocks,
    desugar_type_pattern_switch_statements,
    preprocess,
    strip_generic_method_reference_qualifiers,
    strip_generic_type_annotations,
    strip_pattern_matching_bindings,
    strip_sealed_modifiers,
)


def test_simple_record_becomes_parseable_class_with_fields() -> None:
    rewritten = desugar_simple_records("public record UserDto(String name, int age) {}")
    tree = javalang.parse.parse(rewritten)

    cls = tree.types[0]
    assert cls.name == "UserDto"
    field_names = [d.name for f in cls.body for d in f.declarators]
    assert field_names == ["name", "age"]


def test_record_with_generics_and_implements_is_parseable() -> None:
    rewritten = desugar_simple_records(
        "public record Point(int x, int y) implements Comparable<Point> {}"
    )
    tree = javalang.parse.parse(rewritten)

    cls = tree.types[0]
    assert cls.name == "Point"
    assert [i.name for i in cls.implements] == ["Comparable"]


def test_record_with_varargs_is_parseable() -> None:
    rewritten = desugar_simple_records("public record Args(String... values) {}")
    tree = javalang.parse.parse(rewritten)

    field = tree.types[0].body[0]
    assert field.type.name == "String"
    assert field.type.dimensions  # rewritten to an array type


def test_record_with_non_empty_body_is_left_untouched() -> None:
    """A record with a compact constructor is out of scope for this shim.

    Must not be silently mistranslated - left as-is, so it fails to
    parse exactly the same way it did before the preprocessor existed.
    """
    source = "public record Foo(String a) { public Foo { a = a.trim(); } }"
    assert desugar_simple_records(source) == source


def test_preserves_total_newline_count_for_multiline_record() -> None:
    """Content after a rewritten record must keep its original line number.

    File/line traceability is Layer 1's core value; a transform that
    shifted line numbers for everything following a record would be
    worse than not transforming at all.
    """
    source = (
        "public record UserDto(\n"
        "    String name,\n"
        "    int age\n"
        ") {}\n"
        "\n"
        "public class Next {\n"
        "    void marker() {}\n"
        "}\n"
    )
    rewritten = desugar_simple_records(source)

    assert rewritten.count("\n") == source.count("\n")

    tree = javalang.parse.parse(rewritten)
    next_class = next(t for t in tree.types if t.name == "Next")
    assert next_class.position.line == 6


def test_multiline_record_fields_report_their_own_original_line() -> None:
    """Each field must report its real source line, not the record's.

    Compressing every field onto the record's opening line would make
    a CWE finding on e.g. a `password` field point at the wrong line
    in any multiline record - a real traceability regression, not
    just a cosmetic one.
    """
    source = "public record UserDto(\n    String name,\n    int age\n) {}\n"
    rewritten = desugar_simple_records(source)

    tree = javalang.parse.parse(rewritten)
    fields_by_name = {
        d.name: field.position.line for field in tree.types[0].body for d in field.declarators
    }

    assert fields_by_name == {"name": 2, "age": 3}


def test_sealed_class_modifier_and_permits_clause_are_stripped() -> None:
    """javalang has no grammar for ``sealed``/``permits`` - both must go."""
    source = "public sealed class Shape permits Circle, Square {\n    int x;\n}\n"
    rewritten = strip_sealed_modifiers(source)
    tree = javalang.parse.parse(rewritten)

    assert tree.types[0].name == "Shape"


def test_non_sealed_modifier_is_stripped() -> None:
    rewritten = strip_sealed_modifiers("public non-sealed class Circle extends Shape {}")
    tree = javalang.parse.parse(rewritten)

    assert tree.types[0].name == "Circle"


def test_sealed_interface_is_stripped() -> None:
    rewritten = strip_sealed_modifiers(
        "public sealed interface Vehicle permits Car, Truck {}\n"
        "interface Car extends Vehicle {}\n"
        "interface Truck extends Vehicle {}\n"
    )
    tree = javalang.parse.parse(rewritten)

    assert tree.types[0].name == "Vehicle"


def test_sealed_stripping_preserves_line_number_across_multiline_permits() -> None:
    """A multi-line ``permits`` clause must not shift later line numbers.

    A real ``permits`` list can be long enough to wrap; deleting it
    outright (instead of blanking it to matching newlines) would make
    a CWE finding on ``password`` below report the wrong line - a real
    traceability regression, not a cosmetic one.
    """
    source = (
        "public sealed class Shape\n"
        "    permits Circle, Square {\n"
        '    private String password = "hunter2";\n'
        "}\n"
    )
    rewritten = strip_sealed_modifiers(source)

    assert rewritten.count("\n") == source.count("\n")

    tree = javalang.parse.parse(rewritten)
    field = tree.types[0].body[0]
    assert field.position.line == 3


def test_sealed_words_inside_string_literals_are_not_stripped() -> None:
    source = 'class A { String password = "sealed non-sealed secret permits X {"; }\n'
    rewritten = preprocess(source)
    tree = javalang.parse.parse(rewritten)

    field = tree.types[0].body[0]
    value = field.declarators[0].initializer.value
    assert value == '"sealed non-sealed secret permits X {"'


def test_sealed_words_inside_comments_are_not_rewritten() -> None:
    source = "// public sealed class Fake permits X {\nclass A { int marker = 1; }\n"
    rewritten = preprocess(source)

    assert rewritten.startswith("// public sealed class Fake permits X {")
    tree = javalang.parse.parse(rewritten)
    assert tree.types[0].name == "A"


def test_pattern_matching_instanceof_binding_is_stripped() -> None:
    """``o instanceof String s`` has no javalang grammar for the ``s`` binding."""
    source = (
        "public class Checker {\n"
        "    boolean check(Object o) {\n"
        "        return o instanceof String s && s.length() > 0;\n"
        "    }\n"
        "}\n"
    )
    rewritten = strip_pattern_matching_bindings(source)
    tree = javalang.parse.parse(rewritten)

    assert tree.types[0].name == "Checker"


def test_pattern_matching_instanceof_with_generics_is_stripped() -> None:
    source = "boolean check(Object o) { return o instanceof java.util.List<String> items; }"
    rewritten = strip_pattern_matching_bindings(source)

    assert "items" not in rewritten
    assert "instanceof java.util.List<String>" in rewritten


def test_pattern_matching_instanceof_preserves_line_number_across_linebreak() -> None:
    """A binding split across a line break must still preserve later line numbers."""
    source = (
        "public class Checker {\n"
        "    boolean check(Object o) {\n"
        "        if (o instanceof String\n"
        "                s) {\n"
        '            String secret = "hunter2";\n'
        "        }\n"
        "        return false;\n"
        "    }\n"
        "}\n"
    )
    rewritten = strip_pattern_matching_bindings(source)

    assert rewritten.count("\n") == source.count("\n")

    tree = javalang.parse.parse(rewritten)
    method = tree.types[0].body[0]
    local_var = method.body[0].then_statement.statements[0]
    assert local_var.position.line == 5


def test_pattern_matching_instanceof_with_final_binding_is_stripped() -> None:
    """``o instanceof final String s`` (the pattern variable marked
    ``final``) - found in real code (Apache Syncope, IMPLEMENTATION_LOG.md
    2026-10-22) causing a native-crash-prone Tree-sitter fallback.
    ``final`` must be dropped along with the binding, not left stranded
    with nothing left to modify."""
    source = "boolean check(Object o) { return o instanceof final String s && s.length() > 0; }"
    rewritten = strip_pattern_matching_bindings(source)

    assert "final" not in rewritten
    assert "s.length" in rewritten  # the later reference is untouched
    assert "instanceof String" in rewritten
    javalang.parse.parse(f"class X {{ {rewritten} }}")


def test_pattern_matching_instanceof_with_final_and_generics_is_stripped() -> None:
    source = "boolean check(Object o) { return o instanceof final java.util.List<String> items; }"
    rewritten = strip_pattern_matching_bindings(source)

    assert "final" not in rewritten
    assert "items" not in rewritten
    assert "instanceof java.util.List<String>" in rewritten


def test_pattern_instanceof_text_inside_string_literals_is_not_stripped() -> None:
    source = 'class A { String text = "o instanceof String value"; }\n'
    rewritten = preprocess(source)
    tree = javalang.parse.parse(rewritten)

    field = tree.types[0].body[0]
    value = field.declarators[0].initializer.value
    assert value == '"o instanceof String value"'


def test_text_block_is_rewritten_to_equivalent_string_literal() -> None:
    """JEP 378's canonical example: common leading indentation is stripped."""
    source = (
        "public class Html {\n"
        '    String page = """\n'
        "                  <html>\n"
        "                      <body>\n"
        "                      </body>\n"
        "                  </html>\n"
        '                  """;\n'
        "}\n"
    )
    rewritten = desugar_text_blocks(source)
    tree = javalang.parse.parse(rewritten)

    field = tree.types[0].body[0]
    value = field.declarators[0].initializer.value
    assert value == '"<html>\\n    <body>\\n    </body>\\n</html>\\n"'


def test_text_block_preserves_total_newline_count() -> None:
    source = (
        "public class Html {\n"
        '    String page = """\n'
        "        hello\n"
        '        """;\n'
        "\n"
        "    int marker = 1;\n"
        "}\n"
    )
    rewritten = desugar_text_blocks(source)

    assert rewritten.count("\n") == source.count("\n")

    tree = javalang.parse.parse(rewritten)
    marker_field = tree.types[0].body[1]
    assert marker_field.position.line == 6


def test_text_block_does_not_double_escape_existing_escape_sequences() -> None:
    """A pre-existing ``\\"`` or ``\\n`` in the source must not be re-escaped.

    Naively replacing every raw ``"`` with ``\\"`` would turn an
    already-escaped ``\\"`` into ``\\\\"`` - a literal backslash
    followed by an escaped quote, corrupting the string's real value.
    """
    source = 'String s = """\n    already \\"escaped\\" and a \\n literal\n    """;\n'
    rewritten = desugar_text_blocks(source)
    tree = javalang.parse.parse(f"class C {{ {rewritten} }}")

    field = tree.types[0].body[0]
    value = field.declarators[0].initializer.value
    # The closing delimiter sits on its own line, so JEP 378 counts that
    # as a trailing blank content line - real javac gives this value a
    # trailing "\n" too, not just this preprocessor.
    assert value == '"already \\"escaped\\" and a \\n literal\\n"'


def test_text_block_backslash_s_escape_becomes_literal_trailing_space() -> None:
    """``\\s`` marks a trailing space that JEP 378's rstrip would otherwise eat.

    Without interpreting this text-block-only escape, javalang rejected
    the rewritten literal outright ("Illegal escape character") since
    ``\\s`` has no meaning in an ordinary Java string - a real parse
    failure on valid Java 15+ source, not just an inexact value.
    """
    source = 'String s = """\n    abc\\s\n    def\n    """;\n'
    rewritten = desugar_text_blocks(source)
    tree = javalang.parse.parse(f"class C {{ {rewritten} }}")

    field = tree.types[0].body[0]
    value = field.declarators[0].initializer.value
    assert value == '"abc \\ndef\\n"'


def test_text_block_line_continuation_suppresses_the_line_break() -> None:
    """A backslash immediately before a newline joins the two lines with no break."""
    source = 'String s = """\n    abc\\\n    def\n    """;\n'
    rewritten = desugar_text_blocks(source)
    tree = javalang.parse.parse(f"class C {{ {rewritten} }}")

    field = tree.types[0].body[0]
    value = field.declarators[0].initializer.value
    assert value == '"abcdef\\n"'


def test_text_block_line_continuation_preserves_total_newline_count() -> None:
    """Consuming a value-internal newline must not shift real source line numbers.

    The newline removed by line-continuation lives inside the text
    block's *value* (produced by joining stripped lines), not in the
    surrounding file text - a subsequent declaration must still report
    its real source line.
    """
    source = (
        "public class Html {\n"
        '    String page = """\n'
        "        abc\\\n"
        "        def\n"
        '        """;\n'
        "\n"
        "    int marker = 1;\n"
        "}\n"
    )
    rewritten = desugar_text_blocks(source)

    assert rewritten.count("\n") == source.count("\n")

    tree = javalang.parse.parse(rewritten)
    marker_field = tree.types[0].body[1]
    assert marker_field.position.line == 7


def test_text_block_content_is_not_rewritten_by_later_code_transforms() -> None:
    source = (
        "public class Text {\n"
        '    String password = """\n'
        "        sealed class Fake permits X {\n"
        "        o instanceof String value\n"
        '        """;\n'
        "}\n"
    )
    rewritten = preprocess(source)
    tree = javalang.parse.parse(rewritten)

    field = tree.types[0].body[0]
    value = field.declarators[0].initializer.value
    assert "sealed class Fake permits X" in value
    assert "o instanceof String value" in value


def test_text_block_with_embedded_secret_is_detected_by_cwe_798(tmp_path: Path) -> None:
    """End-to-end proof: a secret inside a text block is still findable.

    Parsing without corrupting the string's value is necessary but not
    sufficient - this locks in that the full pipeline (parse_file, which
    already calls preprocess -> javalang -> cwe_798) produces a correct
    finding, not just a parse.
    """
    from vibeguard.layer1_static import ast_parser
    from vibeguard.layer1_static.rules import cwe_798

    source = (
        "public class Config {\n"
        '    String password = """\n'
        "        hunter2\n"
        '        """;\n'
        "}\n"
    )
    java_file = tmp_path / "Config.java"
    java_file.write_text(source)

    parsed = ast_parser.parse_file(java_file)
    assert parsed.status == ast_parser.ParseStatus.OK

    findings = cwe_798.detect_in_java(parsed)
    assert any("password" in f.identifier.lower() for f in findings)


def test_generic_type_use_annotation_is_stripped() -> None:
    rewritten = strip_generic_type_annotations("class X { private List<@NotBlank String> names; }")
    tree = javalang.parse.parse(rewritten)

    field = tree.types[0].body[0]
    assert field.type.name == "List"
    assert field.type.arguments[0].type.name == "String"


def test_generic_type_use_annotation_with_stacked_annotations_is_stripped() -> None:
    rewritten = strip_generic_type_annotations(
        "class X { private List<@NotEmpty @Size(max = 1024) String> executable; }"
    )
    tree = javalang.parse.parse(rewritten)

    field = tree.types[0].body[0]
    assert field.type.arguments[0].type.name == "String"


def test_generic_type_use_annotation_with_parenthesized_comma_argument_is_stripped() -> None:
    """An annotation argument itself containing a comma (a validation
    message) must not confuse the top-level comma scan."""
    rewritten = strip_generic_type_annotations(
        'class X { private Set<@Size(max = 255, message = "too long") String> tags; }'
    )
    tree = javalang.parse.parse(rewritten)

    field = tree.types[0].body[0]
    assert field.type.arguments[0].type.name == "String"


def test_nested_generic_with_comma_separated_annotated_arguments_is_stripped() -> None:
    """Both a top-level comma-separated argument and a nested generic's
    own leading annotation must be stripped, independently."""
    rewritten = strip_generic_type_annotations(
        "class X { private Map<@Valid Command, @NotEmpty Set<@Valid Cluster>> m; }"
    )
    tree = javalang.parse.parse(rewritten)

    field = tree.types[0].body[0]
    first_arg, second_arg = field.type.arguments
    assert first_arg.type.name == "Command"
    assert second_arg.type.name == "Set"
    assert second_arg.type.arguments[0].type.name == "Cluster"


def test_generic_type_use_annotation_preserves_total_newline_count() -> None:
    source = "class X {\n    private List<@NotBlank\n        String> names;\n}\n"
    rewritten = strip_generic_type_annotations(source)
    assert rewritten.count("\n") == source.count("\n")
    javalang.parse.parse(rewritten)  # must still parse after the rewrite


def test_parameter_declaration_annotation_after_comma_is_not_touched() -> None:
    """A normal parameter-declaration annotation (already valid, pre-
    JSR-308 syntax javalang already parses fine) must survive
    untouched - that comma was never found inside a confirmed generic
    span, unlike a type-use annotation's comma."""
    source = "class X { void foo(String a, @NotNull String b) {} }"
    assert strip_generic_type_annotations(source) == source


def test_less_than_comparison_followed_by_annotation_like_text_is_left_alone() -> None:
    """A bare '<' with no '@' immediately after it is never touched -
    this only fires on the unambiguous '<@' sequence."""
    source = "class X { void f() { if (a < b) { g(); } } }"
    assert strip_generic_type_annotations(source) == source


def test_generic_type_use_annotation_text_inside_string_literal_is_not_stripped() -> None:
    source = 'class X { String s = "List<@NotBlank String>"; }'
    assert strip_generic_type_annotations(source) == source


def test_generic_type_use_annotation_text_inside_comment_is_not_stripped() -> None:
    source = "class X {\n    // List<@NotBlank String>\n    int x;\n}\n"
    assert strip_generic_type_annotations(source) == source


def test_generic_type_use_annotation_lets_javalang_parse_without_tree_sitter_fallback(
    tmp_path: Path,
) -> None:
    """End-to-end proof this closes the crash-risk gap it was built for.

    IMPLEMENTATION_LOG.md (2026-10-20): scanning Netflix/genie found
    this exact syntax forces the Tree-sitter fallback, which then
    crashed the native binding at a ~90% rate on a realistically sized
    file - a risk the fallback design never measured at this size.
    Confirming javalang succeeds directly (``tree`` set, ``tree_sitter``
    left ``None``) is the actual fix, not merely "it still parses
    somehow."
    """
    from vibeguard.layer1_static import ast_parser

    source = (
        "public class TitusAgentLauncherProperties {\n"
        "    private java.util.List<@NotBlank String> entryPointTemplate ="
        ' java.util.Arrays.asList("/bin/genie-agent");\n'
        "}\n"
    )
    java_file = tmp_path / "TitusAgentLauncherProperties.java"
    java_file.write_text(source)

    parsed = ast_parser.parse_file(java_file)

    assert parsed.status == ast_parser.ParseStatus.OK
    assert parsed.tree is not None
    assert parsed.tree_sitter is None


def test_arrow_switch_statement_single_statement_body_is_rewritten() -> None:
    """The real Apache Syncope shape (IMPLEMENTATION_LOG.md 2026-10-22):
    a single-label arrow case whose body is one statement."""
    source = (
        "class X {\n"
        "    void f(String name) {\n"
        "        switch (name) {\n"
        '            case "A" ->\n'
        "                System.out.println(1);\n"
        '            case "B" ->\n'
        "                System.out.println(2);\n"
        "            default ->\n"
        "                System.out.println(3);\n"
        "        }\n"
        "    }\n"
        "}\n"
    )
    rewritten = desugar_arrow_style_switch_statements(source)
    tree = javalang.parse.parse(rewritten)

    assert tree.types[0].name == "X"
    assert rewritten.count("\n") == source.count("\n")


def test_arrow_switch_statement_block_body_is_rewritten() -> None:
    source = (
        "class X {\n"
        "    void f(int y) {\n"
        "        switch (y) {\n"
        "            case 1: {\n"
        "            }\n"
        "            case 2 -> {\n"
        "                System.out.println(1);\n"
        "                System.out.println(2);\n"
        "            }\n"
        "            default -> {\n"
        "                System.out.println(0);\n"
        "            }\n"
        "        }\n"
        "    }\n"
        "}\n"
    )
    rewritten = desugar_arrow_style_switch_statements(source)
    javalang.parse.parse(rewritten)


def test_arrow_switch_statement_throw_body_is_rewritten() -> None:
    source = (
        "class X {\n"
        "    void f(int y) {\n"
        "        switch (y) {\n"
        "            case 1 -> throw new RuntimeException();\n"
        "            default -> System.out.println(0);\n"
        "        }\n"
        "    }\n"
        "}\n"
    )
    rewritten = desugar_arrow_style_switch_statements(source)
    javalang.parse.parse(rewritten)


def test_arrow_switch_statement_with_lambda_in_body_is_not_confused() -> None:
    """A lambda's own ``->`` inside the case body must not be mistaken
    for a second case arrow, and the body's real terminating ``;`` must
    be found past the lambda's own parens, not inside them."""
    source = (
        "class X {\n"
        "    void f(int y, java.util.List<String> list) {\n"
        "        switch (y) {\n"
        "            case 1 -> list.forEach(s -> System.out.println(s));\n"
        "            default -> System.out.println(0);\n"
        "        }\n"
        "    }\n"
        "}\n"
    )
    rewritten = desugar_arrow_style_switch_statements(source)
    javalang.parse.parse(rewritten)


def test_arrow_switch_statement_multi_label_case_is_left_untouched() -> None:
    """Colon-style has no equivalent single-label-list syntax, so a
    comma-separated multi-label arrow case is deliberately never
    rewritten, even though an unrelated single-label case in the same
    switch block (here, ``default``) still is - each case arm is
    found and handled independently."""
    source = (
        "class X {\n"
        "    void f(int y) {\n"
        "        switch (y) {\n"
        "            case 1, 2 -> System.out.println(1);\n"
        "            default -> System.out.println(0);\n"
        "        }\n"
        "    }\n"
        "}\n"
    )
    rewritten = desugar_arrow_style_switch_statements(source)

    assert "case 1, 2 -> System.out.println(1);" in rewritten
    assert "default : System.out.println(0); break;" in rewritten


def test_arrow_switch_expression_is_left_as_a_safe_no_op() -> None:
    """A switch used as a *value* (here, an assignment RHS) must still
    fail to parse after this rewrite, not succeed with the wrong
    semantics - javalang cannot parse switch-as-expression at all,
    colon-style bodies included, so this is a true no-op for it, never
    a silently-wrong AST."""
    source = (
        "class X {\n"
        "    int f(int y) {\n"
        "        int x = switch (y) {\n"
        "            case 1 -> 5;\n"
        "            default -> 0;\n"
        "        };\n"
        "        return x;\n"
        "    }\n"
        "}\n"
    )
    rewritten = desugar_arrow_style_switch_statements(source)

    with pytest.raises(javalang.parser.JavaSyntaxError):
        javalang.parse.parse(rewritten)
    with pytest.raises(javalang.parser.JavaSyntaxError):
        javalang.parse.parse(source)


def test_arrow_switch_statement_with_type_pattern_label_is_left_as_a_safe_no_op() -> None:
    """Java 21 pattern-matching switch (``case User user -> ...``) is
    deliberately out of scope - colon-style has no grammar for a type-
    pattern case label either, with or without this rewrite, so this
    is confirmed to stay a safe no-op rather than a silent corruption
    risk, not merely assumed safe."""
    source = (
        "class X {\n"
        "    void f(Object a) {\n"
        "        switch (a) {\n"
        "            case String s ->\n"
        "                System.out.println(s);\n"
        "            default -> {\n"
        "            }\n"
        "        }\n"
        "    }\n"
        "}\n"
    )
    rewritten = desugar_arrow_style_switch_statements(source)

    with pytest.raises(javalang.parser.JavaSyntaxError):
        javalang.parse.parse(rewritten)


def test_arrow_switch_text_inside_string_literal_is_not_rewritten() -> None:
    source = 'class X { String s = "case 1 -> foo();"; }\n'
    rewritten = desugar_arrow_style_switch_statements(source)

    assert rewritten == source


def test_arrow_switch_statement_lets_javalang_parse_the_real_crashing_file() -> None:
    """End-to-end proof this closes the crash-risk gap it was built for:
    the real Apache Syncope file (IMPLEMENTATION_LOG.md 2026-10-22) that
    forced the Tree-sitter fallback - and crashed the native binding at
    the full-repo scale - now parses directly via javalang."""
    source = (
        "class X {\n"
        "    void f(String attrName) {\n"
        "        if (null == attrName) {\n"
        "        } else {\n"
        "            switch (attrName) {\n"
        '                case "__NAME__" ->\n'
        '                    System.out.println("userId=");\n'
        '                case "__PASSWORD__" ->\n'
        '                    System.out.println("password=");\n'
        "                default ->\n"
        "                    System.out.println(attrName);\n"
        "            }\n"
        "        }\n"
        "    }\n"
        "}\n"
    )
    rewritten = preprocess(source)
    javalang.parse.parse(rewritten)


def test_type_pattern_switch_is_rewritten_to_if_else_chain() -> None:
    """The real Apache Syncope shape (IMPLEMENTATION_LOG.md 2026-10-22):
    sequential type-pattern arms with a trailing ``default``."""
    source = (
        "class X {\n"
        "    void f(Object a) {\n"
        "        switch (a) {\n"
        "            case User user ->\n"
        '                jexlVars.put("user", userDataBinder.getUserTO(user, true));\n'
        "            case Group group ->\n"
        '                jexlVars.put("group", groupDataBinder.getGroupTO(group, true));\n'
        "            default -> {\n"
        "            }\n"
        "        }\n"
        "    }\n"
        "}\n"
    )
    rewritten = preprocess(source)
    tree = javalang.parse.parse(rewritten)

    assert tree.types[0].name == "X"
    assert rewritten.count("\n") == source.count("\n")


def test_type_pattern_switch_preserves_per_statement_line_numbers() -> None:
    """Total newline count matching the original (asserted above) is not
    enough on its own - independent QA review (IMPLEMENTATION_LOG.md
    2026-10-22) found the previous version collapsed every inter-arm
    gap (blank lines, the switch header's own trailing newline) and
    dumped the whole deficit as padding at the very end, so the file's
    *total* newline count stayed correct while individual statements
    *inside* the rewritten switch drifted to the wrong line - confirmed
    on the real target file this rewrite was built for. Each arm's
    call here must report its own real source line, not a collapsed
    one."""
    source = (
        "class X {\n"
        "    void f(Object x) {\n"
        "        switch (x) {\n"
        "            case Foo f -> handleFoo(f);\n"
        "            case Bar b -> handleBar(b);\n"
        "        }\n"
        "        markerCall();\n"
        "    }\n"
        "}\n"
    )
    rewritten = preprocess(source)
    tree = javalang.parse.parse(rewritten)

    method = tree.types[0].body[0]
    if_statement = method.body[0]
    marker_call = method.body[1]

    assert if_statement.then_statement.position.line == 4
    assert if_statement.else_statement.then_statement.position.line == 5
    assert marker_call.position.line == 7


def test_type_pattern_switch_lets_javalang_report_correct_lines_for_the_real_crashing_file() -> (
    None
):
    """End-to-end proof against the exact file independent QA review used
    to find the line-drift bug (IMPLEMENTATION_LOG.md 2026-10-22): each
    ``jexlVars.put(...)`` call across both switches must report its own
    real source line, not one collapsed toward the switch header."""
    source = (
        "class X {\n"  # line 1
        "    void f(Object any, Object before) {\n"  # 2
        "        any.ifPresentOrElse(\n"  # 3
        "            a -> {\n"  # 4
        "                switch (a) {\n"  # 5
        "                    case User user ->\n"  # 6
        '                        jexlVars.put("user", binder.getUserTO(user));\n'  # 7
        "                    case Group group ->\n"  # 8
        '                        jexlVars.put("group", binder.getGroupTO(group));\n'  # 9
        "                    default -> {\n"  # 10
        "                    }\n"  # 11
        "                }\n"  # 12
        "            },\n"  # 13
        "            () -> {\n"  # 14
        "                switch (before) {\n"  # 15
        "                    case UserTO userTO ->\n"  # 16
        '                        jexlVars.put("user", userTO);\n'  # 17
        "                    case GroupTO groupTO ->\n"  # 18
        '                        jexlVars.put("group", groupTO);\n'  # 19
        "                    case null, default -> {\n"  # 20
        "                    }\n"  # 21
        "                }\n"  # 22
        "            });\n"  # 23
        "    }\n"  # 24
        "}\n"  # 25
    )
    rewritten = preprocess(source)
    tree = javalang.parse.parse(rewritten)

    put_call_lines = sorted(
        node.position.line
        for _, node in tree.filter(javalang.tree.MethodInvocation)
        if node.member == "put" and node.position is not None
    )
    assert put_call_lines == [7, 9, 17, 19]


def test_type_pattern_switch_with_null_and_default_label_is_rewritten() -> None:
    """The second real shape in the same file: ``case null, default ->``
    combined into one trailing label - must not be found twice (the
    bare word "default" appears a second time inside that label)."""
    source = (
        "class X {\n"
        "    void f(Object before) {\n"
        "        switch (before) {\n"
        "            case UserTO userTO ->\n"
        '                jexlVars.put("user", userTO);\n'
        "            case GroupTO groupTO ->\n"
        '                jexlVars.put("group", groupTO);\n'
        "            case null, default -> {\n"
        "            }\n"
        "        }\n"
        "    }\n"
        "}\n"
    )
    rewritten = preprocess(source)
    javalang.parse.parse(rewritten)


def test_type_pattern_switch_bare_null_case_becomes_null_check() -> None:
    source = (
        "class X {\n"
        "    void f(Object a) {\n"
        "        switch (a) {\n"
        "            case null -> System.out.println(0);\n"
        "            case User user -> System.out.println(user);\n"
        "            default -> {\n"
        "            }\n"
        "        }\n"
        "    }\n"
        "}\n"
    )
    rewritten = desugar_type_pattern_switch_statements(source)

    assert "a == null" in rewritten
    javalang.parse.parse(preprocess(source))


def test_type_pattern_switch_with_complex_subject_is_left_untouched() -> None:
    """The subject must be a simple identifier/dotted path - safe to
    repeat verbatim in every generated ``instanceof`` check without
    risking a duplicated side effect. A method-call subject is left
    untouched rather than guessed at."""
    source = (
        "class X {\n"
        "    void f() {\n"
        "        switch (getValue()) {\n"
        "            case User user -> System.out.println(user);\n"
        "            default -> System.out.println(0);\n"
        "        }\n"
        "    }\n"
        "}\n"
    )
    rewritten = desugar_type_pattern_switch_statements(source)

    assert rewritten == source


def test_type_pattern_switch_with_guarded_pattern_is_left_untouched() -> None:
    """A ``when``-guarded pattern (Java 21) needs the guard condition
    folded into the generated ``if``, not silently dropped - out of
    scope for this pass, so the whole switch is left untouched rather
    than guessing."""
    source = (
        "class X {\n"
        "    void f(Object a) {\n"
        "        switch (a) {\n"
        "            case User user when user.isActive() -> System.out.println(user);\n"
        "            default -> System.out.println(0);\n"
        "        }\n"
        "    }\n"
        "}\n"
    )
    rewritten = desugar_type_pattern_switch_statements(source)

    assert rewritten == source


def test_type_pattern_switch_default_not_last_is_left_untouched() -> None:
    """A ``default`` arm anywhere but last would need different handling
    than a simple trailing ``else`` - left untouched rather than
    guessed at, even though this ordering is unusual in practice."""
    source = (
        "class X {\n"
        "    void f(Object a) {\n"
        "        switch (a) {\n"
        "            default -> System.out.println(0);\n"
        "            case User user -> System.out.println(user);\n"
        "        }\n"
        "    }\n"
        "}\n"
    )
    rewritten = desugar_type_pattern_switch_statements(source)

    assert rewritten == source


def test_type_pattern_switch_with_only_a_bare_default_arm_is_left_untouched() -> None:
    """A switch with *zero* type/``null`` arms - only a bare ``default``
    - has no ``if`` for the generated ``else`` to attach to. Independent
    QA review (IMPLEMENTATION_LOG.md 2026-10-22) found this previously
    produced a dangling ``else`` with no preceding ``if``: safe (still
    failed to parse, fell through to Tree-sitter) but an avoidable
    fallback this rewrite can simply decline up front instead."""
    source = (
        "class X {\n"
        "    void f(Object a) {\n"
        "        switch (a) {\n"
        "            default -> System.out.println(0);\n"
        "        }\n"
        "    }\n"
        "}\n"
    )
    rewritten = desugar_type_pattern_switch_statements(source)

    assert rewritten == source
    with pytest.raises(javalang.parser.JavaSyntaxError):
        javalang.parse.parse(source)


def test_type_pattern_switch_with_only_a_null_default_arm_is_left_untouched() -> None:
    """Same exclusion, for the combined ``null, default`` label alone."""
    source = (
        "class X {\n"
        "    void f(Object a) {\n"
        "        switch (a) {\n"
        "            case null, default -> System.out.println(0);\n"
        "        }\n"
        "    }\n"
        "}\n"
    )
    rewritten = desugar_type_pattern_switch_statements(source)

    assert rewritten == source


def test_type_pattern_switch_used_as_an_expression_is_left_untouched() -> None:
    """A switch used as a *value* (here, an assignment RHS) is detected
    and skipped outright - defense in depth on top of the separately-
    confirmed fact that the resulting ``if``/``else`` text would still
    fail to parse there too (an ``if`` statement cannot appear on an
    assignment's right-hand side), so this is never the only thing
    standing between this rewrite and a wrong AST."""
    source = (
        "class X {\n"
        "    String f(Object a) {\n"
        "        String x = switch (a) {\n"
        "            case User user -> user.getName();\n"
        '            default -> "unknown";\n'
        "        };\n"
        "        return x;\n"
        "    }\n"
        "}\n"
    )
    rewritten = desugar_type_pattern_switch_statements(source)

    assert rewritten == source
    with pytest.raises(javalang.parser.JavaSyntaxError):
        javalang.parse.parse(source)


def test_type_pattern_switch_lets_javalang_parse_the_real_crashing_file() -> None:
    """End-to-end proof this closes the second, independent crash-risk
    gap found in the same investigation (IMPLEMENTATION_LOG.md
    2026-10-22): Apache Syncope's DefaultNotificationManager.java,
    which the constant-label switch fix alone does not touch."""
    source = (
        "class X {\n"
        "    void f(Object any, Object before) {\n"
        "        any.ifPresentOrElse(\n"
        "                a -> {\n"
        "                    switch (a) {\n"
        "                        case User user ->\n"
        '                            jexlVars.put("user", userDataBinder.getUserTO(user, true));\n'
        "                        default -> {\n"
        "                        }\n"
        "                    }\n"
        "                },\n"
        "                () -> {\n"
        "                    switch (before) {\n"
        "                        case UserTO userTO ->\n"
        '                            jexlVars.put("user", userTO);\n'
        "                        case null, default -> {\n"
        "                        }\n"
        "                    }\n"
        "                });\n"
        "    }\n"
        "}\n"
    )
    javalang.parse.parse(preprocess(source))


def test_type_pattern_switch_with_array_type_arm_is_rewritten() -> None:
    """A type pattern's type may itself be an array type (``case byte[]
    bytea -> ...``) - the real Apache Syncope shape (IMPLEMENTATION_LOG.md
    2026-10-22): without array-dimension support in the type-pattern arm
    matcher, this bailed the whole switch, and the constant-label
    rewrite then independently (and safely, but uselessly) rewrote
    every arrow in it anyway."""
    source = (
        "class X {\n"
        "    void f(Object anyAttrValue) {\n"
        "        switch (anyAttrValue) {\n"
        "            case String aString ->\n"
        "                System.out.println(aString);\n"
        "            case byte[] bytea ->\n"
        "                System.out.println(bytea);\n"
        "            default -> {\n"
        "            }\n"
        "        }\n"
        "    }\n"
        "}\n"
    )
    rewritten = desugar_type_pattern_switch_statements(source)

    assert "instanceof byte[] bytea" in rewritten
    javalang.parse.parse(preprocess(source))


def test_type_pattern_switch_with_qualified_array_type_arm_is_rewritten() -> None:
    source = (
        "class X {\n"
        "    void f(Object a) {\n"
        "        switch (a) {\n"
        "            case java.util.List<String>[] items ->\n"
        "                System.out.println(items);\n"
        "            default -> {\n"
        "            }\n"
        "        }\n"
        "    }\n"
        "}\n"
    )
    rewritten = desugar_type_pattern_switch_statements(source)

    assert "instanceof java.util.List<String>[] items" in rewritten
    javalang.parse.parse(preprocess(source))


def test_type_pattern_switch_lets_javalang_parse_the_real_array_type_crashing_file() -> None:
    """End-to-end proof this closes the real crash-risk gap it was built
    for: the actual shape from Apache Syncope's `AbstractAnyMatchDAO.java`
    (IMPLEMENTATION_LOG.md 2026-10-22)."""
    source = (
        "class X {\n"
        "    void f(Object anyAttrValue, java.util.List<Object> anyAttrValues) {\n"
        "        switch (anyAttrValue) {\n"
        "            case String aString ->\n"
        "                anyAttrValues.getFirst().setStringValue(aString);\n"
        "            case Long aLong ->\n"
        "                anyAttrValues.getFirst().setLongValue(aLong);\n"
        "            case byte[] bytea ->\n"
        "                anyAttrValues.getFirst().setBinaryValue(bytea);\n"
        "            default -> {\n"
        "            }\n"
        "        }\n"
        "    }\n"
        "}\n"
    )
    javalang.parse.parse(preprocess(source))


def test_multi_label_constant_case_block_body_is_rewritten() -> None:
    """``case A, B -> { ... }`` becomes ``case A: case B: { ... } break;``.

    ``default`` is written colon-style here deliberately, to isolate
    this rewrite's own effect - the composition with the single-label
    rewrite (which is what actually desugars a ``default ->`` arm) has
    its own dedicated test below."""
    source = (
        "class X {\n"
        "    void f(Object cond) {\n"
        "        switch (cond) {\n"
        "            case ILIKE, LIKE -> {\n"
        "                System.out.println(1);\n"
        "            }\n"
        "            default: {\n"
        "            }\n"
        "        }\n"
        "    }\n"
        "}\n"
    )
    rewritten = desugar_multi_label_constant_switch_cases(source)
    tree = javalang.parse.parse(rewritten)

    assert tree.types[0].name == "X"
    assert "case ILIKE : case LIKE : {" in rewritten
    assert rewritten.count("\n") == source.count("\n")


def test_multi_label_constant_case_statement_body_is_rewritten() -> None:
    source = (
        "class X {\n"
        "    void f(int y) {\n"
        "        switch (y) {\n"
        "            case 1, 2 -> System.out.println(1);\n"
        "            default: System.out.println(0);\n"
        "        }\n"
        "    }\n"
        "}\n"
    )
    rewritten = desugar_multi_label_constant_switch_cases(source)
    javalang.parse.parse(rewritten)


def test_multi_label_constant_case_with_three_labels_is_rewritten() -> None:
    source = (
        "class X {\n"
        "    void f(int y) {\n"
        "        switch (y) {\n"
        "            case 1, 2, 3 -> System.out.println(1);\n"
        "            default: System.out.println(0);\n"
        "        }\n"
        "    }\n"
        "}\n"
    )
    rewritten = desugar_multi_label_constant_switch_cases(source)
    javalang.parse.parse(rewritten)
    assert "case 1 : case 2 : case 3 :" in rewritten


def test_multi_label_constant_case_with_null_default_label_is_left_untouched() -> None:
    """``case null, default ->`` (JEP 441's null-handling label) has no
    colon-style equivalent - the whole arm is left untouched rather
    than rewritten partially."""
    source = (
        "class X {\n"
        "    void f(Object cond) {\n"
        "        switch (cond) {\n"
        "            case A, B -> System.out.println(1);\n"
        "            case null, default -> System.out.println(0);\n"
        "        }\n"
        "    }\n"
        "}\n"
    )
    rewritten = desugar_multi_label_constant_switch_cases(source)

    assert "case null, default -> System.out.println(0);" in rewritten
    assert "case A : case B :" in rewritten


def test_multi_label_and_single_label_arrow_cases_in_the_same_switch_both_rewrite() -> None:
    """The real Apache Syncope shape (IMPLEMENTATION_LOG.md 2026-10-22):
    ``Neo4jAnySearchDAO.java`` mixes single-label arrow cases (handled
    by ``desugar_arrow_style_switch_statements``) and multi-label arrow
    cases (handled here) in the same switch body - the two rewrites
    must compose to produce a fully colon-style switch, not a mix."""
    source = (
        "class X {\n"
        "    void f(Object cond) {\n"
        "        switch (cond) {\n"
        "            case ISNULL -> {\n"
        "            }\n"
        "            case ISNOTNULL ->\n"
        "                System.out.println(1);\n"
        "            case ILIKE, LIKE -> {\n"
        "                System.out.println(2);\n"
        "            }\n"
        "            default -> {\n"
        "            }\n"
        "        }\n"
        "    }\n"
        "}\n"
    )
    rewritten = preprocess(source)
    javalang.parse.parse(rewritten)
    assert "->" not in rewritten


def test_multi_label_constant_case_expression_is_left_as_a_safe_no_op() -> None:
    """A switch used as a *value* must still fail to parse after this
    rewrite - javalang cannot parse switch-as-expression at all,
    confirmed directly rather than assumed from the single-label
    rewrite's own, separately-verified version of this same fact."""
    source = (
        "class X {\n"
        "    int f(int y) {\n"
        "        int x = switch (y) {\n"
        "            case 1, 2 -> 5;\n"
        "            default -> 0;\n"
        "        };\n"
        "        return x;\n"
        "    }\n"
        "}\n"
    )
    rewritten = desugar_multi_label_constant_switch_cases(source)

    with pytest.raises(javalang.parser.JavaSyntaxError):
        javalang.parse.parse(rewritten)
    with pytest.raises(javalang.parser.JavaSyntaxError):
        javalang.parse.parse(source)


def test_multi_label_constant_case_text_inside_string_literal_is_not_rewritten() -> None:
    source = 'class X { String s = "case A, B -> foo();"; }\n'
    rewritten = desugar_multi_label_constant_switch_cases(source)

    assert rewritten == source


def test_multi_label_constant_case_lets_javalang_parse_the_real_crashing_file() -> None:
    """End-to-end proof this closes the real crash-risk gap it was built
    for: the actual mixed single-label/multi-label switch shape from
    Apache Syncope's ``Neo4jAnySearchDAO.java`` (IMPLEMENTATION_LOG.md
    2026-10-22), which the single-label rewrite alone leaves mixed
    colon/arrow and still unparseable."""
    source = (
        "class X {\n"
        "    void f(Object cond, String value) {\n"
        "        switch (cond.getType()) {\n"
        "            case ISNULL -> {\n"
        "            }\n"
        "            case ISNOTNULL ->\n"
        '                query.append("IS NOT NULL");\n'
        "            case ILIKE, LIKE -> {\n"
        "                if (schema.getType().isStringClass()) {\n"
        "                    appendPlainAttrCond(query, schema, value);\n"
        "                } else {\n"
        "                    query.append(ALWAYS_FALSE_CLAUSE);\n"
        "                }\n"
        "            }\n"
        "            case IEQ, EQ -> {\n"
        "                appendPlainAttrCond(query, schema, value);\n"
        "            }\n"
        "            case GE ->\n"
        "                appendPlainAttrCond(query, schema, value);\n"
        "            default -> {\n"
        "            }\n"
        "        }\n"
        "    }\n"
        "}\n"
    )
    javalang.parse.parse(preprocess(source))


def test_array_constructor_reference_single_dimension_is_rewritten() -> None:
    """``String[]::new`` has no javalang grammar at all - a plain,
    non-array constructor reference (``String::new``) already parses
    fine, confirming this is specifically about the array form."""
    source = (
        "class X {\n"
        "    void f(java.util.List<String> values) {\n"
        "        Object value = values.toArray(String[]::new);\n"
        "    }\n"
        "}\n"
    )
    rewritten = desugar_array_constructor_references(source)
    tree = javalang.parse.parse(rewritten)

    assert tree.types[0].name == "X"
    assert "new String[__vibeguardArrayLength]" in rewritten


def test_array_constructor_reference_multi_dimension_is_rewritten() -> None:
    """Only the first dimension is sized by the generated lambda
    parameter - the rest stay empty, matching the JLS's own definition
    of an array constructor reference's meaning (15.13.3)."""
    source = (
        "class X {\n"
        "    void f() {\n"
        "        java.util.function.IntFunction<String[][]> s = String[][]::new;\n"
        "    }\n"
        "}\n"
    )
    rewritten = desugar_array_constructor_references(source)
    javalang.parse.parse(rewritten)

    assert "new String[__vibeguardArrayLength][]" in rewritten


def test_array_constructor_reference_preserves_newline_count() -> None:
    source = (
        "class X {\n"
        "    void f() {\n"
        "        Object v = values.toArray(\n"
        "            String[]::new);\n"
        "    }\n"
        "}\n"
    )
    rewritten = desugar_array_constructor_references(source)

    assert rewritten.count("\n") == source.count("\n")
    javalang.parse.parse(rewritten)


def test_plain_constructor_reference_is_left_untouched() -> None:
    """A non-array constructor reference already parses fine under
    javalang - this rewrite must never touch it."""
    source = "class X { void f() { java.util.function.Supplier<String> s = String::new; } }\n"
    assert desugar_array_constructor_references(source) == source


def test_array_constructor_reference_text_inside_string_literal_is_not_rewritten() -> None:
    source = 'class X { String s = "String[]::new"; }\n'
    rewritten = desugar_array_constructor_references(source)

    assert rewritten == source


def test_array_constructor_reference_lets_javalang_parse_the_real_crashing_file() -> None:
    """End-to-end proof this closes the real crash-risk gap it was built
    for: the actual shape from Apache Syncope's `ConnectorFacadeProxy.java`
    (IMPLEMENTATION_LOG.md 2026-10-22), found still crashing after four
    other real-world fixes in the same investigation already closed."""
    source = (
        "class X {\n"
        "    Object f(java.util.List<Object> values, Class<?> propertySchemaClass) {\n"
        "        Object value;\n"
        "        if (String[].class.equals(propertySchemaClass)) {\n"
        "            value = values.toArray(String[]::new);\n"
        "        } else {\n"
        "            value = values.get(0);\n"
        "        }\n"
        "        return value;\n"
        "    }\n"
        "}\n"
    )
    javalang.parse.parse(preprocess(source))


def test_generic_method_reference_wildcard_qualifier_is_stripped() -> None:
    """``Task<?>::getKey`` has no javalang grammar at all - a plain,
    non-generic qualifier (``Task::getKey``) already parses fine, so
    this is specifically about the generic-argument form."""
    source = (
        "class X {\n"
        "    void f(java.util.List<Object> values) {\n"
        "        values.stream().map(Task<?>::getKey).forEach(System.out::println);\n"
        "    }\n"
        "}\n"
    )
    rewritten = strip_generic_method_reference_qualifiers(source)
    tree = javalang.parse.parse(rewritten)

    assert tree.types[0].name == "X"
    assert "Task::getKey" in rewritten
    assert "<?>" not in rewritten


def test_generic_method_reference_named_type_argument_qualifier_is_stripped() -> None:
    """Not just wildcards - any generic type argument before ``::``
    breaks javalang, confirmed directly rather than assumed."""
    source = (
        "class X {\n"
        "    void f() {\n"
        "        java.util.function.Supplier<Task> s = Task<String>::new;\n"
        "    }\n"
        "}\n"
    )
    rewritten = strip_generic_method_reference_qualifiers(source)

    assert "Task::new" in rewritten
    javalang.parse.parse(rewritten)


def test_plain_method_reference_qualifier_is_left_untouched() -> None:
    """A non-generic qualifier already parses fine - this rewrite must
    never touch it."""
    source = "class X { void f() { java.util.function.Supplier<String> s = String::new; } }\n"
    assert strip_generic_method_reference_qualifiers(source) == source


def test_generic_method_reference_qualifier_does_not_touch_an_unrelated_comparison() -> None:
    """A bare ``<``/``>`` comparison pair with no ``::`` immediately
    after it must never be mistaken for a method reference qualifier."""
    source = "class X { void f(int a, int b, int c) { if (a < b && b > c) { } } }\n"
    assert strip_generic_method_reference_qualifiers(source) == source


def test_generic_method_reference_qualifier_text_inside_string_literal_is_not_stripped() -> None:
    source = 'class X { String s = "Task<?>::getKey"; }\n'
    rewritten = strip_generic_method_reference_qualifiers(source)

    assert rewritten == source


def test_generic_method_reference_qualifier_lets_javalang_parse_the_real_crashing_file() -> None:
    """End-to-end proof this closes the real crash-risk gap it was built
    for: the actual shape from Apache Syncope's `JPATaskDAO.java`
    (IMPLEMENTATION_LOG.md 2026-10-22), a genuinely different construct
    from the array-constructor-reference fix found in the same session -
    a qualifier's own generic arguments, not an array dimension."""
    source = (
        "class X {\n"
        "    void deleteAll(java.util.List<Task> tasks) {\n"
        "        tasks.stream().map(Task<?>::getKey).forEach(key -> delete(key));\n"
        "    }\n"
        "}\n"
    )
    javalang.parse.parse(preprocess(source))


def test_preprocess_pipeline_handles_all_modern_constructs_together() -> None:
    """The full pipeline must compose: records, sealed types, pattern matching, text blocks."""
    source = (
        "public sealed class Shape permits Circle {\n"
        "    record Point(int x, int y) {}\n"
        "    boolean isOrigin(Object o) {\n"
        "        return o instanceof Point p && p.x() == 0;\n"
        "    }\n"
        '    String label = """\n'
        "        origin\n"
        '        """;\n'
        "}\n"
    )
    rewritten = preprocess(source)
    tree = javalang.parse.parse(rewritten)

    assert tree.types[0].name == "Shape"
