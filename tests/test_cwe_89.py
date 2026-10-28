"""Tests for the CWE-89 (SQL injection) rule module, on both parser paths."""

from __future__ import annotations

from pathlib import Path

import pytest

from vibeguard.layer1_static.ast_parser import parse_file
from vibeguard.layer1_static.rules.cwe_89 import CWE_ID, detect_in_java

FIXTURES_DIR = Path(__file__).parent / "fixtures"

# Forces javalang to fail on the file so the Tree-sitter fallback runs, the
# same technique the other rule test files use.
_SWITCH_EXPRESSION = (
    "    int helper(int level) {\n"
    "        return switch (level) {\n"
    "            case 1 -> 1;\n"
    "            default -> 0;\n"
    "        };\n"
    "    }\n"
)


def _findings_by_line(path: Path) -> dict[int | None, tuple[str, str]]:
    result = parse_file(path)
    return {f.line: (f.identifier, f.message) for f in detect_in_java(result)}


def _tree_sitter_file(tmp_path: Path, body: str) -> Path:
    java_file = tmp_path / "ModernRepository.java"
    java_file.write_text(
        "public class ModernRepository {\n" + _SWITCH_EXPRESSION + body + "}\n",
        encoding="utf-8",
    )
    return java_file


def test_detect_in_java_flags_every_runtime_built_query_in_the_fixture() -> None:
    result = parse_file(FIXTURES_DIR / "SqlInjectionRepository.java")
    assert result.tree is not None

    findings = detect_in_java(result)

    assert {f.cwe_id for f in findings} == {CWE_ID}
    assert {(f.line, f.identifier) for f in findings} == {
        (18, "jdbcTemplate.queryForList"),
        (24, "statement.executeQuery"),
        (28, "entityManager.createQuery"),
        (34, "jdbcTemplate.query"),
        (40, "jdbcTemplate.update"),
        (44, "entityManager.createNativeQuery"),
    }


@pytest.mark.parametrize(
    ("line", "how"),
    [
        (18, "(string concatenation)"),
        (24, "(variable 'sql' built by string concatenation)"),
        (28, "(String.format)"),
        (34, "(StringBuilder 'query')"),
        (40, "(variable 'sql' built by appending)"),
        (44, "(formatted())"),
    ],
)
def test_detect_in_java_explains_how_each_query_is_built(line: int, how: str) -> None:
    findings = _findings_by_line(FIXTURES_DIR / "SqlInjectionRepository.java")

    _identifier, message = findings[line]
    assert how in message
    assert "bound parameters" in message


def test_detect_in_java_ignores_parameterised_and_constant_sql() -> None:
    result = parse_file(FIXTURES_DIR / "SafeSqlRepository.java")
    assert result.tree is not None

    assert detect_in_java(result) == ()


def test_detect_in_java_does_not_follow_a_parameter_used_as_the_whole_query(
    tmp_path: Path,
) -> None:
    # Documented limit (module docstring): SQL built by a caller is not
    # visible here, so a parameter passed straight through is not flagged.
    java_file = tmp_path / "PassThrough.java"
    java_file.write_text(
        "public class PassThrough {\n"
        "    public Object run(String sql) { return jdbcTemplate.queryForList(sql); }\n"
        "}\n"
    )

    assert detect_in_java(parse_file(java_file)) == ()


def test_detect_in_java_needs_sql_text_for_an_ambiguous_method_name(tmp_path: Path) -> None:
    java_file = tmp_path / "Ambiguous.java"
    java_file.write_text(
        "public class Ambiguous {\n"
        '    public void a(String id) { repository.find("name = \'" + id + "\'"); }\n'
        '    public void b(String id) { cache.find("key-" + id); }\n'
        '    public void c(String id) { audit.update("user " + id + " updated"); }\n'
        "}\n"
    )

    findings = detect_in_java(parse_file(java_file))

    assert [(f.line, f.identifier) for f in findings] == [(2, "repository.find")]


def test_detect_in_java_follows_a_variable_only_three_assignments_deep(
    tmp_path: Path,
) -> None:
    java_file = tmp_path / "Chain.java"
    java_file.write_text(
        "public class Chain {\n"
        "    public Object near(String id) {\n"
        '        String a = "SELECT * FROM t WHERE id = " + id;\n'
        "        String b = a;\n"
        "        return em.createNativeQuery(b);\n"
        "    }\n"
        "}\n"
    )

    [finding] = detect_in_java(parse_file(java_file))

    assert finding.line == 5
    assert "variable 'b' built by variable 'a' built by string concatenation" in finding.message


def test_detect_in_java_returns_nothing_for_an_unparseable_file() -> None:
    result = parse_file(FIXTURES_DIR / "MalformedService.java")

    assert result.tree is None
    assert result.tree_sitter is None
    assert detect_in_java(result) == ()


def test_detect_in_java_flags_concatenation_on_tree_sitter_fallback(tmp_path: Path) -> None:
    java_file = _tree_sitter_file(
        tmp_path,
        "    public Object byName(String name) {\n"
        '        return this.jdbcTemplate.queryForList("SELECT * FROM users WHERE name = \'"'
        ' + name + "\'");\n'
        "    }\n",
    )

    result = parse_file(java_file)
    assert result.tree is None and result.tree_sitter is not None
    [finding] = detect_in_java(result)

    assert (finding.line, finding.identifier) == (9, "jdbcTemplate.queryForList")
    assert "(string concatenation)" in finding.message


def test_detect_in_java_follows_local_variables_on_tree_sitter_fallback(tmp_path: Path) -> None:
    java_file = _tree_sitter_file(
        tmp_path,
        "    public Object byId(String id) {\n"
        '        var sql = "DELETE FROM sessions";\n'
        '        sql += " WHERE id = \'" + id + "\'";\n'
        "        return jdbcTemplate.update(sql);\n"
        "    }\n",
    )

    [finding] = detect_in_java(parse_file(java_file))

    assert (finding.line, finding.identifier) == (11, "jdbcTemplate.update")
    assert "(variable 'sql' built by appending)" in finding.message


def test_detect_in_java_flags_formatted_text_block_on_tree_sitter_fallback(
    tmp_path: Path,
) -> None:
    java_file = _tree_sitter_file(
        tmp_path,
        "    public Object report(String region) {\n"
        '        return em.createNativeQuery("""\n'
        "            SELECT * FROM sales WHERE region = '%s'\n"
        '            """.formatted(region));\n'
        "    }\n",
    )

    [finding] = detect_in_java(parse_file(java_file))

    assert finding.identifier == "em.createNativeQuery"
    assert "(formatted())" in finding.message


def test_detect_in_java_flags_a_builder_chain_on_tree_sitter_fallback(tmp_path: Path) -> None:
    java_file = _tree_sitter_file(
        tmp_path,
        "    public Object sorted(String column) {\n"
        '        return jdbcTemplate.query(new StringBuilder("SELECT * FROM t ORDER BY ")'
        ".append(column).toString(), mapper);\n"
        "    }\n",
    )

    [finding] = detect_in_java(parse_file(java_file))

    assert "(StringBuilder)" in finding.message


def test_detect_in_java_ignores_safe_sql_on_tree_sitter_fallback(tmp_path: Path) -> None:
    java_file = _tree_sitter_file(
        tmp_path,
        '    private static final String TABLE = "users";\n'
        "    public Object safe(String name, boolean active) {\n"
        '        jdbcTemplate.queryForList("SELECT * FROM users WHERE name = ?", name);\n'
        '        em.createQuery("SELECT u FROM User u WHERE u.name = :name");\n'
        '        jdbcTemplate.queryForList("SELECT * FROM " + TABLE + " LIMIT " + 50);\n'
        '        jdbcTemplate.queryForList("SELECT * FROM jobs WHERE active = "'
        ' + (active ? "1" : "0"));\n'
        '        audit.update("user " + name + " updated");\n'
        '        return jdbcTemplate.query(new StringBuilder("SELECT 1").toString(), m);\n'
        "    }\n",
    )

    result = parse_file(java_file)
    assert result.tree_sitter is not None
    assert detect_in_java(result) == ()


def test_detect_in_java_treats_numeric_and_boolean_values_as_safe(tmp_path: Path) -> None:
    """Regression (spring-petclinic-rest, 2026-10-28): an ``Integer`` id
    concatenated into JPQL cannot carry SQL syntax. A ``String`` holding an
    id, or a call whose type the rule cannot see, is still flagged."""
    java_file = tmp_path / "PetTypeRepository.java"
    java_file.write_text(
        "public class PetTypeRepository {\n"
        "    public void delete(PetType petType, int limit, boolean active) {\n"
        "        Integer petTypeId = petType.getId();\n"
        '        em.createQuery("DELETE FROM PetType p WHERE id=" + petTypeId);\n'
        '        em.createQuery("SELECT p FROM Pet p WHERE active=" + active\n'
        '            + " LIMIT " + limit);\n'
        "        String petId = petType.getId().toString();\n"
        '        em.createQuery("DELETE FROM Pet p WHERE id=" + petId);\n'
        '        em.createQuery("DELETE FROM Visit v WHERE id=" + petType.getId());\n'
        "    }\n"
        "}\n"
    )

    findings = detect_in_java(parse_file(java_file))

    assert sorted(f.line or 0 for f in findings) == [8, 9]


def test_detect_in_java_treats_numeric_values_as_safe_on_tree_sitter_fallback(
    tmp_path: Path,
) -> None:
    java_file = _tree_sitter_file(
        tmp_path,
        "    public void delete(PetType petType, long ownerId) {\n"
        "        Integer petTypeId = petType.getId();\n"
        '        em.createQuery("DELETE FROM PetType p WHERE id=" + petTypeId);\n'
        '        em.createQuery("DELETE FROM Pet p WHERE owner=" + ownerId);\n'
        "        String petId = petType.getId().toString();\n"
        '        em.createQuery("DELETE FROM Pet p WHERE id=" + petId);\n'
        "    }\n",
    )

    result = parse_file(java_file)
    assert result.tree_sitter is not None
    assert [f.line for f in detect_in_java(result)] == [13]


@pytest.mark.parametrize(
    "statement",
    [
        'jdbcTemplate.execute("CREATE SCHEMA \\"" + username + "\\" authorization dba");',
        'statement.execute("SET SCHEMA \\"" + username + "\\"");',
        'jdbcTemplate.execute("DROP TABLE " + username);',
        'jdbcTemplate.execute("GRANT SELECT ON reports TO " + username);',
    ],
)
def test_detect_in_java_recognises_ddl_through_a_generic_execute(
    tmp_path: Path, statement: str
) -> None:
    """Regression (WebGoat framework code, 2026-10-28): DDL passed to the
    generic ``execute`` was not recognised as SQL text."""
    java_file = tmp_path / "Schemas.java"
    java_file.write_text(
        "public class Schemas {\n" f"    public void run(String username) {{ {statement} }}\n" "}\n"
    )

    [finding] = detect_in_java(parse_file(java_file))

    assert finding.line == 2


def test_detect_in_java_recognises_ddl_on_tree_sitter_fallback(tmp_path: Path) -> None:
    java_file = _tree_sitter_file(
        tmp_path,
        "    public void run(String username) {\n"
        '        statement.execute("SET SCHEMA \\"" + username + "\\"");\n'
        "    }\n",
    )

    [finding] = detect_in_java(parse_file(java_file))

    assert finding.identifier == "statement.execute"


@pytest.mark.parametrize(
    "statement",
    [
        'executor.execute("create report " + name);',
        'jobs.update("set priority " + name);',
        'audit.execute("dropped " + name + " from the table view");',
    ],
)
def test_detect_in_java_does_not_treat_plain_words_as_ddl(tmp_path: Path, statement: str) -> None:
    java_file = tmp_path / "Jobs.java"
    java_file.write_text(
        "public class Jobs {\n" f"    public void run(String name) {{ {statement} }}\n" "}\n"
    )

    assert detect_in_java(parse_file(java_file)) == ()
