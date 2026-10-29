"""Tests for the CWE-89 (SQL injection) rule module, on both parser paths."""

from __future__ import annotations

import time
from pathlib import Path

import pytest

from vibeguard.layer1_static.ast_parser import parse_file
from vibeguard.layer1_static.rules.cwe_89 import CWE_ID, _looks_like_sql, _Memo, detect_in_java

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


def test_detect_in_java_explains_a_variable_built_through_another_variable(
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


# --- cases checked on both parser paths (independent QA, 2026-10-28) ---------


def _both_paths(tmp_path: Path, name: str, body: str) -> tuple[set[str], set[str]]:
    """Run one method body through javalang and through Tree-sitter.

    Returns each path's set of "sink (how)" labels, so a test can require
    both the expected answer and agreement between the parsers.
    """
    javalang_file = tmp_path / f"{name}Javalang.java"
    javalang_file.write_text(f"public class {name}Javalang {{\n{body}}}\n", encoding="utf-8")
    tree_sitter_file = tmp_path / f"{name}TreeSitter.java"
    tree_sitter_file.write_text(
        f"public class {name}TreeSitter {{\n{_SWITCH_EXPRESSION}{body}}}\n", encoding="utf-8"
    )
    javalang_result = parse_file(javalang_file)
    tree_sitter_result = parse_file(tree_sitter_file)
    assert javalang_result.tree is not None, "javalang should parse the plain version"
    assert tree_sitter_result.tree is None and tree_sitter_result.tree_sitter is not None

    def labels(result: object) -> set[str]:
        return {
            f"{f.identifier} ({f.message.split('built at runtime (', 1)[1].split(') - ', 1)[0]})"
            for f in detect_in_java(result)  # type: ignore[arg-type]
        }

    return labels(javalang_result), labels(tree_sitter_result)


@pytest.mark.parametrize(
    ("body", "expected"),
    [
        # Blocking finding 1: a builder that is constant throughout is safe,
        # including the canonical "WHERE 1=1" + "AND x = ?" pattern.
        (
            "    public Object m(String name) {\n"
            '        StringBuilder sql = new StringBuilder("SELECT * FROM users WHERE 1=1");\n'
            '        sql.append(" AND name = ?");\n'
            "        return jdbcTemplate.query(sql.toString(), mapper, name);\n"
            "    }\n",
            set(),
        ),
        (
            "    public Object m() {\n"
            "        StringBuilder sql =\n"
            '            new StringBuilder("SELECT * FROM users WHERE active = 1");\n'
            "        return jdbcTemplate.queryForList(sql.toString());\n"
            "    }\n",
            set(),
        ),
        # ...while a non-constant append anywhere in a chain is caught.
        (
            "    public Object m(String name) {\n"
            "        StringBuilder sql = new StringBuilder();\n"
            '        sql.append("SELECT * FROM users WHERE name = \'").append(name).append("\'");\n'
            "        return jdbcTemplate.queryForList(sql.toString());\n"
            "    }\n",
            {"jdbcTemplate.queryForList (StringBuilder 'sql')"},
        ),
        (
            "    public Object m(String name) {\n"
            "        return jdbcTemplate.queryForList(\n"
            '            new StringBuilder("SELECT * FROM t WHERE n = ")'
            ".append(name).toString());\n"
            "    }\n",
            {"jdbcTemplate.queryForList (StringBuilder)"},
        ),
    ],
)
def test_detect_in_java_judges_string_builders_by_their_parts(
    tmp_path: Path, body: str, expected: set[str]
) -> None:
    javalang_labels, tree_sitter_labels = _both_paths(tmp_path, "Builder", body)

    assert javalang_labels == expected
    assert tree_sitter_labels == expected


@pytest.mark.parametrize(
    ("statement", "expected"),
    [
        # Finding 2: formatted()/concat() on a constant, a local or a chain.
        ("jdbcTemplate.queryForList(Q.formatted(name));", "formatted()"),
        ("jdbcTemplate.queryForList(tpl.formatted(name));", "formatted()"),
        ("jdbcTemplate.queryForList(base.concat(name));", "concat()"),
        (
            'jdbcTemplate.queryForList("SELECT * FROM t WHERE n = \'".concat(name).concat("\'"));',
            "concat()",
        ),
        (
            'jdbcTemplate.queryForList(String.format("SELECT * FROM t WHERE n = %s", name));',
            "String.format",
        ),
        (
            'jdbcTemplate.queryForList(String.join(" ", "SELECT * FROM t WHERE n =", name));',
            "String.join",
        ),
        # Constant inputs build constant text, whatever the method.
        ("jdbcTemplate.queryForList(Q.formatted(LIMIT));", None),
        ('jdbcTemplate.queryForList(String.format("SELECT * FROM t LIMIT %d", LIMIT));', None),
        ('jdbcTemplate.queryForList(String.join(" ", "SELECT *", "FROM t"));', None),
        ('jdbcTemplate.queryForList("SELECT * FROM t".concat(" LIMIT 5"));', None),
    ],
)
def test_detect_in_java_handles_string_building_calls_the_same_on_both_paths(
    tmp_path: Path, statement: str, expected: str | None
) -> None:
    body = (
        "    private static final String Q = \"SELECT * FROM t WHERE n = '%s'\";\n"
        "    private static final int LIMIT = 5;\n"
        "    public void m(String name) {\n"
        "        String tpl = \"SELECT * FROM t WHERE n = '%s'\";\n"
        '        String base = "SELECT * FROM t WHERE n = ";\n'
        f"        {statement}\n"
        "    }\n"
    )

    javalang_labels, tree_sitter_labels = _both_paths(tmp_path, "Joiners", body)

    want = set() if expected is None else {f"jdbcTemplate.queryForList ({expected})"}
    assert javalang_labels == want
    assert tree_sitter_labels == want


@pytest.mark.parametrize(
    ("body", "flagged"),
    [
        # Finding 3: reassigning a variable from itself with constants is safe.
        (
            "    public Object m(String name) {\n"
            '        String sql = "SELECT * FROM t WHERE 1=1";\n'
            '        sql = sql + " AND name = ?";\n'
            "        return jdbcTemplate.query(sql, mapper, name);\n"
            "    }\n",
            False,
        ),
        (
            "    public Object m(String name) {\n"
            '        String sql = "SELECT * FROM t WHERE 1=1";\n'
            '        sql = sql + " AND name = \'" + name + "\'";\n'
            "        return jdbcTemplate.queryForList(sql);\n"
            "    }\n",
            True,
        ),
        # A cycle through two variables still reaches the request value.
        (
            "    public Object m(String id) {\n"
            '        String a = "SELECT * FROM t";\n'
            "        String b = a;\n"
            '        a = b + " WHERE id = " + id;\n'
            "        return em.createNativeQuery(b);\n"
            "    }\n",
            True,
        ),
        # No depth limit any more: a long chain is followed to its source.
        (
            "    public Object m(String id) {\n"
            '        String a = "SELECT * FROM t WHERE id = " + id;\n'
            "        String b = a; String c = b; String d = c; String e = d; String f = e;\n"
            "        return em.createNativeQuery(f);\n"
            "    }\n",
            True,
        ),
        # A ternary or a cast as the whole SQL argument.
        (
            "    public Object m(boolean all, String id) {\n"
            "        return em.createNativeQuery(\n"
            '            all ? "SELECT * FROM t" : "SELECT * FROM t WHERE id = " + id);\n'
            "    }\n",
            True,
        ),
        (
            "    public Object m(String id) {\n"
            '        return em.createNativeQuery((String) ("SELECT * FROM t WHERE id = " + id));\n'
            "    }\n",
            True,
        ),
        # Numbers, including unary minus, binary literals, varargs and arrays.
        (
            "    public Object m(int... ids) {\n"
            '        return jdbcTemplate.queryForList("SELECT * FROM t WHERE id = " + ids[0]'
            ' + " LIMIT " + -1 + " OFFSET " + 0b1010);\n'
            "    }\n",
            False,
        ),
        (
            "    public Object m(long[] ids) {\n"
            '        return jdbcTemplate.queryForList("SELECT * FROM t WHERE id = " + ids[0]);\n'
            "    }\n",
            False,
        ),
    ],
)
def test_detect_in_java_follows_variables_and_values_the_same_on_both_paths(
    tmp_path: Path, body: str, flagged: bool
) -> None:
    javalang_labels, tree_sitter_labels = _both_paths(tmp_path, "Values", body)

    assert bool(javalang_labels) is flagged
    assert javalang_labels == tree_sitter_labels


@pytest.mark.parametrize(
    "statement",
    [
        # Finding 7: text ending in "=" is not SQL without a word and space
        # before it, and "where ... in" needs an IN list.
        'restTemplate.execute("https://api.example/users?id=" + id, method, cb, ex);',
        'ldap.find("(uid=" + id + ")");',
        'cache.delete("session=" + id);',
        'audit.execute("Note where user in group " + id);',
    ],
)
def test_detect_in_java_does_not_read_urls_filters_or_prose_as_sql(
    tmp_path: Path, statement: str
) -> None:
    body = f"    public void m(String id) {{ {statement} }}\n"

    javalang_labels, tree_sitter_labels = _both_paths(tmp_path, "Prose", body)

    assert javalang_labels == set()
    assert tree_sitter_labels == set()


def test_detect_in_java_stays_fast_on_long_assignment_chains(tmp_path: Path) -> None:
    """Finding 4: three 300-term constant chains took 56.7s before
    memoisation; it must stay well inside a scan's time budget, and the
    Tree-sitter path must not hit Python's recursion limit."""
    chain_b = " + ".join(["a"] * 300)
    chain_c = " + ".join(["b"] * 300)
    chain_e = " + ".join(["c"] * 300)
    body = (
        "    public Object m(String p) {\n"
        '        String a = "x";\n'
        f"        String b = {chain_b};\n"
        f"        String c = {chain_c};\n"
        f"        jdbcTemplate.execute(p + {chain_e});\n"
        f'        return jdbcTemplate.queryForList("SELECT * FROM t WHERE q = " + {chain_e});\n'
        "    }\n"
    )

    start = time.perf_counter()
    javalang_labels, tree_sitter_labels = _both_paths(tmp_path, "Chains", body)
    elapsed = time.perf_counter() - start

    assert javalang_labels == tree_sitter_labels == set()
    assert elapsed < 10


@pytest.mark.parametrize("cycle", ['v0 = v0 + "y";', 'v0 = v25 + "y";'])
@pytest.mark.parametrize(("bottom", "flagged"), [('"x"', False), ("p", True)])
def test_detect_in_java_stays_fast_on_cycles_under_a_fan_out(
    tmp_path: Path, cycle: str, bottom: str, flagged: bool
) -> None:
    """Re-check finding 1 (2026-10-29): a name under a cycle was never
    cached, so a fan-out above it was recomputed once per reference, about
    3x per level (depth 14 took 35s). Covers a self-loop at the bottom and
    a cycle back to the top of the fan-out."""
    declarations = "".join(
        f"        String v{i} = v{i - 1} + v{i - 1} + v{i - 1};\n" for i in range(1, 26)
    )
    body = (
        "    public Object m(String p) {\n"
        f"        String v0 = {bottom};\n"
        f"{declarations}"
        f"        {cycle}\n"
        '        return jdbcTemplate.queryForList("SELECT * FROM t WHERE q = " + v25);\n'
        "    }\n"
    )

    start = time.perf_counter()
    javalang_labels, tree_sitter_labels = _both_paths(tmp_path, "FanCycle", body)
    elapsed = time.perf_counter() - start

    expected = {"jdbcTemplate.queryForList (string concatenation)"} if flagged else set()
    assert javalang_labels == tree_sitter_labels == expected
    assert elapsed < 10


@pytest.mark.parametrize("first", ["r", "m"])
def test_detect_in_java_settles_every_name_in_an_assignment_cycle(
    tmp_path: Path, first: str
) -> None:
    """``r`` and ``m`` are built from each other. Whichever sink is checked
    first, both get the same answer, and ``m``'s reason names ``m``."""
    sinks = {
        "r": "        jdbcTemplate.queryForList(r);\n",
        "m": "        jdbcTemplate.query(m);\n",
    }
    second = "m" if first == "r" else "r"
    body = (
        "    public void m(String p) {\n"
        '        String r = "SELECT * FROM t";\n'
        "        String m = r;\n"
        "        r = m;\n"
        '        r = "SELECT * FROM t WHERE x = " + p;\n'
        f"{sinks[first]}{sinks[second]}"
        "    }\n"
    )

    javalang_labels, tree_sitter_labels = _both_paths(tmp_path, "Cycle", body)

    assert javalang_labels == {
        "jdbcTemplate.queryForList (variable 'r' built by string concatenation)",
        "jdbcTemplate.query (variable 'm' built by variable 'r' built by string concatenation)",
    }
    assert tree_sitter_labels == javalang_labels


def test_memo_forgets_an_open_component_when_compute_raises() -> None:
    """A failure inside a cycle (for example a RecursionError) must not leave
    a partial answer behind that a later lookup would trust."""
    memo = _Memo()

    def compute_a() -> bool:
        memo.resolve("b", lambda: memo.resolve("a", lambda: True, False), False)
        raise RecursionError

    with pytest.raises(RecursionError):
        memo.resolve("a", compute_a, False)

    assert (memo.results, memo.open_index, memo.partial, memo.open_names) == ({}, {}, {}, [])
    assert memo.resolve("a", lambda: True, False) is True


@pytest.mark.parametrize("keyword", ["select ", "where ", "grant x "])
def test_looks_like_sql_is_linear_on_repeated_keywords(keyword: str) -> None:
    """Finding 6: a single "select[\\s\\S]*from" pattern backtracked
    quadratically (29s on 140 KB)."""
    start = time.perf_counter()

    result = _looks_like_sql([keyword * 20000])

    assert result is False
    assert time.perf_counter() - start < 1
