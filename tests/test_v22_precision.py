"""Layer 1 precision regressions for resolved body types and HTTP clients."""

from pathlib import Path
from unittest.mock import patch

import javalang
import pytest

import main
from vibeguard.layer1_static.ast_parser import ParsedFile, parse_file
from vibeguard.layer1_static.rules import cwe_20
from vibeguard.layer1_static.scanner import RejectedPath, scan_directory


def _parse(path: Path, fallback: bool) -> ParsedFile:
    with (
        patch("javalang.parse.parse", side_effect=javalang.parser.JavaSyntaxError("fallback"))
        if fallback
        else patch("javalang.parse.parse", wraps=javalang.parse.parse)
    ):
        parsed = parse_file(path)
    assert (parsed.tree_sitter is not None) == fallback
    return parsed


@pytest.mark.parametrize("fallback", [False, True])
@pytest.mark.parametrize("qualified", [False, True])
@pytest.mark.parametrize(
    "body_type",
    [
        "java.util.Set<String>",
        "org.springframework.util.MultiValueMap<String, String>",
        "com.fasterxml.jackson.databind.node.ObjectNode",
        "com.github.fge.jsonpatch.JsonPatch",
    ],
)
def test_library_body_does_not_claim_missing_bean_validation(
    tmp_path: Path, fallback: bool, qualified: bool, body_type: str
) -> None:
    name = body_type.split("<")[0]
    simple = name.rsplit(".", 1)[-1]
    source = "" if qualified else f"import {name};\n"
    parameter_type = body_type if qualified else body_type.replace(name, simple)
    source += (
        "@RestController class Endpoint {\n"
        f" @PostMapping void body(@RequestBody {parameter_type} body) {{}}\n"
        " @PostMapping void vulnerable(@RequestBody Dto dto) {}\n}\n"
    )
    path = tmp_path / "Endpoint.java"
    path.write_text(source)
    findings = cwe_20.detect_in_java(_parse(path, fallback))
    assert [(f.identifier, f.line) for f in findings] == [("dto", 4 if not qualified else 3)]


@pytest.mark.parametrize("fallback", [False, True])
@pytest.mark.parametrize(
    "declaration,imports",
    [
        ("", ""),
        ("", "import custom.Set;"),
        ("", "import java.util.*; import custom.*;"),
        ("class Set {}", "import java.util.Set;"),
        ("<Set>", "import java.util.Set;"),
    ],
)
def test_unknown_or_shadowed_body_types_remain_candidates(
    tmp_path: Path, fallback: bool, declaration: str, imports: str
) -> None:
    generic = declaration if declaration.startswith("<") else ""
    nested = "" if generic else declaration
    path = tmp_path / "Endpoint.java"
    path.write_text(
        imports + f"\n@RestController class Endpoint{generic} {{ {nested}\n"
        " @PostMapping void body(@RequestBody Set body) {}\n}"
    )
    findings = cwe_20.detect_in_java(_parse(path, fallback))
    assert [f.identifier for f in findings] == ["body"]


@pytest.mark.parametrize("fallback", [False, True])
@pytest.mark.parametrize("reference", ["same_package", "imported", "qualified", "ambiguous"])
def test_client_resolution_preserves_same_named_server_contract(
    tmp_path: Path, fallback: bool, reference: str
) -> None:
    for filename, package in [("Remote.java", "remote"), ("Server.java", "server")]:
        (tmp_path / filename).write_text(
            f"package {package};\ninterface Api {{\n"
            " @PostMapping void store(@RequestBody Dto body);\n}"
        )
    package = "remote" if reference == "same_package" else "client"
    imported = "import remote.Api;" if reference == "imported" else ""
    parent = "remote.Api" if reference == "qualified" else "Api"
    (tmp_path / "Client.java").write_text(
        f"package {package}; {imported}\n"
        "import org.springframework.cloud.openfeign.FeignClient;\n"
        f'@FeignClient("remote") interface Client extends {parent} {{}}'
    )
    with (
        patch("javalang.parse.parse", side_effect=javalang.parser.JavaSyntaxError("fallback"))
        if fallback
        else patch("javalang.parse.parse", wraps=javalang.parse.parse)
    ):
        scan = scan_directory(tmp_path)
    assert scan.complete
    assert all((item.tree_sitter is not None) == fallback for item in scan.java_files)
    findings = main._run_rules(scan)
    files = {finding.file_path.name for finding in findings}
    assert files == (
        {"Remote.java", "Server.java"} if reference == "ambiguous" else {"Server.java"}
    )
    assert {f.cwe_id for f in findings} == {"CWE-20", "CWE-284"}


@pytest.mark.parametrize("fallback", [False, True])
@pytest.mark.parametrize("kind", ["class", "interface"])
def test_nested_server_name_does_not_inherit_client_suppression(
    tmp_path: Path, fallback: bool, kind: str
) -> None:
    path = tmp_path / "Endpoints.java"
    body = "{}" if kind == "class" else ";"
    # One physical line prevents line-number identity from masking name collisions.
    path.write_text(
        "import org.springframework.cloud.openfeign.FeignClient; "
        '@FeignClient("remote") interface Remote {} '
        f"class Wrapper {{ {kind} Remote {{ "
        f"@PostMapping void store(@RequestBody Dto body) {body} }} }}"
    )
    parsed = _parse(path, fallback)
    from vibeguard.layer1_static.rules import cwe_284
    from vibeguard.layer1_static.rules._interface_annotations import build_http_client_type_names

    clients = build_http_client_type_names((parsed,))
    assert len(cwe_20.detect_in_java(parsed, http_client_type_names=clients)) == 1
    assert len(cwe_284.detect_in_java(parsed, http_client_type_names=clients)) == 1


@pytest.mark.parametrize("fallback", [False, True])
@pytest.mark.parametrize(
    "imports,annotation,return_type,is_client",
    [
        ("import retrofit2.Call; import retrofit2.http.GET;", "GET", "Call<String>", True),
        ("import retrofit2.Call; import retrofit2.http.*;", "GET", "Call<String>", True),
        ("", "retrofit2.http.GET", "retrofit2.Call<String>", True),
        (
            "import custom.Call; import org.springframework.web.bind.annotation.GetMapping;",
            "GetMapping",
            "Call<String>",
            False,
        ),
        (
            "import retrofit2.Call; import org.springframework.web.bind.annotation.GetMapping;",
            "GetMapping",
            "Call<String>",
            False,
        ),
    ],
)
def test_retrofit_recognition_requires_retrofit_types_and_annotations(
    tmp_path: Path, fallback: bool, imports: str, annotation: str, return_type: str, is_client: bool
) -> None:
    from vibeguard.layer1_static.rules._interface_annotations import build_http_client_type_names

    path = tmp_path / "Api.java"
    path.write_text(
        f'{imports}\ninterface Api {{ @{annotation}("/value") {return_type} value(); }}'
    )
    parsed = _parse(path, fallback)
    assert ("Api" in build_http_client_type_names((parsed,))) == is_client


@pytest.mark.parametrize("fallback", [False, True])
@pytest.mark.parametrize("variant", ["collision", "generic", "nested", "nested_generic"])
def test_contract_shared_by_client_and_inbound_controller_stays_visible(
    tmp_path: Path, fallback: bool, variant: str
) -> None:
    generic = "generic" in variant
    parameter = "T" if generic else "Dto"
    declaration = "Api<T>" if generic else "Api"
    reference = "Api<Dto>" if generic else "Api"
    (tmp_path / "Api.java").write_text(
        f"package shared; interface {declaration} {{ "
        f"@PostMapping void store(@RequestBody {parameter} body); }}"
    )
    (tmp_path / "Client.java").write_text(
        "package clients; import shared.Api; "
        "import org.springframework.cloud.openfeign.FeignClient; "
        f'@FeignClient("remote") interface Client extends {reference} {{}}'
    )
    controller = (
        f"@RestController class Controller implements {reference} {{ "
        "public void store(Dto body) {} }"
    )
    if "nested" in variant:
        controller = f"class Wrapper {{ {controller} }}"
    (tmp_path / "Controller.java").write_text("package web; import shared.Api; " + controller)
    if variant == "collision":
        (tmp_path / "Other.java").write_text("package other; interface Api {}")
    with (
        patch("javalang.parse.parse", side_effect=javalang.parser.JavaSyntaxError("fallback"))
        if fallback
        else patch("javalang.parse.parse", wraps=javalang.parse.parse)
    ):
        scan = scan_directory(tmp_path)
    assert scan.complete
    findings = main._run_rules(scan)
    assert {finding.cwe_id for finding in findings} == {"CWE-20", "CWE-284"}


@pytest.mark.parametrize("fallback", [False, True])
@pytest.mark.parametrize("inheritance", ["extends Parent", "implements Parent"])
def test_inherited_member_type_can_shadow_library_import(
    tmp_path: Path, fallback: bool, inheritance: str
) -> None:
    parent_kind = "class" if inheritance.startswith("extends") else "interface"
    (tmp_path / "Parent.java").write_text(
        f"package web; public {parent_kind} Parent {{ "
        "public static class Set { @NotNull String value; } }"
    )
    endpoint = tmp_path / "Endpoint.java"
    endpoint.write_text(
        "package web; import java.util.Set;\n"
        f"@RestController class Endpoint {inheritance} {{\n"
        " @PostMapping void body(@RequestBody Set body) {}\n}"
    )
    findings = cwe_20.detect_in_java(_parse(endpoint, fallback))
    assert [(finding.identifier, finding.line) for finding in findings] == [("body", 3)]


@pytest.mark.parametrize("fallback", [False, True])
def test_deep_context_does_not_abort_neighboring_file_findings(
    tmp_path: Path, fallback: bool
) -> None:
    """Global client context must preserve the per-file failure boundary."""
    (tmp_path / "Deep.java").write_text(
        "class Deep { int calc() { return " + "+".join(["1"] * 1500) + "; } }"
    )
    (tmp_path / "Controller.java").write_text(
        "@RestController class Controller { " "@PostMapping void store(@RequestBody Dto dto) {} }"
    )
    with (
        patch("javalang.parse.parse", side_effect=javalang.parser.JavaSyntaxError("fallback"))
        if fallback
        else patch("javalang.parse.parse", wraps=javalang.parse.parse)
    ):
        scan = scan_directory(tmp_path)
    assert scan.complete
    failures: list[RejectedPath] = []
    findings = main._run_rules(scan, failures)
    assert {f.cwe_id for f in findings if f.file_path.name == "Controller.java"} == {
        "CWE-284",
        "CWE-20",
    }
    assert [failure.path.name for failure in failures] == ["Deep.java"]
