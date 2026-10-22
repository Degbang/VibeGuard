"""Tests for vibeguard.layer1_static.rules.cwe_798."""

from __future__ import annotations

from pathlib import Path

from vibeguard.layer1_static.ast_parser import parse_file
from vibeguard.layer1_static.config_parser import parse_config_file
from vibeguard.layer1_static.rules.cwe_798 import (
    CWE_ID,
    detect_in_config,
    detect_in_java,
)

FIXTURES_DIR = Path(__file__).parent / "fixtures"


def test_detect_in_java_finds_field_and_local_variable_secrets() -> None:
    result = parse_file(FIXTURES_DIR / "HardcodedSecretService.java")

    findings = detect_in_java(result)
    findings_by_identifier = {f.identifier: f for f in findings}

    assert set(findings_by_identifier) == {"apiKey", "password"}

    api_key_finding = findings_by_identifier["apiKey"]
    assert api_key_finding.cwe_id == CWE_ID
    assert api_key_finding.line == 11

    password_finding = findings_by_identifier["password"]
    assert password_finding.line == 18


def test_detect_in_java_does_not_flag_property_reference_placeholder_or_empty() -> None:
    result = parse_file(FIXTURES_DIR / "HardcodedSecretService.java")

    findings_by_identifier = {f.identifier: f for f in detect_in_java(result)}

    assert "dbPassword" not in findings_by_identifier  # ${DB_PASSWORD} reference
    assert "secretToken" not in findings_by_identifier  # CHANGE_ME placeholder
    assert "authToken" not in findings_by_identifier  # empty string


def test_detect_in_java_does_not_flag_non_credential_field_with_string_literal() -> None:
    result = parse_file(FIXTURES_DIR / "HardcodedSecretService.java")

    findings_by_identifier = {f.identifier: f for f in detect_in_java(result)}

    assert "description" not in findings_by_identifier


def test_detect_in_java_finds_nothing_in_clean_file() -> None:
    result = parse_file(FIXTURES_DIR / "CleanService.java")

    assert detect_in_java(result) == ()


def test_detect_in_java_handles_missing_tree_gracefully() -> None:
    malformed = parse_file(FIXTURES_DIR / "MalformedService.java")

    assert malformed.tree is None
    assert detect_in_java(malformed) == ()


def test_redacted_value_never_contains_the_real_secret() -> None:
    result = parse_file(FIXTURES_DIR / "HardcodedSecretService.java")
    findings_by_identifier = {f.identifier: f for f in detect_in_java(result)}

    api_key_finding = findings_by_identifier["apiKey"]
    assert api_key_finding.redacted_value is not None
    assert "sk-live-abc123def456" not in api_key_finding.redacted_value
    assert api_key_finding.redacted_value.startswith("s")
    assert api_key_finding.redacted_value.endswith("6")
    assert "*" in api_key_finding.redacted_value


def test_detect_in_config_finds_hardcoded_password_in_properties() -> None:
    result = parse_config_file(FIXTURES_DIR / "application.properties")

    findings = detect_in_config(result)

    assert len(findings) == 1
    finding = findings[0]
    assert finding.cwe_id == CWE_ID
    assert finding.identifier == "quarkus.datasource.password"
    assert finding.line == 4
    assert finding.redacted_value is not None
    assert "hunter2" not in finding.redacted_value


def test_detect_in_config_finds_properties_unicode_escaped_credential_key(
    tmp_path: Path,
) -> None:
    props_file = tmp_path / "application.properties"
    props_file.write_text("quarkus.datasource.pass\\u0077ord=hunter2\n")

    result = parse_config_file(props_file)
    findings = detect_in_config(result)

    assert len(findings) == 1
    assert findings[0].identifier == "quarkus.datasource.password"


def test_detect_in_config_finds_properties_whitespace_separator(tmp_path: Path) -> None:
    props_file = tmp_path / "application.properties"
    props_file.write_text("quarkus.datasource.password hunter2\n")

    result = parse_config_file(props_file)
    findings = detect_in_config(result)

    assert len(findings) == 1
    assert findings[0].identifier == "quarkus.datasource.password"


def test_detect_in_config_finds_hardcoded_password_in_yaml() -> None:
    result = parse_config_file(FIXTURES_DIR / "application.yml")

    findings = detect_in_config(result)

    assert len(findings) == 1
    assert findings[0].identifier == "quarkus.datasource.password"
    assert findings[0].line == 6


def test_detect_in_config_does_not_flag_property_reference(tmp_path: Path) -> None:
    props_file = tmp_path / "application.properties"
    props_file.write_text("quarkus.datasource.password=${DB_PASSWORD}\n")

    result = parse_config_file(props_file)

    assert detect_in_config(result) == ()


def test_detect_in_config_does_not_flag_a_boolean_valued_credential_shaped_key(
    tmp_path: Path,
) -> None:
    """Found scanning Netflix/genie (IMPLEMENTATION_LOG.md 2026-10-20):
    cloud.aws.credentials.useDefaultAwsCredentialsChain: true matched
    on "credentials" in the key, but a bare boolean toggle has no
    entropy and can never be secret material."""
    yaml_file = tmp_path / "application.yml"
    yaml_file.write_text(
        "cloud:\n  aws:\n    credentials:\n      useDefaultAwsCredentialsChain: true\n"
    )

    result = parse_config_file(yaml_file)

    assert detect_in_config(result) == ()


def test_detect_in_config_does_not_flag_empty_or_placeholder_values(tmp_path: Path) -> None:
    props_file = tmp_path / "application.properties"
    props_file.write_text("quarkus.datasource.password=\nquarkus.oidc.client-secret=CHANGE_ME\n")

    result = parse_config_file(props_file)

    assert detect_in_config(result) == ()


def test_detect_in_config_finds_nothing_when_no_credential_keys_present(tmp_path: Path) -> None:
    props_file = tmp_path / "application.properties"
    props_file.write_text("quarkus.http.port=8080\n")

    result = parse_config_file(props_file)

    assert detect_in_config(result) == ()


def test_detect_in_java_does_not_flag_literal_null_string(tmp_path: Path) -> None:
    """The literal string "null" is not a real secret regardless of the field name."""
    java_file = tmp_path / "Foo.java"
    java_file.write_text('public class Foo { String password = "null"; }')

    result = parse_file(java_file)

    assert detect_in_java(result) == ()


def test_detect_in_java_does_not_flag_spel_expression(tmp_path: Path) -> None:
    """SpEL references mean the value is resolved at runtime, not hardcoded.

    Like ${...} property references, #{...} SpEL expressions resolve
    from a bean or system property at runtime rather than being a
    literal secret in source.
    """
    java_file = tmp_path / "Foo.java"
    java_file.write_text(
        "public class Foo { String password = \"#{systemProperties['secret']}\"; }"
    )

    result = parse_file(java_file)

    assert detect_in_java(result) == ()


def test_detect_in_java_finds_concatenated_string_literal_secret() -> None:
    """A split compile-time literal is still a hardcoded credential."""
    result = parse_file(FIXTURES_DIR / "Cwe798AdversarialService.java")

    findings_by_identifier = {f.identifier: f for f in detect_in_java(result)}

    assert set(findings_by_identifier) == {"password"}
    assert findings_by_identifier["password"].line == 10


def test_detect_in_java_finds_secret_assigned_after_declaration(tmp_path: Path) -> None:
    java_file = tmp_path / "AssignedSecret.java"
    java_file.write_text(
        "public class AssignedSecret {\n"
        "    void configure() {\n"
        "        String password;\n"
        '        password = "hunter2";\n'
        "    }\n"
        "}\n"
    )

    result = parse_file(java_file)

    findings = detect_in_java(result)
    assert [(finding.identifier, finding.line) for finding in findings] == [("password", 4)]


def test_detect_in_java_finds_secret_assigned_to_field(tmp_path: Path) -> None:
    java_file = tmp_path / "AssignedFieldSecret.java"
    java_file.write_text(
        "public class AssignedFieldSecret {\n"
        "    private String token;\n"
        "    void configure() {\n"
        '        this.token = "abc123";\n'
        "    }\n"
        "}\n"
    )

    result = parse_file(java_file)

    findings = detect_in_java(result)
    assert [(finding.identifier, finding.line) for finding in findings] == [("token", 4)]


def test_detect_in_java_finds_secret_assigned_from_ternary(tmp_path: Path) -> None:
    java_file = tmp_path / "TernarySecret.java"
    java_file.write_text(
        "public class TernarySecret {\n"
        "    void configure(boolean prod) {\n"
        "        String password;\n"
        '        password = prod ? "real-prod-secret" : "dev-secret";\n'
        "    }\n"
        "}\n"
    )

    result = parse_file(java_file)

    findings = detect_in_java(result)
    assert [(finding.identifier, finding.line) for finding in findings] == [("password", 4)]


def test_detect_in_java_finds_secret_in_string_array_initializer(tmp_path: Path) -> None:
    java_file = tmp_path / "ArraySecret.java"
    java_file.write_text('public class ArraySecret { String[] passwords = {"hunter2", "backup"}; }')

    result = parse_file(java_file)

    findings = detect_in_java(result)
    assert [(finding.identifier, finding.line) for finding in findings] == [("passwords", 1)]
    assert findings[0].redacted_value == "h*****2"


def test_detect_in_java_finds_secret_in_char_array_initializer(tmp_path: Path) -> None:
    java_file = tmp_path / "CharArraySecret.java"
    java_file.write_text(
        "public class CharArraySecret { char[] password = {'h','u','n','t','e','r','2'}; }"
    )

    result = parse_file(java_file)

    findings = detect_in_java(result)
    assert [(finding.identifier, finding.line) for finding in findings] == [("password", 1)]
    assert findings[0].redacted_value == "h*****2"


def test_detect_in_java_finds_secret_with_unicode_escaped_identifier(
    tmp_path: Path,
) -> None:
    java_file = tmp_path / "EscapedIdentifierSecret.java"
    java_file.write_text(
        r'public class EscapedIdentifierSecret { String pass\u0077ord = "hunter2"; }'
    )

    result = parse_file(java_file)

    findings = detect_in_java(result)
    assert [(finding.identifier, finding.line) for finding in findings] == [("password", 1)]


def test_detect_in_java_finds_secret_passed_to_setter(tmp_path: Path) -> None:
    java_file = tmp_path / "SetterSecret.java"
    java_file.write_text(
        "public class SetterSecret {\n"
        "    void configure(Config config) {\n"
        '        config.setPassword("hunter2");\n'
        "    }\n"
        "}\n"
    )

    result = parse_file(java_file)

    findings = detect_in_java(result)
    assert [(finding.identifier, finding.line) for finding in findings] == [("setPassword", 3)]


def test_detect_in_java_finds_secret_passed_to_builder_method(tmp_path: Path) -> None:
    java_file = tmp_path / "BuilderSecret.java"
    java_file.write_text(
        "public class BuilderSecret {\n"
        "    void configure() {\n"
        '        User.builder().apiKey("sk-live-abc123").build();\n'
        "    }\n"
        "}\n"
    )

    result = parse_file(java_file)

    findings = detect_in_java(result)
    assert [(finding.identifier, finding.line) for finding in findings] == [("apiKey", 3)]


def test_detect_in_java_finds_secret_passed_to_map_put(tmp_path: Path) -> None:
    java_file = tmp_path / "MapPutSecret.java"
    java_file.write_text(
        "import java.util.Map;\n"
        "public class MapPutSecret {\n"
        "    void configure(Map<String, String> values) {\n"
        '        values.put("password", "hunter2");\n'
        "    }\n"
        "}\n"
    )

    result = parse_file(java_file)

    findings = detect_in_java(result)
    assert [(finding.identifier, finding.line) for finding in findings] == [("password", 4)]


def test_detect_in_java_finds_secret_passed_to_system_set_property(tmp_path: Path) -> None:
    java_file = tmp_path / "SystemPropertySecret.java"
    java_file.write_text(
        "public class SystemPropertySecret {\n"
        "    void configure() {\n"
        '        System.setProperty("db.password", "hunter2");\n'
        "    }\n"
        "}\n"
    )

    result = parse_file(java_file)

    findings = detect_in_java(result)
    assert [(finding.identifier, finding.line) for finding in findings] == [("db.password", 3)]


def test_detect_in_java_finds_spring_value_default_secret(tmp_path: Path) -> None:
    java_file = tmp_path / "SpringValueSecret.java"
    java_file.write_text(
        "public class SpringValueSecret {\n"
        '    @org.springframework.beans.factory.annotation.Value("${db.password:hunter2}")\n'
        "    String password;\n"
        "}\n"
    )

    result = parse_file(java_file)

    findings = detect_in_java(result)
    assert [(finding.identifier, finding.line) for finding in findings] == [("db.password", 2)]


def test_detect_in_java_does_not_flag_spring_value_without_default(tmp_path: Path) -> None:
    java_file = tmp_path / "SpringValueReference.java"
    java_file.write_text(
        "public class SpringValueReference {\n"
        '    @org.springframework.beans.factory.annotation.Value("${db.password}")\n'
        "    String password;\n"
        "}\n"
    )

    result = parse_file(java_file)

    assert detect_in_java(result) == ()


def test_detect_in_java_finds_secret_passed_to_credential_constructor(
    tmp_path: Path,
) -> None:
    java_file = tmp_path / "ConstructorSecret.java"
    java_file.write_text(
        "public class ConstructorSecret {\n"
        "    void configure() {\n"
        '        new PasswordAuthentication("admin", "hunter2".toCharArray());\n'
        "    }\n"
        "}\n"
    )

    result = parse_file(java_file)

    findings = detect_in_java(result)
    assert [(finding.identifier, finding.line) for finding in findings] == [
        ("PasswordAuthentication", 3)
    ]
    assert findings[0].redacted_value == "h*****2"


def test_detect_in_java_does_not_flag_an_exception_constructor(tmp_path: Path) -> None:
    """A constructed exception's string argument is a human-readable
    message, never credential material - found scanning xs2a-adapter
    (IMPLEMENTATION_LOG.md 2026-10-22):
    ``throw new AccessTokenException("PSD2 Token URL is not provided")``
    was flagged because "AccessTokenException" contains the credential
    keyword "Token" as a substring, even though it is an exception
    class, not a credential-holding one."""
    java_file = tmp_path / "TokenGuard.java"
    java_file.write_text(
        "public class TokenGuard {\n"
        "    void check(String url) {\n"
        "        if (url.isEmpty()) {\n"
        '            throw new AccessTokenException("PSD2 Token URL is not provided");\n'
        "        }\n"
        "    }\n"
        "}\n"
    )

    result = parse_file(java_file)

    findings = detect_in_java(result)
    assert findings == ()


def test_detect_in_java_does_not_flag_an_exception_constructor_tree_sitter_fallback(
    tmp_path: Path,
) -> None:
    java_file = tmp_path / "TokenGuard.java"
    java_file.write_text(
        "public record TokenGuard(String username) {\n"
        "    public TokenGuard { username = username.trim(); }\n"
        "    void check(String url) {\n"
        "        if (url.isEmpty()) {\n"
        '            throw new PsuPasswordEncodingException("encoding failed");\n'
        "        }\n"
        "    }\n"
        "}\n"
    )

    result = parse_file(java_file)
    assert result.tree_sitter is not None

    findings = detect_in_java(result)
    assert findings == ()


def test_detect_in_java_still_flags_a_credential_constructor_ending_in_exception_like_substring(
    tmp_path: Path,
) -> None:
    """The exclusion is a suffix check (ends with "Exception"), not a
    broad substring ban - a genuinely credential-holding type must
    still be caught even if "Exception" appears elsewhere in its name."""
    java_file = tmp_path / "ExceptionalCredential.java"
    java_file.write_text(
        "public class ExceptionalCredential {\n"
        "    void configure() {\n"
        '        new ExceptionalPassword("hunter2");\n'
        "    }\n"
        "}\n"
    )

    result = parse_file(java_file)

    findings = detect_in_java(result)
    assert [(finding.identifier, finding.line) for finding in findings] == [
        ("ExceptionalPassword", 3)
    ]


def test_detect_in_java_does_not_flag_safe_call_site_values(tmp_path: Path) -> None:
    java_file = tmp_path / "SafeCallSiteSecret.java"
    java_file.write_text(
        "import java.util.Map;\n"
        "public class SafeCallSiteSecret {\n"
        "    void configure(Config config, Map<String, String> values) {\n"
        '        config.setPassword("${DB_PASSWORD}");\n'
        '        values.put("password", "CHANGE_ME");\n'
        '        values.put("description", "hunter2");\n'
        "    }\n"
        "}\n"
    )

    result = parse_file(java_file)

    assert detect_in_java(result) == ()


def test_detect_in_java_does_not_flag_safe_assignment_values(tmp_path: Path) -> None:
    java_file = tmp_path / "SafeAssignedSecret.java"
    java_file.write_text(
        "public class SafeAssignedSecret {\n"
        "    void configure() {\n"
        '        String password = "${DB_PASSWORD}";\n'
        '        password = "CHANGE_ME";\n'
        '        String description = "hunter2";\n'
        "    }\n"
        "}\n"
    )

    result = parse_file(java_file)

    assert detect_in_java(result) == ()


def test_detect_in_java_does_not_flag_secret_reference_names() -> None:
    """secretName/credentialRef name references, not the secret values."""
    result = parse_file(FIXTURES_DIR / "Cwe798AdversarialService.java")

    identifiers = {f.identifier for f in detect_in_java(result)}

    assert "secretName" not in identifiers
    assert "credentialRef" not in identifiers


def test_detect_in_config_does_not_flag_secret_reference_keys() -> None:
    """Secret resource names/refs are metadata, not embedded credentials."""
    result = parse_config_file(FIXTURES_DIR / "cwe798-reference.properties")

    assert detect_in_config(result) == ()


def test_detect_in_java_does_not_resolve_secret_split_across_variables(
    tmp_path: Path,
) -> None:
    """Documented limitation: a secret split across variables isn't resolved.

    _string_literal_value only folds a literal-to-literal `+` chain
    within a single expression (e.g. "hunter" + "2"); resolving
    `part1 + part2` where part1/part2 are themselves other
    declarations would require basic constant propagation across a
    class, a meaningfully bigger static-analysis capability this rule
    does not attempt. This test locks in that the documented boundary
    is the actual behavior, not accidentally different from what the
    docstring claims.
    """
    java_file = tmp_path / "Split.java"
    java_file.write_text(
        "public class Split {\n"
        '    private String part1 = "hunter";\n'
        '    private String part2 = "2";\n'
        "    private String password = part1 + part2;\n"
        "}\n"
    )

    result = parse_file(java_file)

    assert detect_in_java(result) == ()


def test_detect_in_java_finds_secret_when_tree_sitter_fallback_was_used(tmp_path: Path) -> None:
    """Modern Java that javalang cannot parse must still feed CWE-798."""
    java_file = tmp_path / "Modern.java"
    java_file.write_text(
        "public record Modern(String username) {\n"
        "    public Modern { username = username.trim(); }\n"
        "    public String role(int level) {\n"
        '        String password = "hunter2";\n'
        "        return switch (level) {\n"
        '            case 1 -> "admin";\n'
        '            default -> "user";\n'
        "        };\n"
        "    }\n"
        "}\n"
    )

    result = parse_file(java_file)

    assert result.tree_sitter is not None
    findings = detect_in_java(result)
    assert [(f.identifier, f.line) for f in findings] == [("password", 4)]


def test_detect_in_java_finds_compact_record_constructor_assignment(
    tmp_path: Path,
) -> None:
    java_file = tmp_path / "ModernAssignedSecret.java"
    java_file.write_text(
        "public record ModernAssignedSecret(String password) {\n"
        "    public ModernAssignedSecret {\n"
        '        password = "hunter2";\n'
        "    }\n"
        "}\n"
    )

    result = parse_file(java_file)

    assert result.tree_sitter is not None
    findings = detect_in_java(result)
    assert [(f.identifier, f.line) for f in findings] == [("password", 3)]


def test_detect_in_java_finds_call_site_secret_on_tree_sitter_fallback(
    tmp_path: Path,
) -> None:
    java_file = tmp_path / "ModernCallSiteSecret.java"
    java_file.write_text(
        "public record ModernCallSiteSecret(String username) {\n"
        "    public ModernCallSiteSecret { username = username.trim(); }\n"
        "    public String role(Config config, int level) {\n"
        '        config.setPassword("hunter2");\n'
        "        return switch (level) {\n"
        '            case 1 -> "admin";\n'
        '            default -> "user";\n'
        "        };\n"
        "    }\n"
        "}\n"
    )

    result = parse_file(java_file)

    assert result.tree_sitter is not None
    findings = detect_in_java(result)
    assert [(f.identifier, f.line) for f in findings] == [("setPassword", 4)]


def test_detect_in_java_finds_switch_expression_secret_on_tree_sitter_fallback(
    tmp_path: Path,
) -> None:
    java_file = tmp_path / "ModernSwitchSecret.java"
    java_file.write_text(
        "public class ModernSwitchSecret {\n"
        "    String secret(int level) {\n"
        "        String token;\n"
        "        token = switch (level) {\n"
        '            case 1 -> "abc123";\n'
        '            default -> "def456";\n'
        "        };\n"
        "        return token;\n"
        "    }\n"
        "}\n"
    )

    result = parse_file(java_file)

    assert result.tree_sitter is not None
    findings = detect_in_java(result)
    assert [(f.identifier, f.line) for f in findings] == [("token", 5)]


def test_detect_in_java_decodes_text_block_secret_on_tree_sitter_fallback(
    tmp_path: Path,
) -> None:
    """Tree-sitter fallback must use the same text-block decoding as javalang path."""
    java_file = tmp_path / "ModernTextBlock.java"
    java_file.write_text(
        "public class ModernTextBlock {\n"
        "    String role(int level) {\n"
        '        String password = """\n'
        "            hunter\\\n"
        "            2\\s\n"
        '            """;\n'
        "        return switch (level) {\n"
        '            case 1 -> "admin";\n'
        '            default -> "user";\n'
        "        };\n"
        "    }\n"
        "}\n"
    )

    result = parse_file(java_file)

    assert result.tree_sitter is not None
    findings = detect_in_java(result)
    assert len(findings) == 1
    assert findings[0].identifier == "password"
    assert findings[0].line == 3
    assert findings[0].redacted_value is not None
    assert "hunter2" not in findings[0].redacted_value
    assert "\n" not in findings[0].redacted_value


def test_detect_in_java_does_not_flag_secret_key_spec_algorithm_name(tmp_path: Path) -> None:
    """new SecretKeySpec(keyBytes, "HmacSHA256") must not flag the algorithm name.

    Found scanning real AI-generated code: the credential-shaped
    constructor name ("SecretKeySpec" contains "secret") combined with
    the reversed-argument scan (deliberately preferring later arguments
    for cases like PasswordAuthentication("user", "pass".toCharArray()))
    picked up the algorithm-name literal instead - a false positive on
    an idiomatic, standard JCA constructor call. The actual key material
    (a non-literal expression here) correctly still isn't flagged either,
    since this rule never evaluates non-literal values.
    """
    java_file = tmp_path / "Signer.java"
    java_file.write_text(
        "import javax.crypto.spec.SecretKeySpec;\n"
        "public class Signer {\n"
        "    void sign(String signingSecret) {\n"
        '        new SecretKeySpec(signingSecret.getBytes(), "HmacSHA256");\n'
        "    }\n"
        "}\n"
    )

    result = parse_file(java_file)

    assert detect_in_java(result) == ()


def test_detect_in_java_still_flags_real_secret_before_a_safe_algorithm_name(
    tmp_path: Path,
) -> None:
    """The algorithm-name exclusion must not blind the scan to an earlier real literal.

    Proves _check_class_creator's reversed-argument scan still falls
    through past a now-excluded safe literal (the last argument) and
    catches a genuine hardcoded secret in an earlier argument position,
    rather than the fix accidentally suppressing the whole constructor
    call.
    """
    java_file = tmp_path / "SecretHolder.java"
    java_file.write_text(
        "public class SecretHolder {\n"
        "    void configure() {\n"
        '        new SecretHolder("hunter2", "AES");\n'
        "    }\n"
        "}\n"
    )

    result = parse_file(java_file)

    findings = detect_in_java(result)
    assert len(findings) == 1
    assert findings[0].identifier == "SecretHolder"


def test_detect_in_java_does_not_flag_oauth_bearer_token_type(tmp_path: Path) -> None:
    """new Token(accessToken, refreshToken, "Bearer", 3600) must not flag "Bearer".

    Found scanning real AI-generated code, the second real instance of
    the same structural false positive as SecretKeySpec/"HmacSHA256"
    above: "Token" is itself a credential keyword, so any constructor
    named Token is treated as credential-shaped, and the reversed-
    argument scan picked up the OAuth token_type literal "Bearer"
    instead of the actual (non-literal) token values. This is the
    "second real occurrence" this project's own extraction practice
    treats as the signal to generalize a fix rather than add a second
    narrow allowlist - see _KNOWN_NON_SECRET_DESCRIPTOR_LITERALS.
    """
    java_file = tmp_path / "TokenController.java"
    java_file.write_text(
        "public class TokenController {\n"
        "    record Token(\n"
        "        String accessToken, String refreshToken, String tokenType, int expiresIn) {}\n"
        "    Token issue(String access, String refresh) {\n"
        '        return new Token(access, refresh, "Bearer", 3600);\n'
        "    }\n"
        "}\n"
    )

    result = parse_file(java_file)

    assert detect_in_java(result) == ()


# -- Self-referential constants ----------------------------------------------
#
# Found scanning Apache Syncope (.qa-repos): a public static final String
# constant whose value is just its own name restated as a string literal
# (a permission/entitlement/event-type identifier, not a credential) -
# 9 of 20 real CWE-798 findings in that scan's common module were this
# exact shape.


def test_detect_in_java_does_not_flag_a_self_referential_constant(tmp_path: Path) -> None:
    java_file = tmp_path / "Entitlement.java"
    java_file.write_text(
        "public class Entitlement {\n"
        '    public static final String PASSWORD_MANAGEMENT_LIST = "PASSWORD_MANAGEMENT_LIST";\n'
        "}\n"
    )

    result = parse_file(java_file)

    assert detect_in_java(result) == ()


def test_detect_in_java_does_not_flag_a_non_static_final_self_referential_constant(
    tmp_path: Path,
) -> None:
    """The exact same compound, self-referential name/value pair as
    above, but as a plain instance field rather than ``public static
    final`` - the self-referential exclusion must require the
    ``static final`` compile-time-constant idiom, not just name/value
    equality on its own, so this must still be flagged."""
    java_file = tmp_path / "Entitlement.java"
    java_file.write_text(
        "public class Entitlement {\n"
        '    private String PASSWORD_MANAGEMENT_LIST = "PASSWORD_MANAGEMENT_LIST";\n'
        "}\n"
    )

    result = parse_file(java_file)

    assert {f.identifier for f in detect_in_java(result)} == {"PASSWORD_MANAGEMENT_LIST"}


# -- Multi-keyword-fragment compounds ----------------------------------------
#
# Found by a second independent QA pass on the self-referential-constant
# fix: a name built by concatenating multiple *different* credential-
# keyword fragments with no separator (clientSecretKey, secretToken) was
# wrongly treated as a genuine compound/permission-label idiom, even as a
# plain, mutable instance field - the real weak-default-credential shape,
# just arranged as two keyword fragments instead of one repeated keyword.
# The static-final requirement (not a lexical word analysis, which has no
# clean answer here) closes this.


def test_detect_in_java_still_flags_multi_keyword_fragment_compounds_as_instance_fields(
    tmp_path: Path,
) -> None:
    java_file = tmp_path / "Concat.java"
    java_file.write_text(
        "public class Concat {\n"
        '    private String clientSecretKey = "clientSecretKey";\n'
        '    private String secretToken = "secretToken";\n'
        '    private String tokenSecret = "tokenSecret";\n'
        '    private String apiSecretKey = "apiSecretKey";\n'
        "}\n"
    )

    result = parse_file(java_file)

    assert {f.identifier for f in detect_in_java(result)} == {
        "clientSecretKey",
        "secretToken",
        "tokenSecret",
        "apiSecretKey",
    }


def test_detect_in_java_still_excludes_a_static_final_multi_keyword_fragment_compound(
    tmp_path: Path,
) -> None:
    """A multi-keyword-fragment compound declared ``static final`` is
    still excluded - the ``static final`` gate narrows which *shapes* of
    declaration are eligible for the exclusion at all, it doesn't
    reintroduce a lexical judgement about which words "count" as
    credential-related."""
    java_file = tmp_path / "Concat.java"
    java_file.write_text(
        "public class Concat {\n"
        '    public static final String clientSecretKey = "clientSecretKey";\n'
        "}\n"
    )

    result = parse_file(java_file)

    assert detect_in_java(result) == ()


def test_detect_in_java_does_not_flag_an_oauth2_client_secret_field_name_constant(
    tmp_path: Path,
) -> None:
    """CLIENT_SECRET = "client_secret" is an OAuth2 wire field-name
    constant (RFC 6749), used as a map key the same way as the never-
    flagged GRANT_TYPE/SCOPE constants beside it - not a credential
    value. Found scanning Netflix/genie (IMPLEMENTATION_LOG.md
    2026-10-20): the bare-keyword exclusion that correctly still flags
    ``apiKey = "apiKey"`` was also, incorrectly, catching this."""
    java_file = tmp_path / "TokenFetcher.java"
    java_file.write_text(
        "public class TokenFetcher {\n"
        '    private static final String CLIENT_ID = "client_id";\n'
        '    private static final String CLIENT_SECRET = "client_secret";\n'
        '    private static final String GRANT_TYPE = "grant_type";\n'
        "}\n"
    )

    result = parse_file(java_file)

    assert detect_in_java(result) == ()


# Found scanning xs2a-adapter's real OAuth2 adapters
# (.qa-repos/xs2a-adapter-20261010): a constant whose name ends in
# "...Endpoint"/"...Property"/"...Message" holds a locator/identifier
# for where to find a secret, or human-readable error text - not the
# secret material itself - the same category "...Url"/"...Name"
# already in _REFERENCE_SUFFIXES exist for.
def test_detect_in_java_does_not_flag_an_endpoint_path_constant(tmp_path: Path) -> None:
    java_file = tmp_path / "IngOauth2Api.java"
    java_file.write_text(
        "public class IngOauth2Api {\n"
        '    private static final String TOKEN_ENDPOINT = "/oauth2/token";\n'
        "}\n"
    )

    result = parse_file(java_file)

    assert detect_in_java(result) == ()


def test_detect_in_java_does_not_flag_a_property_key_name_constant(tmp_path: Path) -> None:
    java_file = tmp_path / "SantanderOauth2Service.java"
    java_file.write_text(
        "class SantanderOauth2Service {\n"
        "    private static final String SANTANDER_TOKEN_URL_PROPERTY ="
        ' "santander.token.url";\n'
        "}\n"
    )

    result = parse_file(java_file)

    assert detect_in_java(result) == ()


def test_detect_in_java_does_not_flag_an_error_message_constant(tmp_path: Path) -> None:
    java_file = tmp_path / "CrealogixRequestResponseHandlers.java"
    java_file.write_text(
        "public class CrealogixRequestResponseHandlers {\n"
        "    public static final String INVALID_CREDENTIALS_TYPE_MESSAGE ="
        " \"Authorization header credentials type is invalid. 'Bearer' type is expected\";\n"
        "}\n"
    )

    result = parse_file(java_file)

    assert detect_in_java(result) == ()


def test_detect_in_java_still_flags_a_credential_value_constant_despite_new_suffixes(
    tmp_path: Path,
) -> None:
    """The three additions above must not widen into a blanket
    exception - a real secret stored in a field whose name happens to
    share a different last word must stay flagged, and "value"/"key"
    (deliberately not added) must keep catching exactly what they
    already did: WebGoat's own real ``secretValue`` shape."""
    java_file = tmp_path / "SampleAttack.java"
    java_file.write_text(
        "public class SampleAttack {\n"
        '    private static final String secretValue = "hunter2";\n'
        "}\n"
    )

    result = parse_file(java_file)

    assert {f.identifier for f in detect_in_java(result)} == {"secretValue"}


def test_detect_in_java_still_flags_a_bare_keyword_self_referential_constant(
    tmp_path: Path,
) -> None:
    """The OAuth2 field-name exception above must not widen into a
    general exception for every bare-keyword self-referential constant
    - apiKey = "apiKey" has no standard-protocol-constant reading and
    must stay flagged, exactly as before this change."""
    java_file = tmp_path / "Config.java"
    java_file.write_text(
        'public class Config {\n    public static final String apiKey = "apiKey";\n}\n'
    )

    result = parse_file(java_file)

    assert {f.identifier for f in detect_in_java(result)} == {"apiKey"}


def test_detect_in_java_does_not_flag_a_boolean_valued_credential_shaped_key(
    tmp_path: Path,
) -> None:
    """A bare boolean value can never be secret material, regardless of
    how credential-shaped the field/key name is. Found scanning
    Netflix/genie (IMPLEMENTATION_LOG.md 2026-10-20):
    useDefaultAwsCredentialsChain's name matches on "credentials", but
    its value is just a toggle."""
    java_file = tmp_path / "Config.java"
    java_file.write_text(
        "public class Config {\n    private boolean useDefaultAwsCredentialsChain = true;\n}\n"
    )

    result = parse_file(java_file)

    assert detect_in_java(result) == ()


# -- Implicit interface constants --------------------------------------------
#
# A field declared directly inside an `interface` is implicitly `public
# static final` under the JLS, even with none of those keywords written in
# source - confirmed directly that javalang's own FieldDeclaration.modifiers
# only ever reflects what's literally written, never synthesizing the
# implicit ones. Without handling this, the static-final gate above would
# silently reintroduce a false positive for the exact enterprise
# permission-constant idiom it exists for, just declared as an interface
# constant instead of a class field - found and fixed before any QA pass
# reported it, while scoping the third QA round for these fixes.


def test_detect_in_java_does_not_flag_an_implicit_interface_constant(tmp_path: Path) -> None:
    java_file = tmp_path / "Foo.java"
    java_file.write_text(
        "public interface Foo {\n"
        '    String PASSWORD_MANAGEMENT_LIST = "PASSWORD_MANAGEMENT_LIST";\n'
        "}\n"
    )

    result = parse_file(java_file)

    assert detect_in_java(result) == ()


def test_detect_in_java_still_flags_a_non_self_referential_implicit_interface_constant(
    tmp_path: Path,
) -> None:
    """The implicit-interface-constant recognition only feeds the
    *self-referential* exclusion - it must not become a blanket pass for
    every credential-shaped interface field regardless of value."""
    java_file = tmp_path / "Foo.java"
    java_file.write_text(
        "public interface Foo {\n"
        '    String password = "sa";\n'
        '    String password2 = "password";\n'
        "}\n"
    )

    result = parse_file(java_file)

    assert {f.identifier for f in detect_in_java(result)} == {"password", "password2"}


def test_detect_in_java_does_not_flag_an_implicit_interface_constant_tree_sitter_fallback(
    tmp_path: Path,
) -> None:
    """The Tree-sitter grammar gives an interface-level field its own
    distinct node type (``constant_declaration``, not ``field_declaration``)
    - this must be recognised directly, not missed by only looking for
    ``field_declaration``'s modifiers."""
    java_file = tmp_path / "Foo.java"
    java_file.write_text(
        "public interface Foo {\n"
        "    int helper(int level);\n"
        "    default int helperDefault(int level) {\n"
        "        return switch (level) {\n"
        "            case 1 -> 1;\n"
        "            default -> 0;\n"
        "        };\n"
        "    }\n"
        '    String PASSWORD_MANAGEMENT_LIST = "PASSWORD_MANAGEMENT_LIST";\n'
        "}\n"
    )

    result = parse_file(java_file)
    assert result.tree_sitter is not None

    assert detect_in_java(result) == ()


def test_detect_in_java_does_not_flag_an_implicit_annotation_type_constant(
    tmp_path: Path,
) -> None:
    """Found by a third independent QA pass: an annotation type's own
    fields are also implicitly ``public static final`` under the JLS,
    the same rule as a plain interface's. javalang models
    ``AnnotationDeclaration`` as a *sibling* of ``InterfaceDeclaration``
    under ``TypeDeclaration``, not a subclass of it, so a check for only
    ``InterfaceDeclaration`` silently missed this shape on the first
    attempt - ``nearest_enclosing_type`` (and this check) must also
    recognise ``AnnotationDeclaration``."""
    java_file = tmp_path / "Foo.java"
    java_file.write_text(
        "public @interface Foo {\n"
        "    String value();\n"
        '    String PASSWORD_MANAGEMENT_LIST = "PASSWORD_MANAGEMENT_LIST";\n'
        "}\n"
    )

    result = parse_file(java_file)
    assert result.tree_sitter is None  # javalang path - the gap was specific to it

    assert detect_in_java(result) == ()


def test_detect_in_java_still_flags_a_non_self_referential_annotation_type_constant(
    tmp_path: Path,
) -> None:
    java_file = tmp_path / "Foo.java"
    java_file.write_text(
        "public @interface Foo {\n" "    String value();\n" '    String password = "sa";\n' "}\n"
    )

    result = parse_file(java_file)

    assert {f.identifier for f in detect_in_java(result)} == {"password"}


def test_detect_in_java_still_flags_multi_keyword_fragment_compound_tree_sitter_fallback(
    tmp_path: Path,
) -> None:
    java_file = tmp_path / "Concat.java"
    java_file.write_text(
        "public class Concat {\n"
        "    int helper(int level) {\n"
        "        return switch (level) {\n"
        "            case 1 -> 1;\n"
        "            default -> 0;\n"
        "        };\n"
        "    }\n"
        '    private String clientSecretKey = "clientSecretKey";\n'
        "}\n"
    )

    result = parse_file(java_file)
    assert result.tree_sitter is not None

    assert {f.identifier for f in detect_in_java(result)} == {"clientSecretKey"}


def test_detect_in_java_does_not_flag_a_case_insensitive_self_reference(
    tmp_path: Path,
) -> None:
    """A *compound*, ``static final`` identifier's value identical to its
    own name except for case is the same symbolic-reference shape, not
    a different, more credential-like one."""
    java_file = tmp_path / "Entitlement.java"
    java_file.write_text(
        "public class Entitlement {\n"
        '    public static final String ACCESS_TOKEN = "access_token";\n'
        "}\n"
    )

    result = parse_file(java_file)

    assert detect_in_java(result) == ()


def test_detect_in_java_still_flags_a_case_insensitive_self_reference_without_static_final(
    tmp_path: Path,
) -> None:
    """The same compound, case-varying self-reference as above, but as a
    plain instance field rather than a ``static final`` constant, must
    still be flagged - only the genuine compile-time-constant idiom is
    excluded, not every name/value match regardless of modifiers."""
    java_file = tmp_path / "Entitlement.java"
    java_file.write_text(
        'public class Entitlement {\n    String ACCESS_TOKEN = "access_token";\n}\n'
    )

    result = parse_file(java_file)

    assert {f.identifier for f in detect_in_java(result)} == {"ACCESS_TOKEN"}


def test_detect_in_java_still_flags_a_bare_credential_keyword_as_its_own_value(
    tmp_path: Path,
) -> None:
    """A *bare* credential keyword used as both its own name and value
    (``password = "password"``, ``token = "token"``, ``apiKey =
    "apiKey"``) is a real, well-known weak-default-credential
    anti-pattern - textbook CWE-798 material, not a permission/
    entitlement-constant idiom. Independent QA found an earlier version
    of the self-reference exclusion silently suppressed exactly this
    shape, since it only compared name/value equality with no check that
    the name carries any identity beyond the bare keyword itself."""
    java_file = tmp_path / "WeakCreds.java"
    java_file.write_text(
        "public class WeakCreds {\n"
        '    private String password = "password";\n'
        '    private String secret = "secret";\n'
        '    private String token = "token";\n'
        '    private String apiKey = "apiKey";\n'
        "}\n"
    )

    result = parse_file(java_file)

    findings_by_identifier = {f.identifier: f for f in detect_in_java(result)}
    assert set(findings_by_identifier) == {"password", "secret", "token", "apiKey"}


def test_detect_in_java_still_flags_a_bare_credential_keyword_assignment(
    tmp_path: Path,
) -> None:
    """The same bare-keyword case for a plain assignment, not just a
    field initializer - ``_check_assignment`` is a separate code path."""
    java_file = tmp_path / "WeakCreds.java"
    java_file.write_text(
        "public class WeakCreds {\n"
        "    String password;\n"
        "    void init() {\n"
        '        password = "password";\n'
        "    }\n"
        "}\n"
    )

    result = parse_file(java_file)

    assert {f.identifier for f in detect_in_java(result)} == {"password"}


def test_detect_in_java_still_flags_a_bare_credential_keyword_tree_sitter_fallback(
    tmp_path: Path,
) -> None:
    """The same bare-keyword case on the Tree-sitter fallback path."""
    java_file = tmp_path / "WeakCreds.java"
    java_file.write_text(
        "public class WeakCreds {\n"
        "    int helper(int level) {\n"
        "        return switch (level) {\n"
        "            case 1 -> 1;\n"
        "            default -> 0;\n"
        "        };\n"
        "    }\n"
        '    private String password = "password";\n'
        "    void init() {\n"
        '        password = "password";\n'
        "    }\n"
        "}\n"
    )

    result = parse_file(java_file)
    assert result.tree_sitter is not None

    findings = detect_in_java(result)
    assert len(findings) == 2
    assert all(f.identifier == "password" for f in findings)


def test_detect_in_java_still_flags_a_real_value_matching_the_name_s_keyword(
    tmp_path: Path,
) -> None:
    """The self-reference exclusion must not become a blanket pass for
    anything merely containing the field's own name - only an exact
    (case-insensitive) match is excluded, not a prefix/substring match."""
    java_file = tmp_path / "Config.java"
    java_file.write_text('public class Config {\n    String password = "sa";\n}\n')

    result = parse_file(java_file)

    findings = detect_in_java(result)
    assert {f.identifier for f in findings} == {"password"}


def test_detect_in_java_still_flags_a_self_referential_assignment(tmp_path: Path) -> None:
    """The self-referential-constant exclusion deliberately does NOT
    apply to a plain assignment - ``_check_assignment`` has no such
    exclusion at all. The enterprise permission-constant idiom this
    exclusion targets is always a ``static final`` field declaration
    with an inline initializer, never a later reassignment - a plain
    assignment restating its own target's name is not that idiom, and
    the safe direction for this CWE is to still flag it."""
    java_file = tmp_path / "Config.java"
    java_file.write_text(
        "public class Config {\n"
        "    String tokenType;\n"
        "    void init() {\n"
        '        tokenType = "tokenType";\n'
        "    }\n"
        "}\n"
    )

    result = parse_file(java_file)

    assert {f.identifier for f in detect_in_java(result)} == {"tokenType"}


def test_detect_in_java_does_not_flag_a_self_referential_constant_tree_sitter_fallback(
    tmp_path: Path,
) -> None:
    """The same exclusion must hold on the Tree-sitter fallback path."""
    java_file = tmp_path / "Entitlement.java"
    java_file.write_text(
        "public class Entitlement {\n"
        "    int helper(int level) {\n"
        "        return switch (level) {\n"
        "            case 1 -> 1;\n"
        "            default -> 0;\n"
        "        };\n"
        "    }\n"
        '    public static final String PASSWORD_MANAGEMENT_LIST = "PASSWORD_MANAGEMENT_LIST";\n'
        "}\n"
    )

    result = parse_file(java_file)
    assert result.tree_sitter is not None

    assert detect_in_java(result) == ()


def test_detect_in_java_still_flags_a_self_referential_assignment_tree_sitter_fallback(
    tmp_path: Path,
) -> None:
    """The Tree-sitter mirror of the test above: ``_check_tree_sitter_assignment``
    also has no self-referential-constant exclusion."""
    java_file = tmp_path / "Config.java"
    java_file.write_text(
        "public class Config {\n"
        "    String tokenType;\n"
        "    int helper(int level) {\n"
        "        return switch (level) {\n"
        "            case 1 -> 1;\n"
        "            default -> 0;\n"
        "        };\n"
        "    }\n"
        "    void init() {\n"
        '        tokenType = "tokenType";\n'
        "    }\n"
        "}\n"
    )

    result = parse_file(java_file)
    assert result.tree_sitter is not None

    assert {f.identifier for f in detect_in_java(result)} == {"tokenType"}


# Found scanning OWASP WebGoat's real WebSecurityConfig.java
# (.qa-repos/webgoat-20260904): Spring Security's own
# .passwordParameter("password")/.usernameParameter("username") name
# which HTTP form field to read a credential from - the argument is a
# field name, never a credential value, but the pre-existing call-site
# heuristic (_check_method_invocation) treated the method name
# "passwordParameter" as credential-shaped and its literal argument as
# a reportable value, producing a real false positive on real code.
def test_detect_in_java_does_not_flag_spring_security_password_parameter(
    tmp_path: Path,
) -> None:
    java_file = tmp_path / "WebSecurityConfig.java"
    java_file.write_text(
        "public class WebSecurityConfig {\n"
        "    void configure(HttpSecurity http) {\n"
        "        http.formLogin(login -> login\n"
        '            .usernameParameter("username")\n'
        '            .passwordParameter("password"));\n'
        "    }\n"
        "}\n"
    )

    result = parse_file(java_file)

    assert detect_in_java(result) == ()


def test_detect_in_java_still_flags_a_real_setter_with_a_weak_literal_password(
    tmp_path: Path,
) -> None:
    """The fix above must not become a blanket "credential name matches
    its own argument" exclusion - a real setter call hardcoding a weak
    literal password is exactly the vulnerability this rule exists to
    catch, and its last word ("password") is not in the reference-suffix
    exclusion list, unlike "...Parameter"."""
    java_file = tmp_path / "Config.java"
    java_file.write_text(
        "public class Config {\n"
        "    void configure() {\n"
        '        auth.setPassword("hunter2");\n'
        "    }\n"
        "}\n"
    )

    result = parse_file(java_file)

    assert {f.identifier for f in detect_in_java(result)} == {"setPassword"}


# Found scanning xs2a-adapter's real StringUtils.java
# (.qa-repos/xs2a-adapter-20261010): "token" is a real credential
# keyword, but also the root of an unrelated, extremely common
# software term - splitting a string into pieces. The pre-existing
# call-site heuristic (_check_method_invocation) treated the method
# name "tokenizeToStringArray" as credential-shaped purely because
# "token" is a substring of "tokenize", producing a real false
# positive on a locale-parsing utility with nothing to do with
# credentials.
def test_detect_in_java_does_not_flag_a_tokenize_method_name(tmp_path: Path) -> None:
    java_file = tmp_path / "StringUtils.java"
    java_file.write_text(
        "public class StringUtils {\n"
        "    static String[] tokenizeToStringArray(String s, String delimiters) {\n"
        '        return s.split("_ ");\n'
        "    }\n"
        "    static String[] tokenizeLocaleSource(String localeSource) {\n"
        '        return tokenizeToStringArray(localeSource, "_ ");\n'
        "    }\n"
        "}\n"
    )

    result = parse_file(java_file)

    assert detect_in_java(result) == ()


def test_detect_in_java_still_flags_a_real_auth_token_method(tmp_path: Path) -> None:
    """The fix above must not become a blanket "token" exclusion - a real
    call hardcoding an auth token is exactly the vulnerability this rule
    exists to catch, and "AuthToken" shares no "tokeniz" substring with
    the excluded false-positive shape."""
    java_file = tmp_path / "Config.java"
    java_file.write_text(
        "public class Config {\n"
        "    void configure() {\n"
        '        client.setAuthToken("hunter2-token-value");\n'
        "    }\n"
        "}\n"
    )

    result = parse_file(java_file)

    assert {f.identifier for f in detect_in_java(result)} == {"setAuthToken"}


def test_detect_in_java_pins_the_known_miss_on_a_parameter_suffixed_setter(
    tmp_path: Path,
) -> None:
    """Documents a known, accepted limitation rather than leaving it
    untested: ``_REFERENCE_SUFFIXES``'s exclusion is name-shape-only (it
    never inspects the argument), so a method whose name merely *ends*
    in "...Parameter" is excluded unconditionally - even one that, unlike
    Spring Security's real ``passwordParameter(String)``, hardcodes a
    genuine secret as its argument rather than naming a form field. This
    is not a new blind spot this fix introduces: every other word
    already in ``_REFERENCE_SUFFIXES`` ("name"/"id"/"path"/... ) has the
    identical property today. Pinned here so a future change to this
    exclusion changes this test deliberately, not by accident, and so
    the limitation stated in IMPLEMENTATION_LOG.md's 2026-10-10 entry has
    a regression test backing it."""
    java_file = tmp_path / "Config.java"
    java_file.write_text(
        "public class Config {\n"
        "    void configure() {\n"
        '        auth.setPasswordParameter("hunter2");\n'
        "    }\n"
        "}\n"
    )

    result = parse_file(java_file)

    assert detect_in_java(result) == ()


def test_detect_in_java_does_not_flag_spring_security_password_parameter_tree_sitter(
    tmp_path: Path,
) -> None:
    """The same exclusion must hold on the Tree-sitter fallback path."""
    java_file = tmp_path / "WebSecurityConfig.java"
    java_file.write_text(
        "public class WebSecurityConfig {\n"
        "    int helper(int level) {\n"
        "        return switch (level) {\n"
        "            case 1 -> 1;\n"
        "            default -> 0;\n"
        "        };\n"
        "    }\n"
        "    void configure(HttpSecurity http) {\n"
        "        http.formLogin(login -> login\n"
        '            .usernameParameter("username")\n'
        '            .passwordParameter("password"));\n'
        "    }\n"
        "}\n"
    )

    result = parse_file(java_file)
    assert result.tree_sitter is not None

    assert detect_in_java(result) == ()


# The five tests below close a real coverage gap found by direct
# inspection, not assumed from the percentage alone: _check_method_invocation,
# _check_class_creator, and _check_annotation's javalang-path behaviors
# (System.setProperty, Map.put, a credential-named constructor call, and
# a Spring @Value default) were each already tested on the javalang
# path, but none of their Tree-sitter mirrors
# (_check_tree_sitter_method_invocation/_check_tree_sitter_object_creation/
# _check_tree_sitter_annotation) had a single test exercising them -
# test_java_rule_fallback_coverage.py only asserts the function exists,
# not that any of its branches ever run.


def test_detect_in_java_finds_secret_passed_to_map_put_tree_sitter_fallback(
    tmp_path: Path,
) -> None:
    java_file = tmp_path / "MapPutSecret.java"
    java_file.write_text(
        "import java.util.Map;\n"
        "public record MapPutSecret(String username) {\n"
        "    public MapPutSecret { username = username.trim(); }\n"
        "    void configure(Map<String, String> values) {\n"
        '        values.put("password", "hunter2");\n'
        "    }\n"
        "}\n"
    )

    result = parse_file(java_file)
    assert result.tree_sitter is not None

    findings = detect_in_java(result)
    assert [(finding.identifier, finding.line) for finding in findings] == [("password", 5)]


def test_detect_in_java_finds_secret_passed_to_system_set_property_tree_sitter_fallback(
    tmp_path: Path,
) -> None:
    java_file = tmp_path / "SystemPropertySecret.java"
    java_file.write_text(
        "public record SystemPropertySecret(String username) {\n"
        "    public SystemPropertySecret { username = username.trim(); }\n"
        "    void configure() {\n"
        '        System.setProperty("db.password", "hunter2");\n'
        "    }\n"
        "}\n"
    )

    result = parse_file(java_file)
    assert result.tree_sitter is not None

    findings = detect_in_java(result)
    assert [(finding.identifier, finding.line) for finding in findings] == [("db.password", 4)]


def test_detect_in_java_finds_spring_value_default_secret_tree_sitter_fallback(
    tmp_path: Path,
) -> None:
    java_file = tmp_path / "SpringValueSecret.java"
    java_file.write_text(
        "public class SpringValueSecret {\n"
        '    @org.springframework.beans.factory.annotation.Value("${db.password:hunter2}")\n'
        "    String password;\n"
        "    int helper(int level) {\n"
        "        return switch (level) {\n"
        "            case 1 -> 1;\n"
        "            default -> 0;\n"
        "        };\n"
        "    }\n"
        "}\n"
    )

    result = parse_file(java_file)
    assert result.tree_sitter is not None

    findings = detect_in_java(result)
    assert [(finding.identifier, finding.line) for finding in findings] == [("db.password", 2)]


def test_detect_in_java_finds_secret_passed_to_credential_constructor_tree_sitter_fallback(
    tmp_path: Path,
) -> None:
    java_file = tmp_path / "ConstructorSecret.java"
    java_file.write_text(
        "public record ConstructorSecret(String username) {\n"
        "    public ConstructorSecret { username = username.trim(); }\n"
        "    void configure() {\n"
        '        new PasswordAuthentication("admin", "hunter2".toCharArray());\n'
        "    }\n"
        "}\n"
    )

    result = parse_file(java_file)
    assert result.tree_sitter is not None

    findings = detect_in_java(result)
    assert [(finding.identifier, finding.line) for finding in findings] == [
        ("PasswordAuthentication", 4)
    ]
    assert findings[0].redacted_value == "h*****2"


def test_detect_in_java_finds_secret_in_char_array_initializer_tree_sitter_fallback(
    tmp_path: Path,
) -> None:
    """Mirrors test_detect_in_java_finds_secret_in_char_array_initializer
    on the Tree-sitter path - _tree_sitter_char_array_literal_value and
    _tree_sitter_character_literal_value had no test reaching them at
    all before this one."""
    java_file = tmp_path / "CharArraySecret.java"
    java_file.write_text(
        "public record CharArraySecret(String username) {\n"
        "    public CharArraySecret { username = username.trim(); }\n"
        "    static char[] password = {'h','u','n','t','e','r','2'};\n"
        "}\n"
    )

    result = parse_file(java_file)
    assert result.tree_sitter is not None

    findings = detect_in_java(result)
    assert [(finding.identifier, finding.line) for finding in findings] == [("password", 3)]
    assert findings[0].redacted_value == "h*****2"
