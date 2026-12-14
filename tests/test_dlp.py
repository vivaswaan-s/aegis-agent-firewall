from aegis.security import dlp


def test_luhn_and_verhoeff():
    assert dlp.luhn_ok("4111 1111 1111 1111")
    assert not dlp.luhn_ok("4111 1111 1111 1112")
    assert dlp.verhoeff_ok("234123412346")
    assert not dlp.verhoeff_ok("234123412345")


def test_redact_and_restore_roundtrip():
    text = "Mail priya@example.com, card 4111 1111 1111 1111, key AKIAIOSFODNN7EXAMPLE, mail priya@example.com again"
    vault = dlp.Vault()
    redacted, matches = dlp.redact(text, vault)
    assert "priya@example.com" not in redacted
    assert redacted.count("[EMAIL_1]") == 2  # same value -> same placeholder
    assert {m.type for m in matches} >= {"EMAIL", "CREDIT_CARD", "AWS_ACCESS_KEY"}
    assert dlp.restore(redacted, vault) == text


def test_invalid_numbers_are_not_flagged():
    assert not dlp.find("order 4111 1111 1111 1112 shipped", {"CREDIT_CARD"})
    assert not dlp.find("password = aaaaaaaaaa", {"GENERIC_SECRET"})  # low entropy


def test_secrets_detected():
    found = {m.type for m in dlp.find_secrets(
        "OPENAI_API_KEY=sk-proj-Q7vXk2LmN9pRt4WzY8bC3dF6hJ ghp_" + "a1B2" * 9 + " token: Xk9#pL2$wQ8!zR")}
    assert {"OPENAI_KEY", "GITHUB_TOKEN", "GENERIC_SECRET"} <= found
