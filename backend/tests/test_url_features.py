from backend.app.services.url_features import analyze_url


def test_ip_address_url_is_flagged():
    result = analyze_url("http://192.168.1.10/login")
    assert result["valid"] is True
    assert any("IP address" in finding for finding in result["findings"])


def test_plain_https_url_is_not_declared_safe():
    result = analyze_url("https://example.com")
    assert result["valid"] is True
    assert "disclaimer" in result
    assert result["risk_level"] == "low"


def test_invalid_url_is_rejected():
    result = analyze_url("http://")
    assert result["valid"] is False


def test_http_url_gets_indicator():
    result = analyze_url("http://example.com")
    assert any("HTTPS" in finding for finding in result["findings"])


def test_embedded_credentials_are_flagged():
    result = analyze_url("https://user:password@example.com")
    assert result["valid"] is True
    assert any("embedded credentials" in finding for finding in result["findings"])


def test_punycode_hostname_is_flagged():
    result = analyze_url("https://xn--e1afmkfd.example")
    assert result["valid"] is True
    assert any("punycode" in finding.lower() for finding in result["findings"])


def test_excessive_subdomains_are_flagged():
    result = analyze_url("https://a.b.c.d.e.example.com")
    assert result["valid"] is True
    assert any("subdomains" in finding.lower() for finding in result["findings"])


def test_suspicious_keyword_in_path_is_not_hostname_finding():
    result = analyze_url("https://example.com/login")
    assert result["valid"] is True
    assert not any("Suspicious hostname keywords" in finding for finding in result["findings"])


def test_hostname_starting_with_hyphen_is_rejected():
    result = analyze_url("https://-example.com")
    assert result["valid"] is False


def test_hostname_with_consecutive_dots_is_rejected():
    result = analyze_url("https://example..com")
    assert result["valid"] is False


def test_out_of_range_port_is_rejected():
    result = analyze_url("https://example.com:99999")
    assert result["valid"] is False


def test_brand_name_in_deceptive_subdomain_is_flagged():
    result = analyze_url("https://paypal.login.example.com")
    assert result["valid"] is True
    assert any("brand impersonation" in finding.lower() for finding in result["findings"])


def test_brand_name_with_security_terms_is_flagged():
    result = analyze_url("https://sbi-verify-account.example.com")
    assert result["valid"] is True
    assert any("brand impersonation" in finding.lower() for finding in result["findings"])


def test_legitimate_brand_domain_is_not_flagged_as_impersonation():
    result = analyze_url("https://www.sbi.co.in")
    assert result["valid"] is True
    assert not any("brand impersonation" in finding.lower() for finding in result["findings"])


def test_brand_name_in_url_path_is_not_brand_impersonation():
    result = analyze_url("https://example.com/paypal/login")
    assert result["valid"] is True
    assert not any("brand impersonation" in finding.lower() for finding in result["findings"])


def test_paypal_lookalike_domain_is_flagged():
    result = analyze_url("https://paypa1.com")
    assert result["valid"] is True
    assert any("lookalike domain" in finding.lower() for finding in result["findings"])


def test_google_lookalike_domain_is_flagged():
    result = analyze_url("https://g00gle.com")
    assert result["valid"] is True
    assert any("lookalike domain" in finding.lower() for finding in result["findings"])


def test_amazon_lookalike_domain_is_flagged():
    result = analyze_url("https://arnazon.com")
    assert result["valid"] is True
    assert any("lookalike domain" in finding.lower() for finding in result["findings"])


def test_unrelated_domain_is_not_flagged_as_lookalike():
    result = analyze_url("https://example.com")
    assert result["valid"] is True
    assert not any("lookalike domain" in finding.lower() for finding in result["findings"])


def test_official_brand_domains_are_not_lookalikes():
    for url in (
        "https://paypal.com",
        "https://google.com",
        "https://amazon.com",
        "https://sbi.co.in",
    ):
        result = analyze_url(url)
        assert result["valid"] is True
        assert not any(
            "lookalike domain" in finding.lower()
            for finding in result["findings"]
        )


def test_unrelated_business_domain_is_not_lookalike():
    result = analyze_url("https://mybusiness.com")
    assert result["valid"] is True
    assert not any(
        "lookalike domain" in finding.lower()
        for finding in result["findings"]
    )


def test_lookalike_detection_uses_registered_domain_label():
    result = analyze_url("https://paypa1.com/login")
    assert result["valid"] is True
    assert any(
        "lookalike domain" in finding.lower()
        for finding in result["findings"]
    )


def test_external_redirect_parameter_is_flagged():
    result = analyze_url(
        "https://example.com/login?redirect=https://evil.example"
    )
    assert result["valid"] is True
    assert any(
        "external redirect" in finding.lower()
        for finding in result["findings"]
    )


def test_internal_redirect_path_is_not_flagged():
    result = analyze_url(
        "https://example.com/login?next=/dashboard"
    )
    assert result["valid"] is True
    assert not any(
        "external redirect" in finding.lower()
        for finding in result["findings"]
    )


def test_redirect_parameter_without_value_is_not_flagged():
    result = analyze_url("https://example.com/login?redirect=")
    assert result["valid"] is True
    assert not any(
        "external redirect" in finding.lower()
        for finding in result["findings"]
    )


def test_normal_url_without_redirect_is_not_flagged():
    result = analyze_url("https://example.com/products")
    assert result["valid"] is True
    assert not any(
        "external redirect" in finding.lower()
        for finding in result["findings"]
    )


def test_protocol_relative_external_redirect_is_flagged():
    result = analyze_url(
        "https://example.com/login?next=//evil.example"
    )
    assert result["valid"] is True
    assert any(
        "external redirect" in finding.lower()
        for finding in result["findings"]
    )


def test_same_hostname_redirect_is_not_flagged():
    result = analyze_url(
        "https://example.com/login?next=https://example.com/dashboard"
    )
    assert result["valid"] is True
    assert not any(
        "external redirect" in finding.lower()
        for finding in result["findings"]
    )


def test_bitly_shortener_is_flagged():
    result = analyze_url("https://bit.ly/abc123")
    assert result["valid"] is True
    assert any("url shortener" in finding.lower() for finding in result["findings"])


def test_tinyurl_shortener_is_flagged():
    result = analyze_url("https://tinyurl.com/abc123")
    assert result["valid"] is True
    assert any("url shortener" in finding.lower() for finding in result["findings"])


def test_t_co_shortener_is_flagged():
    result = analyze_url("https://t.co/abc123")
    assert result["valid"] is True
    assert any("url shortener" in finding.lower() for finding in result["findings"])


def test_normal_domain_is_not_flagged_as_shortener():
    result = analyze_url("https://example.com")
    assert result["valid"] is True
    assert not any("url shortener" in finding.lower() for finding in result["findings"])


def test_shortener_name_in_subdomain_is_not_flagged():
    result = analyze_url("https://bit.ly.example.com")
    assert result["valid"] is True
    assert not any("url shortener" in finding.lower() for finding in result["findings"])


def test_normal_percent_encoded_query_is_not_flagged():
    result = analyze_url("https://example.com/search?q=hello%20world")
    assert result["valid"] is True
    assert not any("encoding" in finding.lower() for finding in result["findings"])


def test_percent_encoded_hostname_is_rejected():
    result = analyze_url("https://exa%6Dple.com")
    assert result["valid"] is False


def test_encoded_path_is_not_automatically_flagged():
    result = analyze_url("https://example.com/%2Faccount")
    assert result["valid"] is True


def test_encoded_query_separator_is_not_automatically_flagged():
    result = analyze_url("https://example.com/search?q=hello%26admin%3Dtrue")
    assert result["valid"] is True


def test_sensitive_password_parameter_is_flagged():
    result = analyze_url("https://example.com/login?password=secret123")
    assert result["valid"] is True
    assert any(
        "sensitive parameter" in finding.lower()
        for finding in result["findings"]
    )


def test_sensitive_upi_pin_parameter_is_flagged():
    result = analyze_url("https://example.com/pay?upi_pin=123456")
    assert result["valid"] is True
    assert any(
        "sensitive parameter" in finding.lower()
        for finding in result["findings"]
    )


def test_normal_query_parameters_are_not_flagged():
    result = analyze_url("https://example.com/search?q=python&page=2")
    assert result["valid"] is True
    assert not any(
        "sensitive parameter" in finding.lower()
        for finding in result["findings"]
    )


def test_sensitive_parameter_value_is_not_exposed_in_findings():
    secret = "my_private_password_987"
    result = analyze_url(
        f"https://example.com/login?password={secret}"
    )
    assert result["valid"] is True
    assert all(secret not in finding for finding in result["findings"])


def test_multiple_suspicious_terms_in_path_are_flagged():
    result = analyze_url("https://example.com/account/verify")
    assert result["valid"] is True
    assert any(
        "suspicious path" in finding.lower()
        for finding in result["findings"]
    )


def test_secure_login_path_is_flagged():
    result = analyze_url("https://example.com/secure-login")
    assert result["valid"] is True
    assert any(
        "suspicious path" in finding.lower()
        for finding in result["findings"]
    )


def test_single_login_path_is_not_flagged_as_suspicious_path():
    result = analyze_url("https://example.com/login")
    assert result["valid"] is True
    assert not any(
        "suspicious path" in finding.lower()
        for finding in result["findings"]
    )


def test_normal_account_settings_path_is_not_flagged():
    result = analyze_url("https://example.com/account/settings")
    assert result["valid"] is True
    assert not any(
        "suspicious path" in finding.lower()
        for finding in result["findings"]
    )
