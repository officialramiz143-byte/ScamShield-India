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
