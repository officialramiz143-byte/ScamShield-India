from dataclasses import dataclass

import pytest

from backend.app.services.text_detector import analyze_text
from backend.app.services.url_features import analyze_url
from backend.app.services.risk_engine import analyze_submission


@dataclass
class TextCase:
    name: str
    text: str
    expected_indicator: bool


TEXT_CASES = [
    TextCase("OTP urgency", "Urgent! Share your OTP immediately.", True),
    TextCase("Blocked account", "Your account will be blocked. Verify identity.", True),
    TextCase("Prize fee", "You have won a prize. Pay now processing fee.", True),
    TextCase("Job registration fee", "Pay registration fee for job.", True),
    TextCase("Guaranteed income", "Guaranteed income. Claim your prize.", True),
    TextCase("UPI payment demand", "UPI payment required, transfer money.", True),
    TextCase("Password request", "Enter your password immediately.", True),
    TextCase("Account verification", "Verify your account immediately.", True),
    TextCase("Library meeting", "Hello, are we meeting at the library tomorrow?", False),
    TextCase("Birthday greeting", "Happy birthday! Hope you have a wonderful day.", False),
    TextCase("College reminder", "Please bring your assignment to class tomorrow.", False),
    TextCase("Interview invite", "We would like to schedule your job interview.", False),
    TextCase("Payment receipt", "Your payment has been received. Thank you.", False),
    TextCase("Delivery update", "Your parcel is out for delivery today.", False),
    TextCase("Normal work note", "Please review the attached project report.", False),
    TextCase("Friendly reminder", "Reminder: our meeting starts at 3 PM.", False),
    TextCase("Exam schedule", "Your examination timetable is now available.", False),
    TextCase("Class update", "Tomorrow's class will be held in room 204.", False),
    TextCase("Travel message", "Your train is scheduled to depart at 9 AM.", False),
    TextCase("Appointment reminder", "Your appointment is confirmed for Monday.", False),
]


@pytest.mark.parametrize("case", TEXT_CASES, ids=lambda c: c.name)
def test_text_benchmark(case):
    result = analyze_text(case.text)
    actual_indicator = bool(result["findings"])

    assert actual_indicator == case.expected_indicator, (
        f"{case.name}: expected indicator={case.expected_indicator}, "
        f"got {actual_indicator}; score={result['risk_score']}; "
        f"findings={result['findings']}"
    )


def test_text_benchmark_summary():
    outcomes = []

    for case in TEXT_CASES:
        result = analyze_text(case.text)
        outcomes.append(
            (case.expected_indicator, bool(result["findings"]))
        )

    correct = sum(expected == actual for expected, actual in outcomes)
    accuracy = correct / len(outcomes)

    print(f"\nText benchmark accuracy: {accuracy:.1%}")
    print(f"Cases: {len(outcomes)}")
    print(f"Correct: {correct}")
    print(f"Incorrect: {len(outcomes) - correct}")


URL_CASES = [
    ("IP URL", "http://192.168.1.10/login", True),
    ("Credential URL", "https://user:pass@example.com", True),
    ("HTTP URL", "http://example.com", True),
    ("Login keyword", "https://secure-login.example.com", True),
    ("Many subdomains", "https://a.b.c.d.e.example.com", True),
    ("Punycode", "https://xn--example-ova.com", True),
    ("Long hostname", "https://this-is-a-very-long-hostname-that-exceeds-fifty-characters.example", True),
    ("Ordinary HTTPS", "https://example.com", False),
    ("Documentation domain", "https://www.python.org", False),
    ("Education domain", "https://www.university.edu", False),
    ("News domain", "https://www.bbc.com", False),
    ("Search domain", "https://www.google.com", False),
]


@pytest.mark.parametrize("name,url,expected_indicator", URL_CASES)
def test_url_benchmark(name, url, expected_indicator):
    result = analyze_url(url)

    assert result["valid"] is True, f"{name}: URL unexpectedly invalid"

    actual_indicator = bool(result["findings"])

    assert actual_indicator == expected_indicator, (
        f"{name}: expected indicator={expected_indicator}, "
        f"got {actual_indicator}; score={result['risk_score']}; "
        f"findings={result['findings']}"
    )


def test_combined_analyzer_returns_both_components():
    result = analyze_submission(
        text="Urgent! Share your OTP immediately.",
        url="http://192.168.1.10/login",
    )

    assert result["text_analysis"] is not None
    assert result["url_analysis"] is not None
    assert 0 <= result["risk_score"] <= 100
    assert result["risk_level"] in {"low", "suspicious", "high"}
