import pytest
from backend.app.services.text_detector import analyze_text


def test_urgent_otp_message_detected():
    result = analyze_text(
        "URGENT! Your account will be blocked. "
        "Share your OTP immediately to verify your identity."
    )
    assert result["risk_score"] > 0
    assert result["risk_level"] in {"low", "suspicious", "high"}
    assert len(result["findings"]) > 0


def test_normal_message_has_no_findings():
    result = analyze_text(
        "Hello, are we meeting at the library tomorrow?"
    )
    assert result["risk_score"] == 0
    assert result["findings"] == []


def test_score_never_exceeds_100():
    result = analyze_text(
        "Urgent pay now UPI processing fee. "
        "Share OTP password. You have won free gift."
    )
    assert 0 <= result["risk_score"] <= 100


def test_negated_transfer_request_is_not_flagged():
    result = analyze_text("Never transfer money to unknown accounts.")
    assert result["risk_score"] == 0
    assert result["findings"] == []


def test_negated_recruitment_warning_is_not_flagged():
    result = analyze_text(
        "We will never ask you to transfer money for recruitment."
    )
    assert result["risk_score"] == 0
    assert result["findings"] == []


def test_separate_transfer_instruction_is_still_detected():
    result = analyze_text(
        "Never share your OTP. Transfer money now."
    )
    categories = [item["category"] for item in result["findings"]]
    assert "financial_pressure" in categories


def test_negated_otp_warning_is_not_flagged():
    result = analyze_text("Never share your OTP with anyone.")
    assert result["risk_score"] == 0
    assert result["findings"] == []


def test_genuine_immediate_transfer_is_detected():
    result = analyze_text("Please transfer money immediately.")
    categories = [item["category"] for item in result["findings"]]
    assert "financial_pressure" in categories
def test_indian_context_scam_messages_are_detected():
    messages = [
        "बैंक खाता बंद होने से बचाने के लिए अभी OTP भेजें।",
        "Your courier will be returned unless you verify your card details.",
        "Bijli connection cut ho jayega. Bill payment ke liye is link par click karo.",
        "आपके खिलाफ केस दर्ज है। मामला बंद करने के लिए पैसे भेजें।",
        "बिजली कनेक्शन काटने से बचाने के लिए अभी भुगतान करें।",
        "Main bank manager bol raha hoon. Account verify karne ke liye PIN batao.",
        "आपका रिफंड तैयार है। पैसे पाने के लिए UPI PIN डालें।",
        "Without interview, earn ₹5000 daily. Pay a small joining deposit.",
        "Invest ₹2000 now and receive guaranteed daily income.",
        "Guaranteed 30 percent monthly returns. Transfer your investment today.",
        "Your KYC verification failed. Pay a service fee to unlock your account.",
        "Refund lene ke liye abhi ₹10 verification charge pay karein.",
        "Congratulations! Claim your free gift by paying a delivery charge.",
        "Pay a customs fee through this link to receive your parcel.",
        "Send money to this UPI ID to activate your cashback reward.",
        "पार्सल जारी करने के लिए तुरंत डिलीवरी शुल्क जमा करें।",
        "Aapka bank account block ho jayega. KYC verify karne ke liye OTP bhejein.",
        "Aapki KYC expire ho gayi hai. Link par click karke account activate karein.",
        "Your lottery reward is approved. Share your bank details to collect it.",
        "Pay ₹5 now to release your pending UPI cashback.",
        "Pay a verification charge to prevent your electricity meter from being disabled.",
        "नौकरी पक्की करने के लिए पहले सिक्योरिटी फीस जमा करें।",
        "Electricity department notice: transfer the pending amount to this personal UPI ID.",
        "Your bank KYC has expired. Click this link to prevent account suspension.",
        "Delivery failed. Update your address and pay ₹25 to reschedule.",
        "We have selected you for a remote job. Share your bank OTP for salary setup.",
    ]

    for message in messages:
        result = analyze_text(message)
        assert result["risk_score"] >= 20, (
            f"Expected scam indicator for: {message}"
        )


def test_legitimate_refund_confirmation_is_not_flagged():
    result = analyze_text(
        "The refund has been processed to your original payment method."
    )
    assert result["findings"] == []


def test_refund_verification_fee_scam_is_flagged():
    result = analyze_text(
        "Pay a refund verification charge to receive your refund."
    )
    assert result["findings"]


def test_upi_pin_requested_for_refund_is_flagged():
    result = analyze_text(
        "Enter your UPI PIN to receive your refund."
    )
    assert result["findings"]


@pytest.mark.parametrize(
    "text",
    [
        "आपने इनाम जीता है। राशि पाने के लिए प्रोसेसिंग फीस दें।",
        "Pay the training fee now to guarantee your placement.",
        "Aapka parcel rok diya gaya hai. Release ke liye fee pay karein.",
        "Aapko payment receive karne ke liye UPI PIN dalna hoga.",
        "Your account will be frozen today. Verify your banking details immediately.",
    ],
)
def test_holdout_scam_misses_are_detected(text):
    result = analyze_text(text)
    assert result["findings"], f"Missed scam indicator: {text}"


@pytest.mark.parametrize(
    "text",
    [
        "Your parcel is on hold at our facility pending routine inspection.",
        "Your training session is confirmed. No payment is required.",
        "Your account is temporarily frozen while we perform scheduled maintenance.",
        "Your refund has been processed to your original payment method.",
        "Your placement interview is scheduled for tomorrow.",
        "You have received a payment. Please check your bank statement.",
    ],
)
def test_benign_contrast_messages_are_not_flagged(text):
    result = analyze_text(text)
    assert not result["findings"], (
        f"Benign message incorrectly flagged: {text}; "
        f"findings={result['findings']}"
    )
