
import re

RULES = {
    "urgency": [
        r"\b(?:act|respond|pay|verify)\s+immediately\b",
        r"\bwithin\s+\d+\s+hours?\b",
        r"\b(?:bijli|electricity)\s+connection\s+cut\s+ho\s+jayega\b.{0,80}\b(?:bill|payment)\b.{0,60}\b(?:link|click)\b",
        r"\byour account.{0,30}(?:blocked|suspended|closed)\b",
        r"\b(?:final warning|last chance|urgent action required)\b",
        r"\baccount access\b.{0,50}\b(?:confirmation|confirm|verification|verify)\b.{0,30}\b(?:link|url)\b",
        r"\b(?:bank\s+)?kyc.{0,40}(?:expired|expiry).{0,60}(?:freeze|frozen|blocked|suspended)\b",
        r"\byour bank account.{0,40}(?:suspended|blocked|frozen).{0,60}(?:click|link|restore|reactivate)\b",
        r"आपके खिलाफ.{0,40}(?:केस|मामला|कार्रवाई).{0,50}(?:पैसे|भुगतान|जमा)",
        r"(?:बिजली|बिल).{0,50}(?:कनेक्शन|मीटर).{0,50}(?:काट|बंद|निष्क्रिय).{0,50}(?:भुगतान|जमा)",
        r"\b(?:aapka|aapki)\s+(?:bank\s+)?account.{0,40}\b(?:block|band).{0,50}\b(?:kyc|otp|verify)\b",
        r"\bkyc\s+(?:expire|expired).{0,50}\b(?:link|click|activate|account)\b",
        r"\b(?:your\s+)?bank\s+kyc.{0,50}\b(?:expired|expire).{0,100}\b(?:click|link).{0,80}\b(?:prevent|avoid|stop).{0,50}\b(?:suspension|blocked|freeze)\b",
                # Frozen account threat combined with banking detail verification
        r"\byour\s+account.{0,40}\bfrozen\b.{0,40}\bverify\s+your\s+banking\s+details\b",

    ],

    "financial_pressure": [
        r"\bpay\s+(?:now|immediately|a\s+processing\s+fee)\b",
        r"\bprocessing fee.{0,40}(?:claim|receive|release|prize)\b",
        r"\btransfer\s+(?:money|funds|₹?\s*\d+)\b",
        r"\bsend\s+(?:₹|rs\.?\s*)?\d+\s+(?:to|for)\b",
        r"\bpayment required.{0,40}(?:release|claim|refund)\b",
        r"\bupi.{0,30}(?:transfer|send|pay|collect)\b",
        r"\b(?:double|triple)\s+your\s+money\b",
        r"\bpay\s+(?:₹|rs\.?\s*)?\d+.{0,50}\b(?:receive|get|claim)\b.{0,30}\b(?:upi\s+)?refund\b",
        r"\b(?:parcel|package|delivery).{0,40}(?:on hold|held|stuck).{0,60}(?:pay|fee|charge|release)\b",
        r"\bpay\b.{0,40}\b(?:verification|processing|release)\s+(?:charge|fee)\b.{0,50}\b(?:receive|get|claim)\b.{0,30}\brefund\b",
        r"\bpay.{0,50}\b(?:joining|security|service|customs|delivery)\s+(?:fee|charge|deposit)\b",
        r"\b(?:verification|service|delivery|customs)\s+(?:fee|charge).{0,60}\b(?:unlock|release|receive|get|claim|reschedule)\b",
        r"\bpay.{0,50}\b(?:unlock|release|activate).{0,50}\b(?:account|refund|parcel|cashback)\b",
        r"\b(?:invest|investment).{0,50}\b(?:receive|get|earn|guaranteed)\b",
        r"\btransfer.{0,50}\b(?:investment|pending amount|personal upi)\b",
        r"\bpay.{0,40}\b₹?\s*\d+.{0,50}\b(?:cashback|refund|parcel|delivery)\b",
        r"\b(?:upi id|personal upi).{0,50}\b(?:transfer|send|pay|amount)\b",
        r"\brefund.{0,50}\b(?:verification charge|processing fee|release fee|pay a fee|payment required)\b",
        r"\b(?:refund|cashback).{0,50}\b(?: पाने|lene|receive|get|release)\b",
        r"\b(?:paise|paisa|refund).{0,50}\b(?:lene| पाने).{0,50}\b(?:charge|fee|pay|jama)\b",
        r"\b(?:job|naukri).{0,50}\b(?:security fee|deposit|joining deposit)\b",
        r"पार्सल.{0,50}(?:जारी|प्राप्त).{0,50}(?:शुल्क|फीस|जमा)",
        r"(?:नौकरी|जॉब).{0,50}(?:सुरक्षा फीस|फीस|जमा).{0,50}(?:करें|जमा)",
        r"(?:मीटर|कनेक्शन).{0,50}(?:बंद|निष्क्रिय).{0,50}(?:भुगतान|जमा)",
        r"\bpay.{0,60}\b(?:verification|service)\s+(?:charge|fee).{0,80}\b(?:prevent|avoid).{0,40}\b(?:meter|connection).{0,30}\b(?:disabled|disconnected|cut)\b",

        r"(?:बिजली|विद्युत).{0,60}(?:काटने|कटने|बंद).{0,60}(?:भुगतान|जमा|पैसे)",
        r"(?:केस|मामला).{0,60}(?:बंद|निपटाने).{0,60}(?:पैसे|भुगतान|जमा)",
        r"(?:KYC|kyc).{0,50}(?:failed|fail|expired|expire).{0,60}(?:pay|fee|charge|unlock)",
        r"(?:delivery failed|parcel|courier).{0,60}(?:pay|fee|charge).{0,60}(?:reschedule|release|receive)",
        r"pay.{0,60}(?:customs fee|delivery charge).{0,60}(?:parcel|package|receive)",
        r"send money.{0,60}(?:UPI ID|cashback|reward)",
        r"transfer.{0,60}(?:personal UPI|pending amount|electricity department)",
        r"(?:जमा करें|भुगतान करें).{0,50}(?:डिलीवरी शुल्क|सिक्योरिटी फीस|शुल्क)",
        r"(?:रिफंड|कैशबैक).{0,50}(?:पिन|OTP|शुल्क|फीस)",
        r"(?:पिन|OTP).{0,50}(?:पाने|प्राप्त करने).{0,40}(?:पैसे|रिफंड)",
        r"(?:रोज़ाना|प्रतिदिन).{0,40}(?:कमाएं|आय|रिटर्न).{0,50}(?:जमा|निवेश|पैसे)",
        r"(?:guaranteed|guarantee).{0,50}(?:daily|monthly).{0,40}(?:income|returns|profit)",
        r"(?:invest|investment).{0,60}(?:guaranteed|daily income|monthly returns)",
        r"(?:pay|deposit|transfer).{0,50}(?:joining deposit|security fee).{0,50}(?:job|remote job|selected)",
        r"(?:selected|selection).{0,50}(?:remote job|job).{0,50}(?:deposit|fee|OTP)",
        r"(?:lottery|reward|prize).{0,60}(?:bank details|share|collect|approved)",
        r"(?:बैंक खाता|खाता).{0,50}(?:बंद|ब्लॉक).{0,50}(?:OTP|पिन|भेजें|बताएं)",
        r"(?:बैंक मैनेजर|बैंक अधिकारी).{0,60}(?:पिन|OTP|बताओ|भेजें)",
                # Hindi prize processing fee
        r"इनाम.{0,50}(?:राशि|पैसे).{0,40}(?:प्रोसेसिंग फीस|प्रोसेसिंग शुल्क|फीस|शुल्क).{0,30}(?:दें|जमा करें)",

        # Job/training fee tied to guaranteed placement
        r"\bpay\s+(?:the\s+)?training\s+fee.{0,40}\b(?:guarantee|secure)\s+(?:your\s+)?placement\b",

        # Hinglish parcel held and release fee demanded
        r"\b(?:aapka|aapki)\s+parcel.{0,40}\brok\s+diya\s+gaya\b.{0,50}\brelease.{0,30}\bfee\s+pay\b",

    ],

    "credential_request": [
        r"\b(?:share|send|provide|tell me)\s+(?:your\s+)?(?:otp|password|pin)\b",
        r"\b(?:enter|submit)\s+(?:your\s+)?(?:otp|password|pin)\b",
        r"\b(?:send|share)\s+(?:the\s+)?otp\b",
        r"(?:otp|ओटीपी).{0,35}(?:भेजें|बताएं|बताओ|शेयर करें|साझा करें)",
        r"\bclick.{0,40}(?:verify|confirm|restore).{0,30}(?:account|password)\b",
        r"\bverify\s+(?:your\s+)?card\s+details\b",
        r"\bverify\s+(?:your\s+)?account\s+immediately\b",
        r"\b(?:enter|provide|share|submit).{0,35}\b(?:upi\s+)?pin\b.{0,50}\b(?:receive|get|collect)\s+(?:money|payment|funds)\b",
        r"\b(?:enter|provide|share|submit)\s+(?:your\s+)?upi\s+pin\b.{0,50}\b(?:receive|get|collect)\b",
        r"\bshare.{0,30}\b(?:your\s+)?bank\s+(?:otp|details|pin)\b",
        r"\b(?:bank|salary|account).{0,40}\botp\b.{0,50}\b(?:share|send|provide|setup|setup)\b",
        r"\b(?:pin|otp).{0,40}\b(?:batao|bataye|bhejo|bheje|share\s+karo)\b",
        r"\b(?:pin|otp)\s+(?:batao|bataye|bhejo|bheje)\b",
        r"यूपीआई\s*पिन.{0,50}(?:डालें|बताएं|भेजें)",
        r"पैसे पाने के लिए.{0,40}(?:पिन|ओटीपी).{0,30}(?:डालें|बताएं|भेजें)",
        r"पैसे पाने के लिए.{0,40}(?:UPI\s*)?(?:PIN|OTP).{0,30}(?:डालें|बताएं|भेजें)",
        r"(?:refund|cashback).{0,60}(?:UPI\s*)?(?:PIN|OTP).{0,40}(?:enter|share|provide| डालें)",
        r"(?:UPI\s*)?(?:PIN|OTP).{0,40}(?:batao|bataye|bhejo| डालें|बताएं|भेजें)",
        r"(?:account|salary|bank).{0,50}(?:OTP|PIN).{0,50}(?:share|send|batao|setup)",
        r"OTP.{0,40}(?:salary|job|account).{0,40}(?:share|send|setup)",
                # UPI PIN requested to receive payment (Roman Hindi)
        r"\bpayment\s+receive\s+karne\s+ke\s+liye.{0,30}\bupi\s+pin\s+dalna\s+hoga\b",
    ],

    "too_good_to_be_true": [
        r"\byou have won\b",
        r"\bguaranteed\s+(?:income|returns?|profit)\b",
        r"\bclaim your prize\b",
        r"\b(?:double|triple)\s+your\s+money\b",
        r"\bfree prize.{0,30}(?:claim|pay|fee)\b",
        r"\bguaranteed.{0,40}\b(?:daily|monthly)\s+(?:income|returns?|profit)\b",
        r"\b(?:lottery|reward|prize).{0,50}\b(?:approved|selected|won|claim)\b",
        r"\bearn\s+₹?\s*\d+.{0,30}\b(?:daily|per\s+day).{0,50}\b(?:deposit|fee|pay)\b",
    ],

    "job_fee": [
        r"\bpay.{0,30}(?:registration fee|job fee|recruitment fee)\b",
        r"\bregistration fee.{0,30}(?:required|pay|transfer)\b",
        r"\bjob.{0,30}(?:fee|deposit).{0,30}(?:pay|required|transfer)\b",
        r"\b(?:joining|security)\s+(?:fee|deposit).{0,40}\b(?:job|work|employment|selected)\b",
        r"\bjob.{0,50}\b(?:joining deposit|security fee|registration fee)\b",
        r"नौकरी पक्की.{0,50}(?:सुरक्षा फीस|फीस|जमा)",
    ],

    "impersonation": [
        r"\b(?:i am|this is)\s+(?:your\s+)?(?:bank|bank manager|support agent|customer support)\b.{0,80}(?:otp|password|pin|transfer)\b",
        r"\b(?:main|mai)\s+(?:aapka\s+)?bank\s+manager\s+bol\s+raha\s+hoon\b",
        r"\b(?:bank manager|bank official|electricity department).{0,60}\b(?:otp|pin|transfer|personal upi)\b",
    ],
}

# Explicit negation shortly before an indicator can invalidate that match.
NEGATION = re.compile(
    r"\b(?:no|not|never|without|don't|do not|doesn't|does not|"
    r"won't|will not|isn't|is not|beware of)\b",
    re.IGNORECASE,
)


def _is_negated(text: str, start: int) -> bool:
    # Negation must not carry across sentence or clause boundaries.
    boundaries = [text.rfind(mark, 0, start) for mark in ".!?;"]
    boundaries.append(text.rfind("\n", 0, start))
    clause_start = max(boundaries)
    context = text[clause_start + 1:start]

    return bool(NEGATION.search(context))


def analyze_text(text: str) -> dict:
    findings = []

    for category, patterns in RULES.items():
        category_match = None

        for pattern in patterns:
            match = re.search(pattern, text, re.IGNORECASE)

            if match and not _is_negated(text, match.start()):
                category_match = match
                break

        if category_match:
            findings.append({
                "category": category,
                "indicator": category_match.group(0),
                "explanation": category.replace("_", " ").title(),
            })

    score = min(len(findings) * 20, 100)

    if score >= 60:
        level = "high"
    elif score >= 20:
        level = "suspicious"
    else:
        level = "low"

    return {
        "risk_score": score,
        "risk_level": level,
        "findings": findings,
        "disclaimer": (
            "This is an indicator-based assessment, not proof of fraud. "
            "Legitimate messages may trigger indicators, and scams may evade detection."
        ),
    }
