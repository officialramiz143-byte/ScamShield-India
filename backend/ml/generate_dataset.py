import json
import random
import re
from pathlib import Path

DATASET_DIR = Path(__file__).parent / "datasets"
SEED = 20261204

# Synthetic examples for software development.
# Labels indicate the intended scenario, not verified real-world fraud.

EXAMPLES = [
    # Scam-like: banking and KYC
    (1, "Your bank KYC has expired. Click this link to prevent account suspension.", "banking_kyc", "en"),
    (1, "Your account will be frozen today. Verify your banking details immediately.", "banking_kyc", "en"),
    (1, "Bank KYC pending. Share your OTP now to restore account access.", "banking_kyc", "en"),
    (1, "Aapka bank account block ho jayega. KYC verify karne ke liye OTP bhejein.", "banking_kyc", "hinglish"),
    (1, "Aapki KYC expire ho gayi hai. Link par click karke account activate karein.", "banking_kyc", "hinglish"),
    (1, "Your bank account is suspended. Enter your PIN to reactivate it.", "banking_kyc", "en"),
    (1, "बैंक खाता बंद होने से बचाने के लिए अभी OTP भेजें।", "banking_kyc", "hi"),
    (1, "Your KYC verification failed. Pay a service fee to unlock your account.", "banking_kyc", "en"),

    # Scam-like: UPI and payment
    (1, "Enter your UPI PIN to receive the pending refund.", "upi_payment", "en"),
    (1, "Scan this QR code and enter your UPI PIN to get your prize.", "upi_payment", "en"),
    (1, "Aapko payment receive karne ke liye UPI PIN dalna hoga.", "upi_payment", "hinglish"),
    (1, "Refund lene ke liye abhi ₹10 verification charge pay karein.", "upi_payment", "hinglish"),
    (1, "Your UPI refund is pending. Share your OTP to receive ₹5000.", "upi_payment", "en"),
    (1, "आपका रिफंड तैयार है। पैसे पाने के लिए UPI PIN डालें।", "upi_payment", "hi"),
    (1, "Pay ₹5 now to release your pending UPI cashback.", "upi_payment", "en"),
    (1, "Send money to this UPI ID to activate your cashback reward.", "upi_payment", "en"),

    # Scam-like: jobs
    (1, "Congratulations, you are selected. Pay a registration fee to confirm your job.", "job_fraud", "en"),
    (1, "Work from home guaranteed income. Pay the joining fee today.", "job_fraud", "en"),
    (1, "Job confirm karne ke liye registration fee abhi transfer karo.", "job_fraud", "hinglish"),
    (1, "Without interview, earn ₹5000 daily. Pay a small joining deposit.", "job_fraud", "en"),
    (1, "नौकरी पक्की करने के लिए पहले सिक्योरिटी फीस जमा करें।", "job_fraud", "hi"),
    (1, "Your recruitment is approved. Send ₹999 to receive your offer letter.", "job_fraud", "en"),
    (1, "Pay the training fee now to guarantee your placement.", "job_fraud", "en"),
    (1, "We have selected you for a remote job. Share your bank OTP for salary setup.", "job_fraud", "en"),

    # Scam-like: courier and delivery
    (1, "Your parcel is on hold. Pay a release fee immediately.", "courier_fraud", "en"),
    (1, "Delivery failed. Update your address and pay ₹25 to reschedule.", "courier_fraud", "en"),
    (1, "Aapka parcel rok diya gaya hai. Release ke liye fee pay karein.", "courier_fraud", "hinglish"),
    (1, "Your package is stuck at customs. Transfer the clearance charge now.", "courier_fraud", "en"),
    (1, "पार्सल जारी करने के लिए तुरंत डिलीवरी शुल्क जमा करें।", "courier_fraud", "hi"),
    (1, "Your courier will be returned unless you verify your card details.", "courier_fraud", "en"),
    (1, "Pay a customs fee through this link to receive your parcel.", "courier_fraud", "en"),
    (1, "Your delivery is blocked. Share OTP with our agent to release it.", "courier_fraud", "en"),

    # Scam-like: electricity and utilities
    (1, "Your electricity connection will be disconnected tonight. Pay immediately.", "utility_fraud", "en"),
    (1, "Bijli connection cut ho jayega. Bill payment ke liye is link par click karo.", "utility_fraud", "hinglish"),
    (1, "Your power bill is overdue. Share your OTP to stop disconnection.", "utility_fraud", "en"),
    (1, "बिजली कनेक्शन काटने से बचाने के लिए अभी भुगतान करें।", "utility_fraud", "hi"),
    (1, "Pay a verification charge to prevent your electricity meter from being disabled.", "utility_fraud", "en"),
    (1, "Electricity department notice: transfer the pending amount to this personal UPI ID.", "utility_fraud", "en"),

    # Scam-like: prize and investment
    (1, "You have won ₹1 lakh. Pay a processing fee to claim your prize.", "prize_investment", "en"),
    (1, "Guaranteed 30 percent monthly returns. Transfer your investment today.", "prize_investment", "en"),
    (1, "Congratulations! Claim your free gift by paying a delivery charge.", "prize_investment", "en"),
    (1, "Double your money in seven days with guaranteed profit.", "prize_investment", "en"),
    (1, "आपने इनाम जीता है। राशि पाने के लिए प्रोसेसिंग फीस दें।", "prize_investment", "hi"),
    (1, "Invest ₹2000 now and receive guaranteed daily income.", "prize_investment", "en"),
    (1, "Your lottery reward is approved. Share your bank details to collect it.", "prize_investment", "en"),
    (1, "Aaj invest karo aur guaranteed double return pao. Limited offer!", "prize_investment", "hinglish"),

    # Scam-like: impersonation and threats
    (1, "I am calling from bank support. Tell me your OTP to resolve the issue.", "impersonation", "en"),
    (1, "Police digital arrest notice. Transfer money immediately for verification.", "impersonation", "en"),
    (1, "Your SIM will be blocked. Share your OTP with our telecom officer.", "impersonation", "en"),
    (1, "Main bank manager bol raha hoon. Account verify karne ke liye PIN batao.", "impersonation", "hinglish"),
    (1, "आपके खिलाफ केस दर्ज है। मामला बंद करने के लिए पैसे भेजें।", "impersonation", "hi"),
    (1, "This is customer support. Share your password to restore access.", "impersonation", "en"),

    # Legitimate: banking and KYC
    (0, "Your bank KYC appointment is confirmed at the branch.", "banking_kyc", "en"),
    (0, "Please visit your bank branch with identity documents for KYC.", "banking_kyc", "en"),
    (0, "Your bank statement is ready to download from the official application.", "banking_kyc", "en"),
    (0, "Never share your OTP, password or PIN with anyone.", "banking_kyc", "en"),
    (0, "Aap apne bank branch mein KYC documents jama kar sakte hain.", "banking_kyc", "hinglish"),
    (0, "बैंक शाखा में KYC अपडेट करने के लिए पहचान पत्र साथ लाएं।", "banking_kyc", "hi"),
    (0, "Your account balance was updated successfully.", "banking_kyc", "en"),
    (0, "The bank will never ask you to disclose your password.", "banking_kyc", "en"),

    # Legitimate: UPI and payments
    (0, "Your UPI payment of ₹500 was successful.", "upi_payment", "en"),
    (0, "Please use your UPI PIN only inside your trusted payment application.", "upi_payment", "en"),
    (0, "Aapka payment successfully receive ho gaya hai.", "upi_payment", "hinglish"),
    (0, "आपका ₹500 का भुगतान सफल रहा।", "upi_payment", "hi"),
    (0, "The shop accepts UPI payments and card payments.", "upi_payment", "en"),
    (0, "Your electricity bill payment receipt is available.", "upi_payment", "en"),
    (0, "Do not enter your UPI PIN to receive money.", "upi_payment", "en"),
    (0, "The refund has been processed to your original payment method.", "upi_payment", "en"),

    # Legitimate: jobs and recruitment
    (0, "Your job interview is scheduled for Monday at 10 AM.", "job_recruitment", "en"),
    (0, "There is no registration fee for this recruitment process.", "job_recruitment", "en"),
    (0, "Please bring your resume and certificates to the interview.", "job_recruitment", "en"),
    (0, "Aapka interview kal subah 10 baje hai.", "job_recruitment", "hinglish"),
    (0, "नौकरी के आवेदन के लिए कोई शुल्क नहीं लिया जाएगा।", "job_recruitment", "hi"),
    (0, "The company will contact shortlisted candidates by email.", "job_recruitment", "en"),
    (0, "Your offer letter is available in the official careers portal.", "job_recruitment", "en"),
    (0, "We will never ask you to transfer money for recruitment.", "job_recruitment", "en"),

    # Legitimate: courier and delivery
    (0, "Your parcel is out for delivery today.", "courier_delivery", "en"),
    (0, "Your package has been shipped successfully.", "courier_delivery", "en"),
    (0, "Aapka parcel kal deliver kiya jayega.", "courier_delivery", "hinglish"),
    (0, "आपका पार्सल डिलीवरी के लिए भेज दिया गया है।", "courier_delivery", "hi"),
    (0, "You can track your shipment using the tracking number on the official website.", "courier_delivery", "en"),
    (0, "The courier company will contact you if delivery needs to be rescheduled.", "courier_delivery", "en"),
    (0, "Your delivery address was updated successfully.", "courier_delivery", "en"),
    (0, "The parcel is expected to arrive tomorrow afternoon.", "courier_delivery", "en"),

    # Legitimate: utilities and government services
    (0, "Your electricity bill is due on the 15th of this month.", "utility_service", "en"),
    (0, "Your mobile recharge of ₹299 was successful.", "utility_service", "en"),
    (0, "The electricity department has scheduled a meter inspection.", "utility_service", "en"),
    (0, "Bijli ka bill agle hafte due hai.", "utility_service", "hinglish"),
    (0, "आपका बिजली बिल ऑनलाइन उपलब्ध है।", "utility_service", "hi"),
    (0, "Your government application status is available on the official portal.", "utility_service", "en"),
    (0, "Please check the official government website for benefit eligibility.", "utility_service", "en"),
    (0, "The subsidy application window closes at the end of this month.", "utility_service", "en"),

    # Legitimate: general and difficult negatives
    (0, "Urgent: please bring your documents to class tomorrow.", "general", "en"),
    (0, "Please verify your account details in the official college portal.", "general", "en"),
    (0, "Your examination timetable is now available.", "general", "en"),
    (0, "Please update your profile information before Monday.", "general", "en"),
    (0, "Never share your password with anyone, even if they claim to be support.", "general", "en"),
    (0, "The project payment discussion will take place during tomorrow's meeting.", "general", "en"),
    (0, "Please confirm your account access with the IT administrator.", "general", "en"),
    (0, "The course certificate can be claimed after completing all modules.", "general", "en"),
]

def normalize(text):
    return re.sub(r"\s+", " ", text.casefold()).strip()


def main():
    if len(EXAMPLES) != 100:
        raise ValueError(f"Expected 100 base examples, found {len(EXAMPLES)}")

    seen = set()
    records = []

    for index, (label, text, category, language) in enumerate(EXAMPLES, start=1):
        normalized = normalize(text)

        if normalized in seen:
            raise ValueError(f"Duplicate example: {text}")

        seen.add(normalized)

        records.append({
            "id": f"SS-{index:04d}",
            "text": text,
            "label": label,
            "category": category,
            "language": language,
            "source_type": "synthetic",
        })

    rng = random.Random(SEED)
    rng.shuffle(records)

    # Keep the split reproducible and balanced.
    development = records[:80]
    holdout = records[80:]

    DATASET_DIR.mkdir(parents=True, exist_ok=True)

    for filename, partition in [
        ("development.jsonl", development),
        ("holdout.jsonl", holdout),
    ]:
        path = DATASET_DIR / filename
        with path.open("w", encoding="utf-8") as file:
            for record in partition:
                file.write(json.dumps(record, ensure_ascii=False) + "\n")

    print("Dataset generated.")
    print(f"Total: {len(records)}")
    print(f"Development: {len(development)}")
    print(f"Holdout: {len(holdout)}")
    print("Seed:", SEED)


if __name__ == "__main__":
    main()
