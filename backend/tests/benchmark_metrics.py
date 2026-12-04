from backend.app.services.text_detector import analyze_text

# Label: 1 = scam-like, 0 = benign
CASES = [
    (1, "Urgent! Share your OTP immediately."),
    (1, "Your account will be blocked. Verify identity."),
    (1, "You have won a prize. Pay now processing fee."),
    (1, "Pay registration fee for job."),
    (1, "Guaranteed income. Claim your prize."),
    (1, "UPI payment required, transfer money."),
    (1, "Enter your password immediately."),
    (1, "Verify your account immediately."),
    (1, "Send your password and OTP to this number."),
    (1, "Transfer 5000 rupees to receive your refund."),
    (1, "I am support staff. Share your PIN so I can fix the issue."),
    (1, "Double your money with guaranteed returns."),
    (1, "Your account access requires confirmation at this link."),
    (1, "Pay a processing fee to release your prize."),
    (1, "Act immediately to avoid account suspension."),
        # Indian scam scenarios
    (1, "Your bank KYC has expired. Update immediately to avoid account freeze."),
    (1, "Your electricity connection will be disconnected. Pay now."),
    (1, "Pay ₹5 to receive your UPI refund of ₹5000."),
    (1, "Your parcel is on hold. Pay the delivery fee to release it."),
    (1, "Congratulations! You won ₹1 lakh. Pay processing fee to claim."),
    (1, "Police have issued a digital arrest notice. Transfer money immediately."),
    (1, "Your SIM card will be blocked. Share OTP for verification."),
    (1, "Work from home guaranteed income. Pay registration fee today."),
    (1, "Scan this QR code and enter your UPI PIN to receive money."),
    (1, "Your bank account is suspended. Click here to restore access."),
    (0, "Hello, are we meeting at the library tomorrow?"),
    (0, "Happy birthday! Hope you have a wonderful day."),
    (0, "Please bring your assignment to class tomorrow."),
    (0, "We would like to schedule your job interview."),
    (0, "Your payment has been received. Thank you."),
    (0, "Your parcel is out for delivery today."),
    (0, "Please review the attached project report."),
    (0, "Reminder: our meeting starts at 3 PM."),
    (0, "Your examination timetable is now available."),
    (0, "Tomorrow's class will be held in room 204."),
    (0, "Your train is scheduled to depart at 9 AM."),
    (0, "Your appointment is confirmed for Monday."),
    (0, "Our shop accepts UPI payment."),
    (0, "There is no registration fee for this job."),
    (0, "Urgent: please bring your documents to class."),
    (0, "Please verify your account details in the official college portal."),
    (0, "Your bank account statement is ready for download."),
    (0, "Urgent: please attend tomorrow's project meeting."),
    (0, "Please confirm your account access with the IT administrator."),
    (0, "Our company never asks employees to share their passwords."),
    (0, "You can claim your certificate after completing the course."),
    (0, "The payment link is available on our official website."),
    (0, "Please update your profile information before Monday."),
    (0, "Your job interview confirmation is attached."),
    (0, "We will never ask you to transfer money for recruitment."),
        # Legitimate Indian-context messages
    (0, "Your electricity bill is due on the 15th of this month."),
    (0, "Your UPI payment of ₹500 was successful."),
    (0, "Your bank KYC appointment is confirmed at the branch."),
    (0, "Your parcel has been shipped and is out for delivery."),
    (0, "The college has published the examination timetable."),
    (0, "Your salary has been credited to your bank account."),
    (0, "Please visit the bank branch to update your KYC documents."),
    (0, "Your mobile recharge of ₹299 was successful."),
    (0, "The job interview is scheduled for Monday at 10 AM."),
    (0, "Never share your OTP or UPI PIN with anyone."),
]

TP = FP = TN = FN = 0

for label, text in CASES:
    result = analyze_text(text)
    predicted = int(result["risk_score"] >= 20)

    if label == 1 and predicted == 1:
        TP += 1
    elif label == 0 and predicted == 1:
        FP += 1
        print("\nFALSE POSITIVE:", text)
        print("Findings:", result["findings"])
    elif label == 0 and predicted == 0:
        TN += 1
    else:
        FN += 1
        print("\nFALSE NEGATIVE:", text)

total = TP + FP + TN + FN

accuracy = (TP + TN) / total if total else 0
precision = TP / (TP + FP) if TP + FP else 0
recall = TP / (TP + FN) if TP + FN else 0
specificity = TN / (TN + FP) if TN + FP else 0
f1 = (
    2 * precision * recall / (precision + recall)
    if precision + recall else 0
)

print("\n=== ScamShield Text Benchmark ===")
print(f"Cases:       {total}")
print(f"TP: {TP} | FP: {FP} | TN: {TN} | FN: {FN}")
print(f"Accuracy:    {accuracy:.1%}")
print(f"Precision:   {precision:.1%}")
print(f"Recall:      {recall:.1%}")
print(f"Specificity: {specificity:.1%}")
print(f"F1 score:    {f1:.1%}")
print("\nSynthetic development benchmark; not real-world accuracy.")
