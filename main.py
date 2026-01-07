from detector.parser import parse_email
from detector.analyzer import analyze_email

if __name__ == "__main__":
    email_data = parse_email("test_email.eml")

    result = analyze_email(email_data)

    print("Subject:", email_data["subject"])
    print("From:", email_data["from"])
    print("Label:", result["label"])
    print("Score:", result["score"])
    print("Reasons:")
    for r in result["reasons"]:
        print("-", r)
