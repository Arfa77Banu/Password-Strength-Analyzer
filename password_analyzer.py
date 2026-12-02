import string
import math


def score_password(password):

    length = len(password)

    has_upper = any(char.isupper() for char in password)
    has_lower = any(char.islower() for char in password)
    has_digit = any(char.isdigit() for char in password)
    has_special = any(char in string.punctuation for char in password)

    pool = 0

    if has_lower:
        pool += 26
    if has_upper:
        pool += 26
    if has_digit:
        pool += 10
    if has_special:
        pool += len(string.punctuation)

    entropy = 0

    if pool > 0:
        entropy = length * math.log2(pool)

    score = 0

    score += min(length * 4, 40)
    score += sum([has_upper, has_lower, has_digit, has_special]) * 10
    score += min(entropy / 2, 20)

    unique_ratio = len(set(password)) / length if length > 0 else 0

    if unique_ratio < 0.5:
        score -= 15

    common_passwords = [
        "password",
        "password123",
        "12345678",
        "qwerty",
        "admin",
        "welcome123",
        "123456",
        "abc123",
    ]

    if password.lower() in common_passwords:
        score = 0

    score = max(0, min(100, round(score)))

    # Determine verdict
    if score < 30:
        verdict = "Weak"
    elif score < 50:
        verdict = "Moderate"
    elif score < 75:
        verdict = "Strong"
    else:
        verdict = "Very Strong"

    return {
        "length": length,
        "entropy": round(entropy, 2),
        "score": score,
        "verdict": verdict,
        "unique_ratio": unique_ratio,
        "common": password.lower() in common_passwords,
        "checks": {
            "Uppercase": has_upper,
            "Lowercase": has_lower,
            "Numbers": has_digit,
            "Special characters": has_special,
        },
    }


def show_result(result):

    print("\n--- Password Analysis ---")

    print(f"Length:       {result['length']}")
    print(f"Entropy:      {result['entropy']} bits")
    print(f"Score:        {result['score']} / 100")
    print(f"Verdict:      {result['verdict']}")

    print("\n--- Security Checks ---")

    for name, status in result["checks"].items():
        print(f"{name}: {'Yes' if status else 'No'}")

    print("\n--- Suggestions ---")

    suggestions = []

    if result["length"] < 12:
        suggestions.append("Use at least 12 characters.")

    for name, status in result["checks"].items():
        if not status:
            suggestions.append(f"Include {name.lower()}.")

    if result["unique_ratio"] < 0.5:
        suggestions.append("Avoid repeating characters.")

    if result["common"]:
        suggestions.append("Avoid commonly used passwords.")

    if suggestions:
        for suggestion in suggestions:
            print("- " + suggestion)
    else:
        print("No basic improvements required.")


def main():

    password = input("Enter a password to check: ")

    if not password:
        print("Password cannot be empty.")
        return

    result = score_password(password)

    show_result(result)


if __name__ == "__main__":
    main()
