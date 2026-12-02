# Password Strength Analyzer

## Project Overview

The Password Strength Analyzer is a Python-based cybersecurity project designed to evaluate the strength and security of user-entered passwords.

The application analyses passwords based on their length, character complexity, entropy, and character uniqueness. It calculates a security score out of 100 and provides a verdict to help users understand the strength of their passwords.

## Features

- **Password Length Check:** Evaluates the number of characters in a password.
- **Character Complexity:** Checks uppercase letters, lowercase letters, numbers, and special characters.
- **Password Entropy:** Estimates password complexity in bits.
- **Security Score:** Calculates a password strength score out of 100.
- **Strength Classification:** Categorises passwords as Weak, Moderate, Strong, or Very Strong.
- **Uniqueness Check:** Identifies passwords with excessive repeated characters.
- **Security Suggestions:** Provides recommendations to improve password strength.
- **Common Password Detection:** Identifies selected commonly used passwords.

## Technologies Used

- Python 3
- String Module
- Math Module

## How to Run

1. Clone this repository:

   ```bash
   git clone YOUR_GITHUB_REPOSITORY_URL
   ```

2. Open the project folder:

   ```bash
   cd Password-Strength-Analyzer
   ```

3. Run the Python program:

   ```bash
   python password_analyzer.py
   ```

4. Enter a password when prompted to view its security analysis.

## Project Structure

```text
Password-Strength-Analyzer/
│
├── password_analyzer.py
├── README.md
└── .gitignore
```

## Learning Outcomes

- Understanding password security concepts.
- Working with Python functions and conditional statements.
- Using mathematical calculations to estimate password entropy.
- Applying string operations for password analysis.
- Understanding basic cybersecurity practices.

## Future Enhancements

- Secure password generation.
- Password history checking using a database.
- Graphical user interface.
- Improved detection of common and predictable password patterns.

## Disclaimer

This project is developed for educational purposes. The password score is based on a basic custom scoring method and should not be treated as a professional security certification.

---

**Developed using Python | Cybersecurity Project**
