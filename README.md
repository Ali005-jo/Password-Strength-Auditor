# Password Strength & Breach Auditor

A Python command-line security utility that evaluates password strength through mathematical entropy analysis, checks for real-world credential leaks without exposing plain-text passwords, and generates cryptographically secure passwords.

## Features
- **Entropy Calculation:** Estimates password unpredictability in bits ($L \times \log_2(N)$) based on password length and detected character pools (lowercase, uppercase, digits, and symbols).
- **Strength Evaluation & Tips:** Classifies passwords as `WEAK`, `MODERATE`, or `STRONG` and provides specific, actionable improvement recommendations.
- **Privacy-Preserving Breach Check (k-Anonymity):** Hashes passwords locally using SHA-1 and queries the Have I Been Pwned API with only the first 5 hash characters, ensuring plain-text passwords never leave the machine.
- **Secure Password Generator:** Uses Python's `secrets` module (CSPRNG) to generate 16-character passwords guaranteed to include all four character categories.

## Setup & Usage
1. Install dependencies:
   ```bash
        pip install -r requirements.txt
  ```

2. Run the application:
   ```bash
        python PasswordAuditor.py
  ```

