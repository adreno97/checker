# Password Strength & Breach Checker

Checks:
- Password entropy and strength
- Whether the password appears in known data breaches (via [Have I Been Pwned](https://haveibeenpwned.com/))

**Privacy-first**: Only the first 5 characters of the SHA-1 hash are sent to the API (k-anonymity model).

## Installation

```bash
pip install -r requirements.txt
