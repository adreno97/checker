import requests
import hashlib
import re
import math
import sys

def check_password_pwned(password):
    sha1 = hashlib.sha1(password.encode('utf-8')).hexdigest().upper()
    prefix, suffix = sha1[:5], sha1[5:]
    url = f"https://api.pwnedpasswords.com/range/{prefix}"
    res = requests.get(url)
    if suffix in res.text:
        count = int(res.text.split(suffix + ':')[1].split('\n')[0])
        return count
    return 0

def calculate_entropy(password):
    pool = 0
    if re.search(r'[a-z]', password):
        pool += 26
    if re.search(r'[A-Z]', password):
        pool += 26
    if re.search(r'[0-9]', password):
        pool += 10
    if re.search(r'[^a-zA-Z0-9]', password):
        pool += 33  # примерно
    entropy = len(password) * math.log2(pool) if pool > 0 else 0
    return round(entropy, 2)

def analyze_password(password):
    print(f"Password: {'*' * len(password)}")
    entropy = calculate_entropy(password)
    print(f"Entropy: {entropy} bits")
    
    if entropy < 40:
        strength = "Weak"
    elif entropy < 60:
        strength = "Medium"
    else:
        strength = "Strong"
    print(f"Strength: {strength}")

    pwned_count = check_password_pwned(password)
    if pwned_count > 0:
        print(f"⚠️  This password has been found in {pwned_count} data breaches!")
    else:
        print("✅ Password not found in known breaches.")

def main():
    if len(sys.argv) != 2:
        print("Usage: python checker.py <password>")
        sys.exit(1)
    password = sys.argv[1]
    analyze_password(password)

if __name__ == "__main__":
    main()
