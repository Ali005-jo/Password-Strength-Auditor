import hashlib
import math
import re
import requests
import secrets
import string


def main():
    print("=== Password strenght and breach auditor ===")
    print("1. Audit an existing password")
    print("2. Generate a strong password")
    choice=input("\nSelect an option (1 or 2): ").strip()

    if choice=="2":
        new_pwd=generate_strong_password()
        print(f"\nGenerated Password: {new_pwd}")
        print(f"Estimated Entropy: {calculate_entropy(new_pwd)} bits")
        return

    password=input("Enter a password to audit: ")
    entropy=calculate_entropy(password)
    rating,tips=evaluate_strenght(password)

    print(f"\nStrenght Rating: {rating}")
    print(f"Estimated Entropy: {entropy} bits")
    
    if tips:
        print("\nRecommendations: ")
        for tip in tips:
            print(f" - {tip}")

    print("\nChecking breach database safely (k-Anonymity)...")
    try:
        leaks=check_pwned_api(password)
        if leaks>0:
            print(f"[!] ALERT: Found {leaks:,} times in known data breaches! Do not use.")
        else:
            print("[OK] CLEAN: Not found in known public breaches.")
    except requests.RequestException as err:
        print(f"[!] Could not reach breach API: {err}")



def calculate_entropy(password: str)->float:
    pool_size=0

    if re.search(r"[a-z]",password):
        pool_size+=26
    if re.search(r"[A-Z]",password):
        pool_size+=26
    if re.search(r"\d",password):
        pool_size+=10
    if re.search(r"[^a-zA-Z0-9]",password):
        pool_size+=32
    if pool_size==0:
        return 0.0

    entropy=len(password)*math.log2(pool_size)
    return round(entropy,2)


def evaluate_strenght(password: str)->tuple[str,list[str]]:
    tips=[]

    if len(password)<12:
        tips.append("Increase lenght to at least 12 characters.")
    if not re.search(r"[A-Z]",password):
        tips.append("Add uppercase letters.")
    if not re.search(r"[a-z]",password):
        tips.append("Add lowecase letters.")
    if not re.search(r"\d",password):
        tips.append("Include numbers.")
    if not re.search(r"[^a-zA-Z0-9]",password):
        tips.append("Include special characters (e.g., !@#$%).")

    entropy = calculate_entropy(password)


    if entropy<40 or len(tips)>=3:
        rating="WEAK"
    if entropy<65 or len(tips)>=1:
        rating="MODERATE"
    else:
        rating="STRONG"

    return rating,tips


def check_pwned_api(password: str)->int:
    sha1_hash=hashlib.sha1(password.encode("utf-8")).hexdigest().upper()
    prefix,suffix=sha1_hash[:5],sha1_hash[5:]

    url=f"https://api.pwnedpasswords.com/range/{prefix}"
    response=requests.get(url,timeout=5)
    response.raise_for_status()

    for line in response.text.splitlines():
        hash_suffix,count=line.split(":")
        if hash_suffix==suffix:
            return int(count)

    return 0


def generate_strong_password(lenght: int=16)->str:
    symbols="!@#$%^&*()-_=+"
    alphabet=string.ascii_letters+string.digits+symbols

    while True:
        pwd="".join(secrets.choice(alphabet) for _ in range(lenght))
        if(
           any(c.islower() for c in pwd)
           and any(c.isupper() for c in pwd)
           and any(c.isdigit() for c in pwd)
           and any(c in symbols for c in pwd)
        ):
            return pwd


if __name__=="__main__":
    main()

