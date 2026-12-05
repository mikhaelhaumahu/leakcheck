#!/usr/bin/env python3
"""
leakcheck - Personal data breach checker (own data only)

Subcommands:
  email   <addr>     Check email against known breaches (HIBP API, needs key)
  phone   <num>      Check phone number against known breaches (HIBP API, needs key)
  password <pass>    Check password against HaveIBeenPwned Pwned Passwords (no key)
  nik     <nik>      Deep-validate Indonesian NIK structure + region + birthdate
  file    <path>     Batch check: emails (HIBP) + NIKs (structural) from a file

Config: set HIBP_API_KEY env var for email/phone (free key: https://haveibeenpwned.com/API/Key)
"""

import argparse
import hashlib
import os
import re
import sys
import urllib.parse

try:
    import requests
except ImportError:
    print("[!] requests missing. Run: pip install requests")
    sys.exit(1)

HIBP_API = "https://haveibeenpwned.com/api/v3"
HIBP_BREACHES = "https://haveibeenpwned.com/breaches"
PWNED_PW_RANGE = "https://api.pwnedpasswords.com/range"
UA = "leakcheck-personal-tool"
MAX_NIK_AGE_CENTURY = 100

# --- Indonesian region codes (Kemendagri, first 2 digits = province) ---
PROVINCES = {
    "11": "Aceh", "12": "Sumatera Utara", "13": "Sumatera Barat", "14": "Riau",
    "15": "Jambi", "16": "Sumatera Selatan", "17": "Bengkulu", "18": "Lampung",
    "19": "Kep. Bangka Belitung", "21": "Kep. Riau", "31": "DKI Jakarta",
    "32": "Jawa Barat", "33": "Jawa Tengah", "34": "DI Yogyakarta",
    "35": "Jawa Timur", "36": "Banten", "51": "Bali", "52": "Nusa Tenggara Barat",
    "53": "Nusa Tenggara Timur", "61": "Kalimantan Barat", "62": "Kalimantan Tengah",
    "63": "Kalimantan Selatan", "64": "Kalimantan Timur", "65": "Kalimantan Utara",
    "71": "Sulawesi Utara", "72": "Sulawesi Tengah", "73": "Sulawesi Selatan",
    "74": "Sulawesi Tenggara", "75": "Gorontalo", "76": "Sulawesi Barat",
    "81": "Maluku", "82": "Maluku Utara", "91": "Papua", "92": "Papua Barat",
    "93": "Papua Selatan", "94": "Papua Tengah", "95": "Papua Pegunungan",
    "96": "Papua Barat Daya",
}

EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$")


def hibp_headers():
    key = os.environ.get("HIBP_API_KEY")
    if not key:
        print("[!] HIBP_API_KEY not set. Get a free key at https://haveibeenpwned.com/API/Key")
        print("    set it with:  export HIBP_API_KEY=xxxx  (Windows: setx HIBP_API_KEY xxxx)")
        sys.exit(1)
    return {"hibp-api-key": key, "user-agent": UA}


def normalize_phone(raw: str) -> str:
    """Normalize Indonesian numbers to E.164 (+62...)."""
    digits = re.sub(r"\D", "", raw)
    if digits.startswith("62"):
        return "+" + digits
    if digits.startswith("0"):
        return "+62" + digits[1:]
    if len(digits) >= 9:
        return "+62" + digits
    raise ValueError(f"Phone number looks invalid: {raw}")


def check_hibp_account(account: str) -> list[str]:
    url = f"{HIBP_API}/breachedaccount/{urllib.parse.quote(account)}"
    params = {"truncateResponse": "false"}
    r = requests.get(url, headers=hibp_headers(), params=params, timeout=30)
    if r.status_code == 200:
        return [b["Name"] for b in r.json()]
    if r.status_code == 404:
        return []
    if r.status_code == 429:
        print("[!] Rate limited by HIBP, wait a moment and retry.")
        sys.exit(2)
    r.raise_for_status()
    return []


def print_breaches(account: str, names: list[str]):
    if not names:
        print(f"  [OK]  {account} - tidak ditemukan di breach yang diketahui HIBP")
        return
    print(f"  [!!!] {account} - KENA di {len(names)} breach:")
    for n in names:
        print(f"        - {n}")


def cmd_email(args):
    addr = args.address.strip().lower()
    if not EMAIL_RE.match(addr):
        print(f"[!] Format email nggak valid: {addr}")
        sys.exit(1)
    print_breaches(addr, check_hibp_account(addr))


def cmd_phone(args):
    try:
        e164 = normalize_phone(args.number)
    except ValueError as e:
        print(f"[!] {e}")
        sys.exit(1)
    print(f"  Normalized: {e164}")
    print_breaches(e164, check_hibp_account(e164))


def cmd_password(args):
    pw = args.password
    sha1 = hashlib.sha1(pw.encode("utf-8")).hexdigest().upper()
    prefix, suffix = sha1[:5], sha1[5:]
    r = requests.get(f"{PWNED_PW_RANGE}/{prefix}", headers={"user-agent": UA}, timeout=30)
    r.raise_for_status()
    for line in r.text.splitlines():
        h, count = line.split(":")
        if h == suffix:
            print(f"  [!!!] Password ini muncul {count}x di breach publik. Ganti sekarang.")
            return
    print("  [OK]  Password nggak ditemukan di HIBP Pwned Passwords.")


def validate_nik(nik: str) -> dict:
    """Deep structural validation of a 16-digit Indonesian NIK."""
    result = {"nik": nik, "errors": [], "warnings": [], "info": {}}

    if not re.fullmatch(r"\d{16}", nik):
        result["errors"].append("NIK harus tepat 16 digit angka")
        return result

    prov_code, kab_code, kec_code = nik[:2], nik[:4], nik[:6]
    prov_name = PROVINCES.get(prov_code)
    if not prov_name:
        result["errors"].append(f"Kode provinsi '{prov_code}' tidak dikenal (bukan NIK resmi)")
    else:
        result["info"]["provinsi"] = prov_name
        result["info"]["kabupaten_kota_kode"] = kab_code
        result["info"]["kecamatan_kode"] = kec_code

    # Birthdate: digits 7-12 = DDMMYY, month +40 = female
    dd, mm, yy = int(nik[6:8]), int(nik[8:10]), int(nik[10:12])
    gender = "Laki-laki"
    if mm > 40:
        mm -= 40
        gender = "Perempuan"
    result["info"]["jenis_kelamin"] = gender

    current_year = int(__import__("datetime").date.today().year)
    year_2 = yy
    century = 1900 if year_2 > current_year % 100 else 2000
    year = century + year_2

    try:
        import datetime
        birth = datetime.date(year, mm, dd)
        age = (datetime.date.today() - birth).days // 365
        result["info"]["tanggal_lahir"] = birth.isoformat()
        result["info"]["umur"] = age
        if age < 0:
            result["errors"].append("Tanggal lahir di masa depan? Format salah.")
        elif age > MAX_NIK_AGE_CENTURY:
            result["warnings"].append(f"Umur {age} th, tidak wajar - kemungkinan data fiktif")
    except ValueError:
        result["errors"].append(f"Tanggal lahir tidak valid: {dd:02d}-{mm:02d}-{year}")

    # Uniqueness block: 13-14 must not be 0000
    if nik[12:14] == "0000":
        result["warnings"].append("Block unik (digit 13-14) = 0000, tidak lazim")

    # Digit 15-16 are effectively random (no official checksum), but flag sequences
    if nik[14:] in ("00", "11", "99") and nik[12:14] == "00":
        result["warnings"].append("Pola digit akhir mencurigakan (template/bot-generated)")

    # Repetition heuristics for fiktif detection
    if len(set(nik)) <= 3:
        result["warnings"].append("Hampir semua digit berulang - kemungkinan NIK fiktif/template")

    return result


def cmd_nik(args):
    r = validate_nik(args.nik.strip())
    print(f"\n=== NIK: {r['nik']} ===")
    for k, v in r["info"].items():
        print(f"  {k:22}: {v}")
    for w in r["warnings"]:
        print(f"  [WARN] {w}")
    if r["errors"]:
        for e in r["errors"]:
            print(f"  [FAIL] {e}")
        sys.exit(1)
    print("  [OK]  Struktur NIK valid secara format & wilayah.")
    print("  Catatan: tool ini TIDAK memverifikasi keaslian NIK terhadap database Dukcapil")
    print("          (tidak ada API publiknya), hanya struktur + kode wilayah.")


def cmd_file(args):
    path = args.path
    if not os.path.isfile(path):
        print(f"[!] File tidak ditemukan: {path}")
        sys.exit(1)
    emails, niks, phones = [], [], []
    with open(path, encoding="utf-8", errors="ignore") as f:
        for line in f:
            s = line.strip()
            if not s:
                continue
            if EMAIL_RE.match(s):
                emails.append(s.lower())
            elif re.fullmatch(r"\d{16}", s):
                niks.append(s)
            elif re.fullmatch(r"[0-9+\-\s()]{9,}", s):
                phones.append(s)

    print(f"[*] Ditemukan: {len(emails)} email, {len(phones)} nomor, {len(niks)} NIK\n")

    if (emails or phones) and not os.environ.get("HIBP_API_KEY"):
        print("[!] HIBP_API_KEY belum diset - cek email & nomor dilewati, NIK tetap divalidasi.\n")

    if os.environ.get("HIBP_API_KEY"):
        for e in emails:
            print_breaches(e, check_hibp_account(e))
        for p in phones:
            try:
                e164 = normalize_phone(p)
                print_breaches(e164, check_hibp_account(e164))
            except ValueError as ex:
                print(f"  [!] {ex}")
    for n in niks:
        r = validate_nik(n)
        status = "VALID" if not r["errors"] else "TIDAK VALID"
        extra = ""
        if "provinsi" in r["info"]:
            extra = f" ({r['info']['provinsi']}, lahir {r['info'].get('tanggal_lahir', '?')}, {r['info'].get('jenis_kelamin', '?')})"
        print(f"  NIK {n}: {status}{extra}")
        for w in r["warnings"]:
            print(f"      [WARN] {w}")


def main():
    p = argparse.ArgumentParser(
        prog="leakcheck",
        description="Personal breach checker - hanya untuk mengecek data milikmu sendiri.",
    )
    sub = p.add_subparsers(dest="cmd", required=True)

    pe = sub.add_parser("email", help="Cek email di breach HIBP")
    pe.add_argument("address")
    pe.set_defaults(func=cmd_email)

    pp = sub.add_parser("phone", help="Cek nomor HP di breach HIBP")
    pp.add_argument("number")
    pp.set_defaults(func=cmd_phone)

    pw = sub.add_parser("password", help="Cek password di HIBP Pwned Passwords")
    pw.add_argument("password")
    pw.set_defaults(func=cmd_password)

    pn = sub.add_parser("nik", help="Validasi mendalam struktur NIK Indonesia")
    pn.add_argument("nik")
    pn.set_defaults(func=cmd_nik)

    pf = sub.add_parser("file", help="Batch check dari file (email/nomor/NIK per baris)")
    pf.add_argument("path")
    pf.set_defaults(func=cmd_file)

    args = p.parse_args()
    try:
        args.func(args)
    except requests.RequestException as e:
        print(f"[!] Network error: {e}")
        sys.exit(2)


if __name__ == "__main__":
    main()
