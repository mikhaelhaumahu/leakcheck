#!/usr/bin/env python3
"""
leakcheck - Personal data breach checker (own data only)

Email checks run against multiple keyless public sources:
  - LeakCheck Public API (no key, 1 req/s)
  - XposedOrNot API (no key, 2 req/s)
  - HaveIBeenPwned (optional, if HIBP_API_KEY is set)

Subcommands:
  email    <addr>     Check email across all available sources
  phone    <num>      Deep local phone validation + breach check (HIBP key optional)
  password <pass>     Check password against HaveIBeenPwned Pwned Passwords (no key)
  nik      <nik>      Deep-validate Indonesian NIK structure + region + birthdate
  file     <path>     Batch check: emails + phones + NIKs from a file
"""

import argparse
import csv
import datetime
import hashlib
import os
import re
import sys
import time
import urllib.parse

try:
    import requests
except ImportError:
    print("[!] requests missing. Run: pip install requests")
    sys.exit(1)

HIBP_API = "https://haveibeenpwned.com/api/v3"
PWNED_PW_RANGE = "https://api.pwnedpasswords.com/range"
LEAKCHECK_PUBLIC = "https://leakcheck.io/api/public"
XON_CHECK_EMAIL = "https://api.xposedornot.com/v1/check-email"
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

NUMBER_TYPES = {
    0: "FIXED_LINE", 1: "MOBILE", 2: "FIXED_LINE_OR_MOBILE", 3: "TOLL_FREE",
    4: "PREMIUM_RATE", 5: "SHARED_COST", 6: "VOIP", 7: "PERSONAL_NUMBER",
    8: "PAGER", 9: "UAN", 10: "VOICEMAIL", 99: "UNKNOWN",
}

EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$")

# --- Kemendagri region dataset (7,277 kecamatan) ---
_WILAYAH = None


def load_wilayah():
    global _WILAYAH
    if _WILAYAH is None:
        path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data", "wilayah.csv")
        _WILAYAH = {}
        if os.path.isfile(path):
            with open(path, encoding="utf-8") as f:
                for row in csv.DictReader(f):
                    _WILAYAH[row["kode"]] = row
    return _WILAYAH


# ---------------------------------------------------------------- HIBP (optional)

def hibp_breaches(account, api_key=None):
    key = api_key or os.environ.get("HIBP_API_KEY", "")
    if not key:
        raise ValueError("HIBP API key tidak diset")
    r = requests.get(
        f"{HIBP_API}/breachedaccount/{urllib.parse.quote(account)}",
        headers={"hibp-api-key": key, "user-agent": UA},
        params={"truncateResponse": "false"},
        timeout=30,
    )
    if r.status_code == 200:
        return [b["Name"] for b in r.json()]
    if r.status_code == 404:
        return []
    if r.status_code == 429:
        raise ValueError("HIBP rate limited")
    r.raise_for_status()
    return []


# ------------------------------------------------- keyless public breach sources

def leakcheck_public(query):
    """LeakCheck Public API - no key. Returns {found, fields, sources}."""
    r = requests.get(
        LEAKCHECK_PUBLIC, params={"check": query},
        headers={"user-agent": UA}, timeout=30,
    )
    if r.status_code == 429:
        raise ValueError("LeakCheck rate limited (1 req/s)")
    r.raise_for_status()
    data = r.json()
    if not data.get("success"):
        raise ValueError(data.get("error", "LeakCheck error"))
    return {
        "found": data.get("found", 0),
        "fields": data.get("fields", []),
        "sources": data.get("sources", []),
    }


def leakcheck_pro(query, api_key, limit=100):
    """LeakCheck Pro API v2 - full breach records. Requires paid API key."""
    r = requests.get(
        f"https://leakcheck.io/api/v2/query/{urllib.parse.quote(query)}",
        params={"limit": limit, "offset": 0},
        headers={"X-API-Key": api_key, "Accept": "application/json", "user-agent": UA},
        timeout=45,
    )
    if r.status_code in (401, 403):
        raise ValueError("LeakCheck Pro API key ditolak")
    if r.status_code == 429:
        raise ValueError("LeakCheck Pro rate limited")
    r.raise_for_status()
    data = r.json()
    if not data.get("success"):
        raise ValueError(str(data.get("error", "LeakCheck Pro error")))
    return {
        "found": data.get("found", 0),
        "quota": data.get("quota"),
        "rows": data.get("result", []),
    }


def xposedornot(email):
    """XposedOrNot check-email - no key. Returns list of breach names."""
    r = requests.get(
        f"{XON_CHECK_EMAIL}/{urllib.parse.quote(email)}",
        headers={"user-agent": UA}, timeout=30,
    )
    if r.status_code == 429:
        raise ValueError("XposedOrNot rate limited")
    if r.status_code != 200:
        raise ValueError(f"XposedOrNot HTTP {r.status_code}")
    data = r.json()
    if not isinstance(data, dict) or data.get("status") != "success":
        return []
    flat = []
    for group in data.get("breaches", []):
        if isinstance(group, list):
            flat.extend(group)
        elif isinstance(group, str):
            flat.append(group)
    return flat


def multi_check_email(addr, hibp_key=""):
    """Check email across all available sources. Keyless sources always run."""
    out = {"breaches": [], "providers_ok": [], "errors": [], "fields": []}
    seen = set()

    def add(name, source, date=""):
        key = (name.lower(), source)
        if key in seen:
            return
        seen.add(key)
        out["breaches"].append({"name": name, "source": source, "date": date})

    if hibp_key or os.environ.get("HIBP_API_KEY"):
        try:
            for n in hibp_breaches(addr, hibp_key):
                add(n, "HIBP")
            out["providers_ok"].append("HIBP")
        except Exception as e:
            out["errors"].append(f"HIBP: {e}")

    try:
        lc = leakcheck_public(addr)
        out["providers_ok"].append("LeakCheck")
        out["fields"] = lc.get("fields", [])
        for s in lc.get("sources", []):
            add(s.get("name", "?"), "LeakCheck", s.get("date", ""))
    except Exception as e:
        out["errors"].append(f"LeakCheck: {e}")

    time.sleep(1.05)  # LeakCheck public: 1 req/s

    try:
        for n in xposedornot(addr):
            add(n, "XposedOrNot")
        out["providers_ok"].append("XposedOrNot")
    except Exception as e:
        out["errors"].append(f"XposedOrNot: {e}")

    return out


# --------------------------------------------------------------- phone helpers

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


def phone_info(e164: str) -> dict:
    """Local deep validation via libphonenumber - no network, no key."""
    try:
        import phonenumbers as pn
        from phonenumbers import carrier as pn_carrier
    except ImportError:
        return {}
    n = pn.parse(e164, None)
    nt = pn.number_type(n)
    return {
        "valid": pn.is_valid_number(n),
        "region": pn.region_code_for_number(n) or "?",
        "type": NUMBER_TYPES.get(int(nt), str(nt)),
        "carrier": pn_carrier.name_for_number(n, "id") or pn_carrier.name_for_number(n, "en") or "?",
        "national": pn.format_number(n, pn.PhoneNumberFormat.NATIONAL),
        "international": pn.format_number(n, pn.PhoneNumberFormat.INTERNATIONAL),
    }


def check_phone(raw: str, hibp_key=""):
    e164 = normalize_phone(raw)
    out = {"normalized": e164, "info": phone_info(e164), "breaches": [],
           "providers_ok": [], "errors": [], "fields": []}
    seen = set()

    # LeakCheck public: keyless, accepts digits-only E.164 (no '+')
    try:
        lc = leakcheck_public(e164.lstrip("+"))
        out["providers_ok"].append("LeakCheck")
        out["fields"] = lc.get("fields", [])
        for s in lc.get("sources", []):
            key = s.get("name", "?")
            if key not in seen:
                seen.add(key)
                out["breaches"].append({"name": key, "source": "LeakCheck", "date": s.get("date", "")})
    except Exception as e:
        out["errors"].append(f"LeakCheck: {e}")

    time.sleep(1.05)  # LeakCheck public: 1 req/s

    if hibp_key or os.environ.get("HIBP_API_KEY"):
        try:
            for n in hibp_breaches(e164, hibp_key):
                if n not in seen:
                    seen.add(n)
                    out["breaches"].append({"name": n, "source": "HIBP"})
            out["providers_ok"].append("HIBP")
        except Exception as e:
            out["errors"].append(f"HIBP: {e}")
    return out


# ---------------------------------------------------------------- NIK validation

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

    w = load_wilayah().get(kec_code)
    if w:
        result["info"]["provinsi"] = w["provinsi"]
        result["info"]["kabupaten_kota"] = w["kabupaten"]
        result["info"]["kecamatan"] = w["kecamatan"]
    elif prov_name:
        result["warnings"].append(
            f"Kode kecamatan '{kec_code}' tidak ada di dataset Kemendagri 2022"
            " - bisa kecamatan baru atau NIK fiktif"
        )

    dd, mm, yy = int(nik[6:8]), int(nik[8:10]), int(nik[10:12])
    gender = "Laki-laki"
    if mm > 40:
        mm -= 40
        gender = "Perempuan"
    result["info"]["jenis_kelamin"] = gender

    current_year = datetime.date.today().year
    century = 1900 if yy > current_year % 100 else 2000
    year = century + yy

    try:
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

    if nik[12:14] == "0000":
        result["warnings"].append("Block unik (digit 13-14) = 0000, tidak lazim")
    if nik[14:] in ("00", "11", "99") and nik[12:14] == "00":
        result["warnings"].append("Pola digit akhir mencurigakan (template/bot-generated)")
    if len(set(nik)) <= 3:
        result["warnings"].append("Hampir semua digit berulang - kemungkinan NIK fiktif/template")

    return result


# ------------------------------------------------------------------ password

def pwned_password(password):
    sha1 = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()
    prefix, suffix = sha1[:5], sha1[5:]
    r = requests.get(f"{PWNED_PW_RANGE}/{prefix}", headers={"user-agent": UA}, timeout=30)
    r.raise_for_status()
    for line in r.text.splitlines():
        h, count = line.split(":")
        if h == suffix:
            return int(count)
    return 0


# ----------------------------------------------------------------------- CLI

def print_email_result(addr, out):
    providers = ", ".join(out["providers_ok"]) or "tidak ada"
    if out["breaches"]:
        print(f"  [!!!] {addr} - KENA di {len(out['breaches'])} breach (sumber: {providers}):")
        for b in out["breaches"]:
            date = f" ({b['date']})" if b.get("date") else ""
            print(f"        - {b['name']} [{b['source']}]{date}")
    else:
        print(f"  [OK]  {addr} - tidak ditemukan (dicek: {providers})")
    if out["fields"]:
        print(f"  Field bocor: {', '.join(out['fields'])}")
    for e in out["errors"]:
        print(f"  [!] {e}")


def cmd_email(args):
    addr = args.address.strip().lower()
    if not EMAIL_RE.match(addr):
        print(f"[!] Format email nggak valid: {addr}")
        sys.exit(1)
    print_email_result(addr, multi_check_email(addr))


def cmd_phone(args):
    try:
        out = check_phone(args.number)
    except ValueError as e:
        print(f"[!] {e}")
        sys.exit(1)
    print(f"\n=== Nomor: {out['normalized']} ===")
    info = out.get("info") or {}
    if info:
        print(f"  {'valid':22}: {info['valid']}")
        print(f"  {'region':22}: {info['region']}")
        print(f"  {'tipe':22}: {info['type']}")
        print(f"  {'carrier':22}: {info['carrier']}")
        print(f"  {'format internasional':22}: {info['international']}")
    if out["breaches"]:
        print(f"  [!!!] KENA di {len(out['breaches'])} breach (sumber: {', '.join(out['providers_ok'])}):")
        for b in out["breaches"][:15]:
            date = f" ({b['date']})" if b.get("date") else ""
            print(f"        - {b['name']} [{b['source']}]{date}")
        if len(out["breaches"]) > 15:
            print(f"        ... dan {len(out['breaches']) - 15} lainnya")
        if out.get("fields"):
            print(f"  Field bocor: {', '.join(out['fields'])}")
    else:
        hint = " (LeakCheck/HIBP gagal: " + "; ".join(out["errors"]) + ")" if out["errors"] else ""
        print(f"  [OK]  Tidak ditemukan di breach yang dicek{hint}")
    for e in out["errors"]:
        print(f"  [!] {e}")


def cmd_password(args):
    count = pwned_password(args.password)
    if count:
        print(f"  [!!!] Password ini muncul {count}x di breach publik. Ganti sekarang.")
    else:
        print("  [OK]  Password nggak ditemukan di HIBP Pwned Passwords.")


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
    for e in emails:
        print_email_result(e, multi_check_email(e))
    for p in phones:
        try:
            cmd_phone(argparse.Namespace(number=p))
        except SystemExit:
            pass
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

    pe = sub.add_parser("email", help="Cek email multi-sumber (keyless)")
    pe.add_argument("address")
    pe.set_defaults(func=cmd_email)

    pp = sub.add_parser("phone", help="Validasi mendalam nomor HP + cek breach")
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
