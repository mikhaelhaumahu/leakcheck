#!/usr/bin/env python3
"""leakcheck webapp - local-only breach checker with AI analysis."""

import hashlib
import json
import os
import re
import urllib.parse

import requests
from flask import Flask, jsonify, render_template, request

from leakcheck import EMAIL_RE, PWNED_PW_RANGE, UA, normalize_phone, validate_nik

app = Flask(__name__)
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
SETTINGS_PATH = os.path.join(BASE_DIR, "settings.json")

DEFAULT_SETTINGS = {
    "hibp_key": "",
    "ai_provider": "gemini",
    "ai_key": "",
    "ai_model": "",
    "ai_base": "",
}

AI_PROMPT = (
    "Kamu adalah analis keamanan data pribadi. Pengguna baru saja mengecek data miliknya "
    "sendiri melalui tool lokal. Hasil pengecekan:\n\n{data}\n\n"
    "Beri analisis dalam Bahasa Indonesia: jelaskan tingkat bahaya setiap temuan, "
    "apa arti breach yang muncul, dan langkah perbaikan konkret yang harus dia lakukan "
    "(ganti password, aktifkan 2FA, dsb). Singkat, padat, berformat markdown, tanpa basa-basi."
)


def load_settings():
    if os.path.isfile(SETTINGS_PATH):
        with open(SETTINGS_PATH, encoding="utf-8") as f:
            data = json.load(f)
        return {**DEFAULT_SETTINGS, **data}
    return dict(DEFAULT_SETTINGS)


def save_settings(data):
    with open(SETTINGS_PATH, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)


def hibp_breaches(account, key):
    if not key:
        raise ValueError("HIBP API key belum diisi - buka Settings (ikon gear).")
    r = requests.get(
        f"https://haveibeenpwned.com/api/v3/breachedaccount/{urllib.parse.quote(account)}",
        headers={"hibp-api-key": key, "user-agent": UA},
        params={"truncateResponse": "false"},
        timeout=30,
    )
    if r.status_code == 200:
        return [b["Name"] for b in r.json()]
    if r.status_code == 404:
        return []
    if r.status_code == 429:
        raise ValueError("Rate limited HIBP - tunggu sebentar lalu coba lagi.")
    r.raise_for_status()
    return []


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


def call_ai(prompt, settings):
    provider = settings.get("ai_provider", "gemini")
    key = settings.get("ai_key", "")
    if not key:
        raise ValueError("API key AI belum diisi - buka Settings (ikon gear).")

    if provider == "gemini":
        model = settings.get("ai_model") or "gemini-2.5-flash"
        url = (
            "https://generativelanguage.googleapis.com/v1beta/models/"
            f"{model}:generateContent?key={urllib.parse.quote(key)}"
        )
        body = {"contents": [{"role": "user", "parts": [{"text": prompt}]}]}
        r = requests.post(url, json=body, timeout=90)
        if r.status_code != 200:
            raise ValueError(f"Gemini API error {r.status_code}: {r.text[:300]}")
        return r.json()["candidates"][0]["content"]["parts"][0]["text"]

    base = (settings.get("ai_base") or "https://api.openai.com/v1").rstrip("/")
    model = settings.get("ai_model") or "gpt-4o-mini"
    r = requests.post(
        f"{base}/chat/completions",
        headers={"Authorization": f"Bearer {key}"},
        json={"model": model, "messages": [{"role": "user", "content": prompt}]},
        timeout=90,
    )
    if r.status_code != 200:
        raise ValueError(f"AI API error {r.status_code}: {r.text[:300]}")
    return r.json()["choices"][0]["message"]["content"]


@app.get("/")
def index():
    return render_template("index.html")


@app.get("/api/settings")
def get_settings():
    s = load_settings()
    s["ai_key"] = "***" if s["ai_key"] else ""
    s["hibp_key"] = "***" if s["hibp_key"] else ""
    return jsonify(s)


@app.post("/api/settings")
def post_settings():
    incoming = request.get_json(force=True)
    current = load_settings()
    if incoming.get("ai_key") == "***":
        incoming["ai_key"] = current["ai_key"]
    if incoming.get("hibp_key") == "***":
        incoming["hibp_key"] = current["hibp_key"]
    save_settings({**DEFAULT_SETTINGS, **incoming})
    return jsonify({"ok": True})


@app.post("/api/check")
def check():
    payload = request.get_json(force=True)
    kind = payload.get("type")
    value = (payload.get("value") or "").strip()
    settings = load_settings()
    result = {"type": kind, "value": value}

    try:
        if kind == "email":
            addr = value.lower()
            if not EMAIL_RE.match(addr):
                raise ValueError("Format email nggak valid.")
            names = hibp_breaches(addr, settings["hibp_key"])
            result.update(pwned=bool(names), breaches=names)

        elif kind == "phone":
            e164 = normalize_phone(value)
            names = hibp_breaches(e164, settings["hibp_key"])
            result.update(normalized=e164, pwned=bool(names), breaches=names)

        elif kind == "password":
            count = pwned_password(value)
            result.update(pwned=count > 0, count=count)

        elif kind == "nik":
            r = validate_nik(value)
            result.update(
                valid=not r["errors"],
                info=r["info"],
                errors=r["errors"],
                warnings=r["warnings"],
            )
        else:
            raise ValueError("Unknown check type.")

    except ValueError as e:
        return jsonify({"ok": False, "error": str(e)}), 400
    except requests.RequestException as e:
        return jsonify({"ok": False, "error": f"Network error: {e}"}), 502

    return jsonify({"ok": True, "result": result})


@app.post("/api/file")
def check_file():
    if "file" not in request.files:
        return jsonify({"ok": False, "error": "No file uploaded."}), 400
    raw = request.files["file"].read().decode("utf-8", errors="ignore")
    settings = load_settings()

    emails, phones, niks = [], [], []
    for line in raw.splitlines():
        s = line.strip()
        if not s:
            continue
        if EMAIL_RE.match(s):
            emails.append(s.lower())
        elif re.fullmatch(r"\d{16}", s):
            niks.append(s)
        elif re.fullmatch(r"[0-9+\-\s()]{9,}", s):
            phones.append(s)

    results = []
    has_key = bool(settings["hibp_key"])
    for e in emails:
        try:
            names = hibp_breaches(e, settings["hibp_key"])
            results.append({"type": "email", "value": e, "pwned": bool(names), "breaches": names})
        except ValueError as ex:
            results.append({"type": "email", "value": e, "error": str(ex)})
    for p in phones:
        try:
            e164 = normalize_phone(p)
            names = hibp_breaches(e164, settings["hibp_key"])
            results.append({"type": "phone", "value": e164, "pwned": bool(names), "breaches": names})
        except Exception as ex:
            results.append({"type": "phone", "value": p, "error": str(ex)})
    for n in niks:
        r = validate_nik(n)
        results.append({
            "type": "nik", "value": n, "valid": not r["errors"],
            "info": r["info"], "errors": r["errors"], "warnings": r["warnings"],
        })

    return jsonify({
        "ok": True,
        "skipped_hibp": (len(emails) + len(phones)) > 0 and not has_key,
        "results": results,
    })


@app.post("/api/ai")
def ai_analyze():
    payload = request.get_json(force=True)
    data = payload.get("data", "")
    if not data.strip():
        return jsonify({"ok": False, "error": "Belum ada hasil cek untuk dianalisis."}), 400
    settings = load_settings()
    try:
        reply = call_ai(AI_PROMPT.format(data=data), settings)
    except ValueError as e:
        return jsonify({"ok": False, "error": str(e)}), 400
    except requests.RequestException as e:
        return jsonify({"ok": False, "error": f"Network error: {e}"}), 502
    return jsonify({"ok": True, "reply": reply})


if __name__ == "__main__":
    port = int(os.environ.get("PORT", 8787))
    print(f"[*] leakcheck webapp -> http://localhost:{port}")
    app.run(host="127.0.0.1", port=port, debug=False)
