# leakcheck

Personal data breach checker — cek apakah **data lo sendiri** bocor atau nggak.

> Tool ini hanya untuk mengecek data milikmu sendiri (email, nomor HP, password, NIK lo sendiri).
> Mencari data pribadi orang lain tanpa izin melanggar UU PDP & UU ITE.

## Fitur

| Command | Fungsi | Butuh API key |
|---|---|---|
| `email <addr>` | Cek email di breach yang diketahui HIBP | ✅ (gratis) |
| `phone <num>` | Cek nomor HP (auto-normalisasi `08xx` → `+628xx`) | ✅ (gratis) |
| `password <pw>` | Cek password via Pwned Passwords k-anonymity (hash lokal, pw nggak pernah dikirim) | ❌ |
| `nik <nik>` | Validasi mendalam NIK: 16 digit, kode 34+ provinsi, decode tanggal lahir/jenis kelamin, deteksi NIK fiktif/template | ❌ |
| `file <path>` | Batch check email + nomor + NIK dari file | ✅ untuk email/nomor |

## Install

```bash
git clone https://github.com/mikhaelhaumahu/leakcheck.git
cd leakcheck
pip install -r requirements.txt
```

## Web App (recommended)

```bash
python app.py
```

Buka **http://localhost:8787** — ada UI lengkap:

- Tab **Email / No. HP / Password / NIK / Batch File**
- Tombol **⚙ Settings** buat simpen API key (HIBP + AI) — disimpan lokal di `settings.json`, nggak ikut ke git
- Tombol **✨ Analisis dengan AI** — hasil cek dikirim ke AI (Google Gemini atau OpenAI-compatible: OpenAI, DeepSeek, local, dll) buat dapetin penjelasan bahaya + langkah perbaikan

Port bisa diganti: `PORT=9000 python app.py`

### Setup AI di Settings

| Provider | API Key | Model default |
|---|---|---|
| Google Gemini | aistudio.google.com (gratis) | `gemini-2.5-flash` |
| OpenAI-compatible | key provider lo | `gpt-4o-mini` / `deepseek-chat` / dll + Base URL |

## CLI

```bash
python leakcheck.py email lo@email.com
python leakcheck.py phone 08123456789
python leakcheck.py password "password-lo"
python leakcheck.py nik 3201012501900001
python leakcheck.py file data.txt
```

## Setup API key CLI (untuk email/phone di mode CLI)

1. Daftar gratis di https://haveibeenpwned.com/API/Key
2. Set env var:

```bash
# Linux/macOS
export HIBP_API_KEY=xxxxx

# Windows PowerShell
setx HIBP_API_KEY xxxxx
```

> Di mode web app, key cukup dimasukkan lewat tombol ⚙ Settings.

## NIK validation — apa yang dicek

- Panjang tepat 16 digit angka
- Kode provinsi valid (38 provinsi terdaftar Kemendagri)
- Decode posisi 5-6 (kecamatan), 7-12 (tanggal lahir + jenis kelamin via offset 40)
- Tanggal lahir valid secara kalender, umur wajar
- Heuristik deteksi NIK fiktif (digit berulang, pola template)
- **Bukan** verifikasi keaslian terhadap Dukcapil — tidak ada API publiknya

## License

MIT — pakai buat ngecek data diri sendiri.
