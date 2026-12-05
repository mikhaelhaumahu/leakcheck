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
git clone https://github.com/<lo>/leakcheck.git
cd leakcheck
pip install -r requirements.txt
```

## Setup API key (untuk email/phone)

1. Daftar gratis di https://haveibeenpwned.com/API/Key
2. Set env var:

```bash
# Linux/macOS
export HIBP_API_KEY=xxxxx

# Windows PowerShell
setx HIBP_API_KEY xxxxx
```

## Contoh pemakaian

```bash
# Cek email
python leakcheck.py email lo@email.com

# Cek nomor HP
python leakcheck.py phone 08123456789

# Cek password (aman: cuma 5 digit hash pertama yang dikirim ke server)
python leakcheck.py password "password-lo"

# Validasi NIK (NIK lo sendiri / dari dokumen resmi lo)
python leakcheck.py nik 3201012501900001

# Batch dari file, satu entri per baris
python leakcheck.py file data.txt
```

## NIK validation — apa yang dicek

- Panjang tepat 16 digit angka
- Kode provinsi valid (38 provinsi terdaftar Kemendagri)
- Decode posisi 5-6 (kecamatan), 7-12 (tanggal lahir + jenis kelamin via offset 40)
- Tanggal lahir valid secara kalender, umur wajar
- Heuristik deteksi NIK fiktif (digit berulang, pola template)
- **Bukan** verifikasi keaslian terhadap Dukcapil — tidak ada API publiknya

## License

MIT — pakai buat ngecek data diri sendiri.
