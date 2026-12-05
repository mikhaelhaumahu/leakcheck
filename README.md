# leakcheck

Personal data breach checker — cek apakah **data lo sendiri** bocor atau nggak.

> Tool ini hanya untuk mengecek data milikmu sendiri (email, nomor HP, password, NIK lo sendiri).
> Mencari data pribadi orang lain tanpa izin melanggar UU PDP & UU ITE.

## Fitur

| Fitur | Fungsi | Butuh API key |
|---|---|---|
| `email <addr>` | Cek email multi-sumber: **LeakCheck Public + XposedOrNot** (langsung jalan) + HIBP (opsional) | ❌ keyless |
| `phone <num>` | Cek breach by nomor HP via **LeakCheck Public** + analisis lokal: carrier, region, tipe nomor, field bocor | ❌ keyless |
| `password <pw>` | Cek password via Pwned Passwords k-anonymity (hash lokal, pw nggak pernah dikirim) | ❌ |
| `nik <nik>` | Validasi mendalam NIK: 16 digit, decode provinsi/**kabupaten/kota/kecamatan** (7.277 kecamatan Kemendagri), ttl & jenis kelamin, deteksi NIK fiktif | ❌ |
| `file <path>` | Batch check email + nomor + NIK dari file | ❌ keyless |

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
- **Email & No. HP jalan tanpa API key** — dicek ke LeakCheck Public API + XposedOrNot (sumber breach publik gratis), HIBP jadi opsional
- **Phone** — cek breach by nomor (628xx) + analisis lokal: carrier (Telkomsel/Indosat/dll), region, tipe nomor, field bocor, link cepat (WhatsApp/Google/Telegram)
- **NIK deep decode** — dataset Kemendagri 7.277 kecamatan: nama provinsi + kabupaten/kota + kecamatan + ttl + jenis kelamin + deteksi fiktif
- Tombol **⚙ Settings** buat simpen API key (HIBP opsional + AI) — disimpan lokal di `settings.json`, nggak ikut ke git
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

## Setup API key (opsional)

Semua fitur inti jalan **tanpa API key**. Key hanya untuk nambah sumber:

1. **HIBP** (opsional, nambah 1 sumber cek email/nomor): daftar gratis di https://haveibeenpwned.com/API/Key
2. **AI analisis** (opsional): isi di ⚙ Settings webapp

```bash
# Linux/macOS
export HIBP_API_KEY=xxxxx

# Windows PowerShell
setx HIBP_API_KEY xxxxx
```

> Di mode web app, key cukup dimasukkan lewat tombol ⚙ Settings.

## Lihat data asli (opsional, berbayar)

API publik **tidak pernah** mengembalikan nilai data (nama, password, alamat) — hanya nama breach + daftar field. Untuk melihat **record asli**:

1. Berlangganan **LeakCheck Pro** (mulai $9.99/bln) di https://leakcheck.io
2. Masukkan API key-nya di ⚙ Settings → field **LeakCheck Pro API Key**
3. Hasil cek email/HP akan menampilkan blok **📄 DATA ASLI** — tiap record lengkap dengan sumber breach + tanggal, password otomatis di-mask (klik "tampil" untuk reveal), plus sisa kuota API

## NIK validation — apa yang dicek

- Panjang tepat 16 digit angka
- Kode provinsi valid (38 provinsi terdaftar Kemendagri)
- **Decode nama wilayah lengkap** dari dataset Kemendagri: kabupaten/kota + kecamatan (7.277 kecamatan, `data/wilayah.csv`)
- Decode posisi 7-12 (tanggal lahir + jenis kelamin via offset 40)
- Tanggal lahir valid secara kalender, umur wajar
- Heuristik deteksi NIK fiktif (digit berulang, pola template, kode kecamatan nggak ada di dataset)
- **Bukan** verifikasi keaslian terhadap Dukcapil — tidak ada API publiknya

## License

MIT — pakai buat ngecek data diri sendiri.
