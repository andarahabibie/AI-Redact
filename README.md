# Redaksi PII v7: layanan API, Redis, dan worker terpisah

Implementasi baru berdasarkan notebook `redaksi_pii_colab_v6` yang diberikan pengguna. Berkas inti `pii_core.py` (Paralel B) dan `pii_legal_dictionary.py` beserta enam sumber kamus hukum dipertahankan. Kode server lama `pii_server.py` tidak lagi dipakai.

## Struktur

```text
pii-redaksi-production/
├── auth.py                 # OAuth2 Authorization Code + PKCE, state, nonce, Redis session
├── api_server.py           # FastAPI; API multiproses, upload, HITL, lazy preview, download
├── worker.py               # Celery solo; analyze, render JPEG, redact, verify, cleanup
├── storage.py              # JSON state di disk privat, TTL / cleanup, path guard
├── settings.py             # Environment + validasi fail-closed
├── pii_core.py             # Pipeline Paralel B lama, patch keamanan I/O/XML/log dan Hyperscan opsional
├── pii_legal_dictionary.py # Kamus hukum MKRI
├── legal_data/              # Enam data sumber kamus hukum dari notebook
├── static/
│   ├── index.html          # Login editor dan workflow
│   ├── app.js              # Polling, batch 6 halaman, IntersectionObserver, HITL
│   └── styles.css
├── scripts/
│   ├── prepare_models.py   # Ekspor IndoBERT ke INT8 ONNX sekali sebelum deployment
│   └── start_worker.py     # Prewarm sebelum Celery solo menerima pekerjaan
├── tests/                  # Pengujian pipeline, storage, auth, ownership, CSRF
├── Dockerfile              # API + worker CPU
├── Dockerfile.gpu          # GPU worker, CUDA 12.8 / cuDNN 9
├── docker-compose.yml      # Nginx HTTPS, API, worker, Redis, janitor, beat
├── docker-compose.gpu.yml  # Overlay GPU (opsional, perlu NVIDIA Container Toolkit)
├── nginx.conf              # TLS, upload 26 MiB termasuk multipart, access log off
├── requirements.txt
└── .env.example
```

## 1. Persiapan Google Cloud

Buat OAuth consent screen internal (jika menggunakan Google Workspace) atau external sesuai daftar editor. Buat OAuth Client ID jenis **Web application**.

Tambahkan **Authorized redirect URI** yang sama persis dengan `GOOGLE_REDIRECT_URI` (`https://redaksi.example.go.id/auth/google/callback`). Gunakan domain HTTPS tepercaya. Konfigurasikan `ALLOWED_EDITORS` berisi maksimal 100 email atau sesuai kebutuhan. Jika menggunakan `ALLOWED_DOMAIN`, akses domain Workspace diverifikasi melalui **claim `hd` pada ID token**, bukan hanya akhiran email.

Masukkan variabel di `.env` (copy dari `.env.example`). **Jangan menaruh kredensial OAuth di kode atau repositori**. Setiap login membuat sesi Redis TTL 8 jam. Pengguna menerima cookie `__Host-pii_sid`, `HttpOnly`, `Secure`, `SameSite=Lax`. Semua operasi tulis juga memerlukan header `X-CSRF-Token` yang diperoleh dari `GET /auth/me`.

## 2. Menjalankan layanan CPU (smoke/integrasi awal)

1. Siapkan host Docker Engine + Compose v2, DNS aplikasi, dan HTTPS certificate/key di `./certs/fullchain.pem` serta `./certs/privkey.pem`. Pastikan volume `pii_work` berada pada storage terenkripsi (LUKS atau disk-encryption setara), tidak tersalin ke backup reguler.
2. Copy `.env.example` ke `.env`, isi seluruh nilai sebenarnya.
3. Build image dan ekspor model NER **sebelum** memulai API/worker:

```bash
cp .env.example .env
# edit file .env terlebih dahulu
mkdir -p certs
# letakkan fullchain.pem dan privkey.pem dari CA resmi di certs/
docker compose build
# perlu akses Internet hanya ketika pertama mengunduh/menyiapkan model
docker compose --profile tools run --rm model-prep
```

4. Naikkan layanan:

```bash
docker compose up -d redis api worker janitor beat nginx
curl -k https://redaksi.example.go.id/api/health
```

Jangan gunakan `curl -k` pada monitoring dan klien produksi yang sesungguhnya. Perintah di atas hanya contoh smoke test ketika sertifikat sedang dipersiapkan.

**Perhatian:** `model-prep` membutuhkan unduhan model dari penyedia yang tepercaya dan library PyTorch/Transformers dari pipeline notebook. Validasi checksum, lisensi, versi model, dan lakukan pemindaian artefak sebelum mengizinkan produksi. Worker berhenti saat model NER tidak tersedia jika `PII_REQUIRE_NER=1`.

## 3. Worker GPU

Gunakan GPU NVIDIA dengan driver dan NVIDIA Container Toolkit. Pastikan versi driver mendukung CUDA 12.8. `onnxruntime-gpu==1.26.0` disandingkan dengan CUDA 12.8 + cuDNN 9 pada image `Dockerfile.gpu`. Paket CPU dihapus sebelum instalasi GPU.

```bash
docker compose -f docker-compose.yml -f docker-compose.gpu.yml build worker
docker compose -f docker-compose.yml -f docker-compose.gpu.yml up -d redis api worker janitor beat nginx
```

Satu **proses** worker Celery (`--pool=solo`, `concurrency=1`) menggunakan GPU pada saat yang sama. Pool internal OCR memakai `PII_OCR_WORKERS=1`, dan thread ONNX NER dibatasi dengan `PII_NER_THREADS=4`. Setelah prewarm, worker mulai mengambil job. Jika CUDA provider gagal, `PII_REQUIRE_GPU=1` membuat worker gagal menyala, bukan diam-diam memakai CPU. Untuk lebih dari satu GPU, perlu mapping device terpisah per worker agar tiap GPU tidak diisi dua pipeline berat.

## 4. API utama

| Metode | Endpoint | Respons / peran |
|---|---|---|
| `GET` | `/auth/google/login` | Redirect Google OIDC Authorization Code + PKCE |
| `GET` | `/auth/google/callback` | Verifikasi `state`, nonce, ID token, allowlist; sesi Redis |
| `GET` | `/auth/me` | Identitas, waktu kedaluwarsa, token CSRF |
| `POST` | `/auth/logout` | Revokasi sesi |
| `POST` | `/api/docs/upload` | Upload streaming <=25 MiB; `202`, `doc_id`, `queued` |
| `GET` | `/api/docs/{doc_id}/status` | Status/stage/progress/expires_at |
| `GET` | `/api/docs/{doc_id}/meta` | Metadata & entitas serta bounding box tanpa gambar base64 |
| `GET` | `/api/docs/{doc_id}/pages?start=0&limit=6` | Daftar URL halaman, maksimum 12 URL |
| `GET` | `/api/docs/{doc_id}/page-image/{page_num}` | JPEG kualitas 75, lebar <=1100 px |
| `GET` | `/api/docs/{doc_id}/text-preview?offset=0&limit=8000` | Preview teks bertahap bagi TXT/DOCX/XLSX |
| `POST` | `/api/docs/{doc_id}/review` | Keputusan entitas, tambahan manual, kategori, optimistic revision |
| `POST` | `/api/docs/{doc_id}/redact` | `202` setelah job redaksi akhir diantrekan |
| `GET` | `/api/docs/{doc_id}/download` | Unduh sekali + cleanup via background response |
| `DELETE` | `/api/docs/{doc_id}` | Hapus atau jadwalkan hapus jika worker masih aktif |

Semua endpoint API dokumen (selain upload) menjalankan pemeriksaan email pemilik secara langsung di Redis. Jika akun tidak sama, respons `403 Forbidden`. Semua operasi tulis dan hapus wajib cookie sesi, origin resmi, dan CSRF header. Respons dan gambar mendapat header `Cache-Control: no-store`. CORS mengizinkan `APP_ORIGIN` saja.

**Status:** `queued -> processing -> ready` untuk analisis; `ready -> redacting -> completed -> downloading -> deleted` untuk redaksi dan unduh. `failed` jika analisis gagal. Jika verifikasi redaksi gagal, status dikembalikan ke `ready` dengan stage `verification_failed` tanpa menyimpan dokumen hasil sehingga editor bisa memeriksa ulang.

## 5. Format dan pembatasan

- Format: PDF, TXT, PNG, JPG/JPEG, DOCX, XLSX. Format lain diblokir di endpoint upload.
- Batas unggah: 25 MiB (26 MiB di reverse proxy agar multipart masih muat).
- PDF: maksimal **50 halaman**, tidak dienkripsi kata sandi, dan batas dimensi halaman. Dokumen Office tidak dapat diberi batas halaman semantik tanpa renderer terpisah. XLSX dan DOCX dibatasi ukuran ZIP saat worker memvalidasi arsip.
- Setiap akun: maksimal 2 dokumen aktif (ubah melalui `MAX_USER_DOCS`). Maksimal 200 dokumen aktif global pada contoh konfigurasi.
- TTL data dokumen: **1 jam dari saat unggah**. Bersih-bersih oleh Celery Beat dan worker `pii_maintenance` setiap 60 detik, ditambah pemindaian cadangan folder untuk recovery.
- State analisis berisi teks dan entitas PII hanya dalam `analysis.json` mode `0600`, bukan di Redis. Input dan output disimpan pada volume mode `0700` per dokumen. `TMPDIR` API/worker diarahkan ke volume terenkripsi dan `proxy_request_buffering off` mencegah pembuatan salinan upload besar oleh Nginx.
- Redis tidak melakukan RDB/AOF. Kehilangan Redis dapat membatalkan sesi/antrean dan mengharuskan unggah ulang. Pastikan layanan tidak diperlakukan sebagai storage dokumen persisten.
- Browser hanya meminta 6 halaman pertama lalu batch berikutnya melalui `IntersectionObserver`. Untuk teks non-PDF, preview awal maksimal 12.000 karakter.

## 6. Pengujian dan kriteria sebelum go-live

Pengujian lokal atas paket yang diekstrak dari notebook saat penyusunan paket: **6 unit test** berhasil. Pengujian tersebut mencakup format, kamus hukum, deteksi-redaksi TXT, redaksi PDF digital, roundtrip JSON state, sanitasi path, dan cleanup file. Syntax Python/JS dan struktur Compose juga divalidasi.

Pengujian **Docker/Redis/Celery/Google OAuth end-to-end dan GPU** belum bisa dijalankan di lingkungan penyusunan karena koneksi untuk menginstal dependensi tambahan tidak tersedia. Jangan menyebut sistem tersertifikasi produksi sebelum pengujian tersebut selesai.

```bash
pip install -r requirements.txt
pip install pytest pytest-asyncio 'fakeredis[lua]'
pytest -q tests/
node --check static/app.js
```

Sebelum dipasang pada domain resmi, wajib uji:

1. OIDC: state salah, nonce tidak cocok, token kedaluwarsa, email tak terverifikasi, akun bukan allowlist, cookie hilang, logout.
2. Ownership/CSRF: editor A gagal membaca status/meta/pratinjau/review/download/menghapus dokumen B; Origin lain dan CSRF hilang harus 403.
3. Beban: simulasi 100 sesi browser, 100 unggah hampir bersamaan, tiap PDF 50 halaman 25 MiB. Ukur waktu tunggu antrean, throughput, RAM peak, VRAM peak, disk write/read, error rate, p95 latency API.
4. Keamanan redaksi: PDF digital, hasil pindai, OCR campuran, kasus PII sama dengan pilihan review berbeda, file hasil yang bisa di-copy/paste dan Ctrl+F, metadata, lampiran, false negative yang belum dideteksi.
5. Siklus hidup: hapus saat `queued`, hapus saat `processing`, sesi habis, Redis restart, worker terbunuh OOM, crash saat download, cleanup setelah satu jam.
6. Penetration test: upload ZIP/XML/PDF berbahaya, ZIP bomb, oversized JPEG, XSS entitas, SSRF URL eksternal, cookie origin dan leak via log.

## 7. Rekomendasi kapasitas awal (bukan hasil benchmark)

Untuk satu node dengan maksimal 100 editor yang **aktif membuka UI**, kandidat awal: 16-32 vCPU, 64-128 GiB RAM, NVMe terenkripsi >=100 GiB, GPU NVIDIA VRAM >=16 GiB, 4 proses API, dan **1 worker GPU** per perangkat GPU. Ini adalah titik awal yang harus diverifikasi melalui load test. Worker GPU satu proses hanya memproses satu dokumen pada satu waktu. Jika rata-rata dokumen butuh `T` detik, `W` worker memiliki kapasitas teoritis sekitar `W × 3600 / T` dokumen/jam sebelum overhead. Contoh: `T=120 detik`, `W=1` hanya sekitar 30 dokumen/jam. Untuk 100 dokumen/jam diperlukan setidaknya empat worker yang benar-benar paralel.

Tetapkan SLO eksplisit, misalnya p95 respons API status <300 ms dan durasi tunggu antrean 95 persentil <10 menit, lalu sesuaikan jumlah GPU/worker. Perbanyak API worker untuk koneksi browser, bukan dengan menaikkan OCR worker tanpa menilai VRAM. Pastikan TTL cukup untuk antrean terpanjang karena pada konfigurasi ini satu jam dihitung **sejak unggah**, bukan sejak dokumen siap.

## 8. Batasan keamanan yang masih memerlukan kontrol operasional

1. **Zero-retention bukan jaminan forensik:** file dihapus dari storage logis. Sektor SSD, snapshot, backup, cache browser, berkas hasil yang sudah terunduh, RAM, dan log infra eksternal berada di luar cakupan penghapusan aplikasi. Gunakan disk terenkripsi, matikan snapshot/backup volume sementara, batasi retensi, matikan swap atau enkripsi swap, tetapkan kebijakan lifecycle storage, dan audit penghapusan.
2. **Satu host:** shared Docker volume hanya bekerja jika seluruh proses API/worker berada pada host yang sama. Untuk multi-node, ganti penyimpanan dengan object storage terenkripsi yang memiliki TTL dan IAM ketat, atau sistem file terdistribusi yang aman.
3. **Cold-start:** worker menunggu prewarm model saat startup dan tidak menerima job sampai siap. Setelah restart, prewarm tetap dibutuhkan. Karena itu standby worker dan rolling replacement lebih aman dibanding restart seluruh worker sekaligus.
4. **Penghentian paksa:** `--pool=solo` menjaga model GPU, tetapi hard timeout Celery tidak dapat diandalkan untuk memutus native OCR yang macet. Terapkan monitoring GPU/host, watchdog proses, kebijakan restart/kill, dan batas konsumsi sumber daya.
5. **Kelengkapan PII:** keberhasilan verifikasi hanya memeriksa entitas yang dipilih/dikenali; **tidak membuktikan semua PII dalam dokumen telah ditemukan**. Wajib review manual dan uji recall pada data hukum representatif.
6. **Legalitas dan otorisasi:** data perkara sensitif memerlukan kontrol siapa yang boleh mengunggah, keputusan jenis redaksi, dokumentasi SOP, verifikasi kualitas hasil, dan penilaian dampak perlindungan data sebelum go-live.

## 9. Referensi implementasi

- Google OIDC ID token and hosted-domain claim: https://developers.google.com/identity/gsi/web/guides/verify-google-id-token
- Celery worker_process_init max 4 seconds: https://docs.celeryq.dev/en/v5.5.1/userguide/signals.html (karena itu kode memakai pool solo dan prewarm **sebelum** worker_main)
- PyMuPDF JPEG compression: https://pymupdf.readthedocs.io/en/latest/pixmap.html
- ONNX Runtime CUDA compatibility: https://onnxruntime.ai/docs/execution-providers/CUDA-ExecutionProvider.html

## 10. Catatan versi dependensi

- Reverse proxy menggunakan `nginx:1.30.7-alpine`, versi stabil yang mendapat pembaruan keamanan pada November 2026.
- `hyperscan==0.9.1` mempercepat pola regex yang kompatibel; pola dengan lookaround tetap menggunakan Python `re` agar tidak hilang. Jika Hyperscan tidak tersedia, seluruh regex memiliki fallback.
- Terapkan dependency locking dengan hash, pemindaian CVE/SBOM, dan pembaruan patch image sebelum produksi. Nilai `>=` pada `requirements.txt` dirancang untuk evaluasi awal dan **bukan** reproducible build yang sudah diaudit.
