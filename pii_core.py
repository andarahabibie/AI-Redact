"""
pii_core.py — Pipeline redaksi PII multi-format (TXT, PDF, PNG/JPG, DOCX, XLSX)
=============================================================================
Tahapan:  ekstraksi -> deteksi hibrida (Hyperscan regex + IndoBERT NER INT8/ONNX)
          -> sanitasi fisik (True Redaction) -> verifikasi anti-copy / Ctrl+F.

18 jenis PII (sama dengan antarmuka MVP): NAMA, NIK/SSN, TGL_LAHIR, PASPOR, ALAMAT, EMAIL, TELEPON,
REKENING, KARTU_KREDIT, NPWP, REKAM_MEDIS, BPJS, DIAGNOSIS, IP, COOKIE, SIDIK_JARI, KATA_SANDI, API_KEY
Pemrosesan inti tetap memakai bytes / io.BytesIO. Aplikasi v7 mengelola
file sementara di volume privat ber-TTL, tidak bergantung pada /dev/shm.
"""
from __future__ import annotations

import gc
import io
import os
import re
import threading
import time
import uuid
import zipfile
from dataclasses import dataclass, field, asdict
from typing import Any

import numpy as np

from pii_legal_dictionary import filter_legal_dictionary

# ---------------------------------------------------------------------------
# 0. Konfigurasi
# ---------------------------------------------------------------------------
# Sumber tunggal daftar jenis PII (id, nama, deskripsi, warna sorotan). Dikirim ke antarmuka lewat /api/categories.
CATEGORY_META = [
    ("NAMA",         "Nama lengkap",                   'Nama setelah label "Nama", "atas nama", Bapak/Ibu/Sdr.', "#FEF08A", "#CA8A04", "#713F12"),
    ("NIK",          "NIK / SSN",                      "NIK 16 digit, SSN AS 123-45-6789",                      "#FDE68A", "#D97706", "#78350F"),
    ("TGL_LAHIR",    "Tanggal lahir",                  "Hanya tanggal yang berlabel lahir, bukan semua tanggal", "#FED7AA", "#EA580C", "#7C2D12"),
    ("PASPOR",       "Nomor paspor",                   "Huruf + 7 digit, mis. C4829104",                        "#FECACA", "#DC2626", "#7F1D1D"),
    ("ALAMAT",       "Alamat rumah",                   "Baris yang diawali Jl./Jalan atau berlabel Alamat",     "#D9F99D", "#65A30D", "#365314"),
    ("EMAIL",        "Alamat email",                   "nama@domain.co.id",                                     "#BBF7D0", "#16A34A", "#14532D"),
    ("TELEPON",      "Nomor telepon",                  "08xx / +62 8xx, dengan atau tanpa pemisah",             "#A7F3D0", "#059669", "#064E3B"),
    ("REKENING",     "Nomor rekening bank",            'Angka setelah label "No. Rekening"',                    "#99F6E4", "#0D9488", "#134E4A"),
    ("KARTU_KREDIT", "Nomor kartu kredit",             "16 digit berpemisah, atau setelah label kartu kredit",  "#A5F3FC", "#0891B2", "#164E63"),
    ("NPWP",         "NPWP",                           "Format 15 digit bertitik, atau 15/16 digit berlabel NPWP", "#BAE6FD", "#0284C7", "#0C4A6E"),
    ("REKAM_MEDIS",  "Nomor rekam medis",              "RM-2026-889412 atau setelah label No. RM",              "#BFDBFE", "#2563EB", "#1E3A8A"),
    ("BPJS",         "Nomor BPJS / jaminan kesehatan", "Kartu BPJS 13 digit (000…)",                            "#C7D2FE", "#4F46E5", "#312E81"),
    ("DIAGNOSIS",    "Riwayat diagnosis",              "Isi baris Diagnosis / Riwayat Penyakit",                "#DDD6FE", "#7C3AED", "#4C1D95"),
    ("IP",           "Alamat IP",                      "IPv4 dan IPv6",                                         "#E9D5FF", "#9333EA", "#581C87"),
    ("COOKIE",       "Cookie pelacakan",               "_ga, _gid, _fbp, _gcl_au, PHPSESSID, isi header Cookie", "#F5D0FE", "#C026D3", "#701A75"),
    ("SIDIK_JARI",   "Sidik jari",                     "ID/hash template sidik jari dalam teks (bukan gambar)", "#FBCFE8", "#DB2777", "#831843"),
    ("KATA_SANDI",   "Kata sandi",                     "Nilai setelah Password / Kata Sandi / pwd",             "#FECDD3", "#E11D48", "#881337"),
    ("API_KEY",      "API key / token",                "sk-…, AIza…, ghp_…, AKIA…, xoxb-…, Bearer …",           "#E2E8F0", "#475569", "#0F172A"),
]
CATEGORIES = [c[0] for c in CATEGORY_META]
CATEGORY_INFO = [dict(id=i, name=n, desc=d, bg=b, border=bo, text=t) for i, n, d, b, bo, t in CATEGORY_META]
SHM_DIR = os.environ.get("PII_CORE_TEMP_DIR", os.path.join(os.environ.get("PII_WORK_DIR", "/var/lib/pii-work"), "core_temp"))
os.makedirs(SHM_DIR, exist_ok=True)

NER_MODEL_ID = os.environ.get("PII_NER_MODEL", "cahya/bert-base-indonesian-NER")
NER_DIR = os.environ.get("PII_NER_DIR", "/content/ner_int8" if os.path.isdir("/content") else "/tmp/ner_int8")
OCR_ZOOM = 2.0          # render halaman scan ~144 dpi (1.5 = 108 dpi kehilangan detail; 2.2 lebih lambat tanpa tambahan akurasi berarti)
OCR_PAD = 2.0          # padding (dalam satuan lebar karakter) untuk kotak hasil OCR; sengaja lebih lebar
BLACK_REDACTION_LEAD_CHARS = 1  # awali kotak hitam satu lebar karakter sebelum batas kiri temuan
REPLACEMENT = "[REDAKSI-{cat}]"   # pengganti teks pada format berbasis teks


def _now() -> float:
    return time.perf_counter()


@dataclass
class Entity:
    id: str
    category: str
    text: str
    start: int
    end: int
    score: float
    source: str                       # regex | rule | ner | manual
    page: int = 0
    rects: list = field(default_factory=list)   # [[x0,y0,x1,y1], ...] (PDF: point, image: pixel)
    location: str = ""
    status: str = "pending"           # pending | accepted | rejected  (HITL)

    def to_dict(self) -> dict:
        return asdict(self)


# ---------------------------------------------------------------------------
# 1. Deteksi terstruktur: Hyperscan (fallback ke `re` kalau hyperscan tidak ada)
# ---------------------------------------------------------------------------
# Pola ditulis kompatibel Hyperscan (tanpa lookaround/backreference).
REGEX_PATTERNS: list[tuple[str, str, float]] = [
    # (^|\D) ... (\D|$) = batas digit tanpa lookaround (OCR sering menempelkan "NIK:3174...NPWP")
    ("NIK",     r"(^|\D)\d{16}(\D|$)", 0.90),
    ("NPWP",    r"(^|\D)\d{2}\.\d{3}\.\d{3}\.\d[-.]\d{3}\.\d{3}(\D|$)", 0.97),
    ("NPWP",    r"(^|\D)\d{15}(\D|$)", 0.60),                # NPWP tanpa format -> wajib review HITL
    ("EMAIL",   r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}\b", 0.99),
    ("TELEPON", r"(?<![\w+])(?:\+62|62|0)[ \t.-]*8[1-9](?:[ \t.-]*\d){7,10}(?![ \t.-]*\d)", 0.93),
    ("TELEPON", r"\(0\d{2,3}\)[ \t]?\d{3,4}[ \t.-]?\d{3,4}\b", 0.85),
]

# Prioritas saat dua deteksi bertumpang tindih (angka besar menang). Contoh: "NPWP 16 Digit: 3578..."
# harus jadi NPWP, bukan NIK. Nilai mengikuti aturan di antarmuka MVP (HTML).
CAT_PRIORITY = {"NIK": 3, "NPWP": 5, "EMAIL": 4, "TELEPON": 3}

_BULAN = (r"(?:Januari|Februari|Maret|April|Mei|Juni|Juli|Agustus|September|Oktober|November|Desember"
          r"|Jan|Feb|Mar|Apr|Jun|Jul|Agust|Agu|Agt|Ags|Sept|Sep|Okt|Nov|Des)\.?")
_GELAR = r"(?:(?:Drs?\.|Dr\.|Ir\.|H\.|Hj\.|Prof\.|Raden|R\.|K\.H\.|KH\.)[ \t]*)*"
_DEGREE = r"(?:S\.H\.?|M\.H\.?|S\.Kom\.?|M\.Kom\.?|S\.E\.?|M\.M\.?|S\.T\.?|M\.Kn\.?|LL\.M\.?|Ph\.D\.?|S\.Sos\.?|S\.Pd\.?|M\.Si\.?|S\.Ag\.?|M\.Hum\.?|M\.Kes\.?|M\.Pd\.?|S\.Psi\.?|S\.Ked\.?|S\.IP\.?|S\.H\.I\.?|M\.A\.?|LL\.B\.?|M\.Ag\.?|Sp\.[A-Z]+\.?)"
_SUFIKS = r"(?:,[ \t]*" + _DEGREE + r")*"
# Kata yang tidak boleh dianggap bagian nama (nama ALL-CAPS sering diikuti kata kerja/label ALL-CAPS juga)
_STOP_NAMA = (r"(?!(?:DAN|ATAU|YANG|BERALAMAT|PEKERJAAN|SELAKU|BERTINDAK|UMUR|TEMPAT|LAHIR|NIK|WARGA|DALAM|UNTUK|KEPADA|"
              r"OLEH|DARI|PADA|DI|SEBAGAI|TERHADAP|PT|CV|UD|TBK|PERSERO|KOPERASI|YAYASAN|NO|RT|RW|JL|JALAN|KEL|KEC|"
              r"AGAMA|ALAMAT|STATUS|KEWARGANEGARAAN|ISLAM|KRISTEN|KATOLIK|HINDU|BUDDHA|WNI|WNA)\b)")
_TOKEN_NAMA = r"(?:" + _STOP_NAMA + r"(?:[A-Z][a-z]{1,25}(?:['’-][A-Za-z]+)?|[A-Z]{2,25}(?:['’-][A-Z]+)?|[A-Z]\.))"
_NAMA_FULL = r"(" + _GELAR + _TOKEN_NAMA + r"(?:[ \t]+" + _TOKEN_NAMA + r")*" + _SUFIKS + r")"

# Aturan berbasis label/konteks. Label ditulis (?i:...) agar "NAMA :", "Nama :", "nama :" sama-sama kena,
# sedangkan NILAI tetap case-sensitive (supaya kata biasa tidak dianggap nama).
# (kategori, pola, flags, group, skor, prioritas, validator)
CONTEXT_RULES: list[tuple] = [
    # ---- NAMA
    ("NAMA", r"(?:(?i:\bNama(?:[ \t]+(?:Lengkap|Pemohon|Termohon|Pasien|Nasabah|Pemilik|Wali|Kuasa|Ayah|Ibu|Pelapor|Terlapor))*"
             r"|\bPemohon(?:[ \t]+[IVX0-9]+)?|\bTermohon(?:[ \t]+[IVX0-9]+)?|\bKuasa[ \t]+Hukum|\bPemberi[ \t]+Kuasa|\bPenerima[ \t]+Kuasa"
             r"|\bSaksi(?:[ \t]+[IVX0-9]+)?|\bAhli|\bNasabah(?:[ \t]+[a-z]+)*)[ \t]*[:：]"
             r"|\b(?i:atas[ \t]+nama)(?:[ \t]+(?:Bapak|Ibu|Sdr\.?|Sdri\.?))?"
             r"|\b(?:Bapak|Ibu|Sdr\.?|Sdri\.?|Saudara|Saudari|BAPAK|IBU|SDR\.?)(?=[ \t])"
             r"|\b(?:Tn|Ny|Nn)\.|\bverifikasi[ \t]*\()[ \t]*" + _NAMA_FULL, 0, 1, 0.88, 2, None),
    # jabatan peradilan diikuti nama: "Hakim Anggota Agung Laksana Putra", "Panitera Pengganti Rudi Hartono".
    # Rangkaian jabatan yang ikut tertangkap dipangkas oleh filter_legal_terms.
    ("NAMA", r"\b(?i:Hakim(?:[ \t]+(?:Konstitusi|Ketua|Anggota|Agung))?|Ketua(?:[ \t]+Majelis)?|Panitera(?:[ \t]+Pengganti)?"
             r"|Juru[ \t]+Sita|Advokat|Saksi|Ahli|merangkap[ \t]+Anggota)[ \t]+" + _NAMA_FULL, 0, 1, 0.84, 2, None),
    # nama apa pun yang diikuti gelar akademik ("..., S.H.") -> sinyal kuat walau tanpa label
    ("NAMA", r"(?<![A-Za-z])(" + _GELAR + r"(?:[A-Z][a-z]+|[A-Z]{2,})(?:[ \t]+(?:[A-Z][a-z]+|[A-Z]{2,}|[A-Z]\.)){1,4})"
             r"(?=,[ \t]*" + _DEGREE + r")", 0, 1, 0.86, 2, "nama"),
    # ---- NIK / SSN (NIK boleh berspasi/strip: 3171 0415 0882 0004)
    ("NIK", r"(?<!\d)([1-9]\d{3}[ -]?\d{4}[ -]?\d{4}[ -]?\d{4})(?!\d)", 0, 1, 0.90, 3, "nik"),
    # NIK hasil OCR KTP: huruf mirip angka (O->0, I/l->1, S->5, B->8) setelah label NIK
    ("NIK", r"(?i:\bNIK\b)[ \t]*[:;.]?[ \t]*([0-9OoIlL|SB]{16})(?![0-9A-Za-z])", 0, 1, 0.85, 3, "nik_ocr"),
    ("NIK", r"\b((?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4})\b", 0, 1, 0.90, 3, None),
    # ---- TANGGAL LAHIR (Tanggal Lahir / Tgl Lahir / Tempat/Tgl Lahir / TTL / "lahir pada tanggal")
    ("TGL_LAHIR", r"(?:\b(?:Tempat\s*[/,&]\s*)?(?:Tanggal|Tgl\.?)[ \t]+Lahir[ \t]*:[ \t]*(?:[A-Za-z .]+[,/][ \t]*)?"
                  r"|\bTTL[ \t]*:[ \t]*(?:[A-Za-z .]+[,/][ \t]*)?|\blahir[ \t]+(?:pada[ \t]+)?(?:tanggal[ \t]+)?(?:di[ \t]+[A-Za-z .]+,[ \t]*)?)"
                  r"(\d{1,2}[ \t]*" + _BULAN + r"[ \t]*\d{4}|\d{1,2}[ \t]*[/.\-][ \t]*\d{1,2}[ \t]*[/.\-][ \t]*\d{4})", re.I, 1, 0.92, 3, None),
    # ---- PASPOR
    ("PASPOR", r"(?<![A-Za-z0-9\-])([A-Z]{1,2}\d{7})(?![A-Za-z0-9])", 0, 1, 0.85, 2, None),
    # ---- ALAMAT (case-sensitive: "jalan" di kalimat biasa tidak ikut tersensor)
    ("ALAMAT", r"\b((?:Jl\.|JL\.|Jln\.|JLN\.|Jalan|JALAN|Kp\.|KP\.|Kampung|KAMPUNG|Dusun|DUSUN|Perum\.|PERUM\.|Perumahan|PERUMAHAN"
               r"|Komplek|KOMPLEK|Komp\.|KOMP\.|Gg\.|GG\.)[ \t]*[^\n\r]+)", 0, 1, 0.90, 2, None),
    ("ALAMAT", r"(?i:\bAlamat(?:[ \t]+(?:Rumah|Domisili|Tinggal|KTP|Lengkap|Kantor|Pemohon))?)[ \t]*:[ \t]*([^\n\r]+)", 0, 1, 0.88, 2, None),
    # field alamat di KTP
    ("ALAMAT", r"(?i:\bRT[ \t]*/[ \t]*RW|\bKel(?:urahan)?[ \t]*/[ \t]*Desa|\bKecamatan)[ \t]*:[ \t]*([^\n\r]+)", 0, 1, 0.88, 2, None),
    # ---- REKENING / KARTU KREDIT / NPWP
    ("REKENING", r"(?i:\b(?:Nomor|No\.?)[ \t]*Rek(?:ening)?\.?(?:[ \t]+Bank)?)[ \t]*:[ \t]*(\d[\d\- ]{6,22}\d)", 0, 1, 0.92, 3, None),
    ("KARTU_KREDIT", r"(?<!\d)([2-6]\d{3}([- ])\d{4}\2\d{4}\2\d{4})(?!\d)", 0, 1, 0.93, 3, None),
    ("KARTU_KREDIT", r"kartu kredit[ \t]*(?:nomor[ \t]*)?:?[ \t]*(\d{13,19})(?!\d)", re.I, 1, 0.92, 3, None),
    ("NPWP", r"\b(\d{2}[ \t]?\.[ \t]?\d{3}[ \t]?\.[ \t]?\d{3}[ \t]?\.[ \t]?\d[ \t]?-[ \t]?\d{3}[ \t]?\.[ \t]?\d{3})\b", 0, 1, 0.97, 5, None),
    ("NPWP", r"(?i:\bNPWP)[^\n:]{0,20}:[ \t]*(\d{15,16})(?!\d)", 0, 1, 0.95, 5, None),
    # ---- KESEHATAN
    ("REKAM_MEDIS", r"\b(RM-\d{2,4}-\d{3,8})\b", 0, 1, 0.95, 4, None),
    ("REKAM_MEDIS", r"(?i:\b(?:No(?:mor|\.)?[ \t]*)?(?:Rekam Medis|RM))[ \t]*:[ \t]*([A-Z0-9][A-Z0-9\-/.]{3,})", 0, 1, 0.92, 4, None),
    ("BPJS", r"(?<!\d)(000\d{10})(?!\d)", 0, 1, 0.90, 4, None),
    ("BPJS", r"(?i:\bBPJS)[^\n:]{0,25}:[ \t]*(\d{11,13})(?!\d)", 0, 1, 0.92, 4, None),
    ("DIAGNOSIS", r"\b(?:Diagnos[ia]s?(?:[ \t]+(?:Utama|Sekunder|Kerja|Banding|Akhir))?|Riwayat[ \t]+(?:Penyakit|Diagnosis|Medis))[ \t]*:[ \t]*([^\n\r]+)", re.I, 1, 0.90, 3, None),
    # ---- DIGITAL
    ("IP", r"\b((?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d))\b", 0, 1, 0.95, 3, None),
    ("IP", r"(?<![\w:])((?:[0-9a-fA-F]{1,4}:){1,7}:?(?:[0-9a-fA-F]{1,4}:?){1,7})(?![\w:])", 0, 1, 0.90, 3, "ipv6"),
    ("COOKIE", r"\b(?:Set-)?Cookie[ \t]*:[ \t]*([^\n\r]+)", 0, 1, 0.92, 5, None),
    ("COOKIE", r"\b((?:_ga|_gid|_gat|_fbp|_fbc|_gcl_au|__utm[abcz]|_hjid|_ttp|PHPSESSID|JSESSIONID|ASP\.NET_SessionId|session_?id)=[^;\s]+)", 0, 1, 0.92, 4, None),
    ("SIDIK_JARI", r"\b(?:(?:Template|ID|Hash|Kode)[ \t]+)?(?:Sidik[ \t]+Jari|Fingerprint)(?:[ \t]*\([^)\n]*\))?[ \t]*:[ \t]*([^\s,;()]+)", re.I, 1, 0.92, 4, None),
    ("KATA_SANDI", r"\b(?:Kata[ \t]+Sandi|Password|Passwd|Pwd|PIN)(?:[ \t]+[A-Za-z]+)?[ \t]*[:=][ \t]*(\S+)", re.I, 1, 0.92, 4, None),
    ("API_KEY", r"(\b(?:sk-(?:proj-|live-|test-)?[a-zA-Z0-9]{16,}|AIza[0-9A-Za-z\-_]{20,}|ghp_[a-zA-Z0-9]{20,}|AKIA[0-9A-Z]{16}|xox[abposr]-[A-Za-z0-9-]{10,})\b"
                r"|\bBearer[ \t]+[A-Za-z0-9\-._~+/]{16,}=*)", 0, 1, 0.97, 4, None),
    ("API_KEY", r"\b(?:api[_ -]?key|secret|token|access[_ -]?key)\b[^\n:=]{0,25}[:=][ \t]*([A-Za-z0-9_\-.]{16,})", re.I, 1, 0.90, 4, None),
]

_OCR_DIGIT = str.maketrans({"O": "0", "o": "0", "I": "1", "l": "1", "L": "1", "|": "1", "S": "5", "B": "8"})


def _valid_nik(s: str) -> bool:
    digits = re.sub(r"\D", "", s)
    if len(digits) != 16:
        return False
    prov, dd, mm = int(digits[0:2]), int(digits[6:8]), int(digits[8:10])
    if not 11 <= prov <= 94:
        return False
    if dd > 40:
        dd -= 40            # NIK perempuan: tanggal + 40
    return 1 <= dd <= 31 and 1 <= mm <= 12


def _valid_nik_ocr(s: str) -> bool:
    return sum(c.isdigit() for c in s) >= 12 and _valid_nik(s.translate(_OCR_DIGIT))


def _valid_ipv6(s: str) -> bool:
    return "::" in s or s.count(":") >= 4


_NOT_NAME = {"Mahkamah", "Konstitusi", "Republik", "Indonesia", "Negara", "Undang", "Pasal", "Ayat", "Nomor", "Perkara",
             "Pengadilan", "Kementerian", "Pemerintah", "Presiden", "Jakarta", "Advokat", "Kuasa", "Hukum", "Kantor", "Lembaga"}


def _valid_nama(s: str) -> bool:
    toks = [t for t in re.split(r"[ \t]+", s) if t]
    return not any(t.strip(".,").title() in _NOT_NAME for t in toks)


_VALIDATORS = {"nik": _valid_nik, "nik_ocr": _valid_nik_ocr, "ipv6": _valid_ipv6, "nama": _valid_nama}
_COMPILED_RULES = [(cat, re.compile(p, fl), g, score, prio, _VALIDATORS.get(v))
                   for cat, p, fl, g, score, prio, v in CONTEXT_RULES]


# ---------------------------------------------------------------------------
# 1b. Filter istilah hukum & kelembagaan -> bukan NAMA (tidak diredaksi)
# ---------------------------------------------------------------------------
# Kata yang SELALU istilah hukum/kelembagaan (bukan nama orang). Huruf kecil; dicocokkan tanpa peduli kapital.
LEGAL_WORDS = {
    "mahkamah", "konstitusi", "konstitusional", "inkonstitusional", "undang-undang", "undang", "uud", "uu", "perppu",
    "pasal", "ayat", "huruf", "putusan", "ketetapan", "keputusan", "penetapan", "perkara", "permohonan", "pemohon",
    "termohon", "pemerintah", "presiden", "majelis", "permusyawaratan", "perwakilan", "rakyat", "dewan", "panitera",
    "kepaniteraan", "sekretariat", "sekretaris", "persidangan", "sidang", "pleno", "amar", "petitum", "posita",
    "lembaran", "peraturan", "kitab", "hukum", "pidana", "perdata", "advokat", "pengacara", "jaksa", "kejaksaan",
    "penuntut", "terdakwa", "terpidana", "tersangka", "tergugat", "penggugat", "pengadilan", "kepolisian",
    "kementerian", "menteri", "ketuhanan", "pancasila", "republik", "indonesia", "negara", "pemilihan", "umum",
    "komisi", "yudisial", "kpu", "bawaslu", "dkpp", "dpr", "dpd", "mpr", "mk", "ma", "ky", "polri", "tni", "kuasa",
    "saksi", "ahli", "pihak", "terkait", "tata", "pemilu", "pilkada", "provinsi", "kabupaten", "kota", "gubernur",
    "bupati", "walikota", "kepala", "direktur", "jenderal", "inspektur", "ombudsman", "notaris", "pelapor", "terlapor",
    "pembanding", "terbanding", "pemohon/termohon", "bukti", "mengadili", "menyatakan", "mengabulkan", "menolak",
    "membaca", "mendengar", "memeriksa", "menimbang", "mengingat", "memutuskan", "menetapkan", "keadilan",
}
# Kata yang hanya dianggap jabatan bila berada DI DEPAN nama ("Hakim Arief ...", "Ketua Dewi ...").
# Di belakang tidak dipotong supaya nama seperti "Lukman Hakim" tidak bocor separuh.
LEGAL_LEADING = {"hakim", "ketua", "wakil", "anggota", "yang", "saudara", "saudari", "bapak", "ibu", "sdr", "sdri",
                 "merangkap", "selaku", "oleh", "kepada", "dan", "atau", "para", "pada", "tuan", "nyonya"}
# Rangkaian kata (mengandung kata ambigu seperti "Agung", "Mulia", "Esa") yang utuh dianggap istilah.
LEGAL_PHRASES = [
    "mahkamah agung", "hakim agung", "hakim konstitusi", "hakim ketua", "hakim anggota", "majelis hakim",
    "ketua majelis", "ketua mahkamah", "wakil ketua", "yang mulia", "yang terhormat", "yang maha esa", "maha esa",
    "panitera pengganti", "panitera muda", "juru sita", "kuasa hukum", "pemberi kuasa", "penerima kuasa",
    "pihak terkait", "rapat permusyawaratan hakim", "wakil presiden", "merangkap anggota", "kejaksaan agung",
    "jaksa agung", "hak asasi manusia", "tata negara", "tata usaha negara", "berita negara", "lembaran negara",
    "tambahan lembaran negara", "demi keadilan", "legal standing", "a quo", "erga omnes", "ultra petita",
    "judicial review", "open legal policy", "conditionally unconstitutional", "conditionally constitutional",
    "inkonstitusional bersyarat", "konstitusional bersyarat", "badan pengawas pemilihan umum", "bank indonesia",
    "otoritas jasa keuangan", "badan pemeriksa keuangan",
]
# Awalan organisasi: span yang diawali kata ini = nama badan/organisasi, bukan data pribadi.
ORG_MARKERS = {"perkumpulan", "yayasan", "lembaga", "koperasi", "partai", "organisasi", "asosiasi", "ikatan",
               "persatuan", "himpunan", "serikat", "pt", "cv", "ud", "firma", "kantor", "badan", "komisi", "dewan",
               "majelis", "kementerian", "pemerintah", "universitas", "fakultas", "persekutuan", "lbh", "perusahaan",
               "dinas", "direktorat", "sekretariat", "kepaniteraan", "pengadilan", "kejaksaan", "kepolisian"}
_LEGAL_PHRASE_RX = re.compile(
    r"(?<![A-Za-z])(?:" + "|".join(r"[\s\-]+".join(map(re.escape, p.split())) for p in
                                   sorted(LEGAL_PHRASES, key=len, reverse=True)) + r")(?![A-Za-z])", re.I)
_DEGREE_TOKEN = re.compile(r"(?:[A-Za-z]{1,4}\.)+[A-Za-z]{0,4}\.?,?")


def add_legal_terms(words=(), phrases=(), org_markers=()):
    """Tambah istilah sendiri, mis. add_legal_terms(words=["Kepaniteraan"], phrases=["Sekretaris Jenderal MK"]).
    Kata/frasa ini tidak akan pernah dianggap NAMA. Berlaku untuk dokumen yang dianalisis setelahnya."""
    global _LEGAL_PHRASE_RX
    LEGAL_WORDS.update(w.lower() for w in words)
    ORG_MARKERS.update(w.lower() for w in org_markers)
    LEGAL_PHRASES.extend(p.lower() for p in phrases if p.lower() not in LEGAL_PHRASES)
    _LEGAL_PHRASE_RX = re.compile(
        r"(?<![A-Za-z])(?:" + "|".join(r"[\s\-]+".join(map(re.escape, p.split())) for p in
                                       sorted(LEGAL_PHRASES, key=len, reverse=True)) + r")(?![A-Za-z])", re.I)


def _is_legal_word(tok: str) -> bool:
    w = tok.strip(".,;:()[]\"'’").lower()
    return w in LEGAL_WORDS or (bool(w) and all(p in LEGAL_WORDS for p in w.split("-") if p))


def filter_legal_terms(text: str, spans: list) -> list:
    """Buang/pangkas span NAMA yang berisi istilah hukum:
    - 'Presiden', 'Pemohon', 'Ketua Majelis', 'Majelis Permusyawaratan Rakyat' -> dibuang
    - 'Hakim Konstitusi Arief Wicaksono' -> dipangkas jadi 'Arief Wicaksono' (nama tetap diredaksi)
    - 'Perkumpulan Bantuan Hukum ...' -> dibuang (organisasi, bukan data pribadi)
    - 'S.H., M.H.' hasil NER -> dibuang (gelar saja)
    Span manual (ditambah petugas di HITL) tidak pernah diubah."""
    out = []
    for sp in spans:
        cat, s, e, src = sp[0], sp[1], sp[2], sp[4]
        if cat != "NAMA" or src == "manual":
            out.append(sp)
            continue
        seg = text[s:e]
        # frasa dicari di jendela sekitar span: "PANITERA | PENGGANTI" tetap dikenali walau span hanya "PENGGANTI"
        w0 = max(0, s - 40)
        phrase = [(m.start() + w0, m.end() + w0) for m in _LEGAL_PHRASE_RX.finditer(text[w0:e + 40])]
        toks = [(m.start() + s, m.end() + s, m.group(0)) for m in re.finditer(r"[^\s]+", seg)]

        # tepat setelah label "Nama :" / "Pemohon :" -> isi field adalah nama; kata ambigu ("Hakim") jangan dipotong
        after_label = text[:s].rstrip(" \t").endswith((":", "："))

        # 'Nama: Hakim Ainul Yaqin' adalah nama, bukan jabatan.
        # Kecualikan nama organisasi yang secara eksplisit menggunakan prefiks lembaga.
        label_context = text[max(0, s - 90):s]
        if re.search(r"(?i)\bnama(?:\s+(?:lengkap|pemohon|termohon|pasien|nasabah|saksi|ahli))?\s*[:：]\s*$", label_context):
            prefix = toks[0][2].strip(".,;:()[]\"'’").lower() if toks else ""
            if prefix not in ORG_MARKERS:
                out.append(sp)
                continue


        def legal(t, leading):
            a, z, w = t
            if any(pa <= a and z <= pz for pa, pz in phrase) or _is_legal_word(w):
                return True
            return leading and not after_label and w.strip(".,").lower() in LEGAL_LEADING
        while toks and (legal(toks[0], True) or _DEGREE_TOKEN.fullmatch(toks[0][2]) and len(toks) > 1 and
                        all(_DEGREE_TOKEN.fullmatch(t[2]) or legal(t, True) for t in toks)):
            toks.pop(0)
        # Jangan pangkas 'Hakim' pada nama 'Budi Hakim' atau 'Putusan' sebagai marga.
        # Jika tersisa token non-hukum, pertahankan seluruh suffix.
        if toks and all(legal(t, False) for t in toks):
            toks.clear()
        if not toks:
            continue
        if toks[0][2].strip(".,").lower() in ORG_MARKERS:
            continue
        # sisa token harus memuat minimal satu kata nama (bukan gelar, bukan istilah)
        if not any(not _DEGREE_TOKEN.fullmatch(t[2]) and not legal(t, False) and any(c.isalpha() for c in t[2])
                   for t in toks):
            continue
        ns, ne = toks[0][0], toks[-1][1]
        while ne > ns and text[ne - 1] in ",;:":
            ne -= 1
        out.append((cat, ns, ne) + tuple(sp[3:]))
    return out


def scan_context_rules(text: str) -> list[tuple]:
    """Jalankan aturan konteks berbasis `re`. Hasil: (kategori, start, end, skor, 'rule', prioritas)."""
    out = []
    for cat, rx, g, score, prio, valid in _COMPILED_RULES:
        for m in rx.finditer(text):
            raw = m.group(g)
            if not raw:
                continue
            lead = len(raw) - len(raw.lstrip())
            val = re.sub(r"[,;]+$", "", raw.strip())
            if not val or (valid and not valid(val)):
                continue
            s = m.start(g) + lead
            out.append((cat, s, s + len(val), score, "rule", prio))
    return out


class RegexEngine:
    def __init__(self):
        # Hyperscan tidak mendukung semua lookaround. Kompilasi pola yang
        # kompatibel di Hyperscan; sisanya tetap di Python re tanpa kehilangan
        # deteksi. Jika Hyperscan tak tersedia, semua pola menggunakan re.
        self.backend = "re"
        self.compiled = [re.compile(p, re.M) for _, p, _ in REGEX_PATTERNS]
        self._fallback_ids = list(range(len(REGEX_PATTERNS)))
        try:
            import hyperscan as hs
            self._hs = hs
            flag = hs.HS_FLAG_SOM_LEFTMOST | hs.HS_FLAG_UTF8 | hs.HS_FLAG_MULTILINE
            compiled_ids = []
            for i, (_, pattern, _) in enumerate(REGEX_PATTERNS):
                try:
                    # Uji terpisah: satu regex lookbehind tidak boleh membuat
                    # seluruh basis data jatuh ke fallback lambat.
                    check = hs.Database()
                    check.compile(expressions=[pattern.encode()], ids=[i],
                                  elements=1, flags=[flag])
                    compiled_ids.append(i)
                except Exception:
                    continue
            if compiled_ids:
                database = hs.Database()
                database.compile(
                    expressions=[REGEX_PATTERNS[i][1].encode() for i in compiled_ids],
                    ids=compiled_ids,
                    elements=len(compiled_ids),
                    flags=[flag] * len(compiled_ids),
                )
                self.db = database
                self._fallback_ids = [i for i in self._fallback_ids if i not in compiled_ids]
                self.backend = "hyperscan"
        except Exception:
            self.backend = "re"
            self._fallback_ids = list(range(len(REGEX_PATTERNS)))

    def _scratch(self):
        # Hyperscan: satu scratch hanya boleh dipakai satu scan dalam satu waktu -> buat per thread.
        # Tanpa ini, dua dokumen yang diproses bersamaan memicu ScratchInUseError.
        tls = self.__dict__.setdefault("_tls", threading.local())
        if not hasattr(tls, "scratch"):
            tls.scratch = self._hs.Scratch(self.db)
        return tls.scratch

    def scan(self, text: str) -> list[tuple]:
        hits: dict[tuple[int, int], int] = {}      # (pattern_id, start) -> end terpanjang
        if self.backend == "hyperscan":
            data = text.encode("utf-8")

            def on_match(pid, s, e, flags, ctx):
                k = (pid, s)
                if hits.get(k, -1) < e:
                    hits[k] = e
            self.db.scan(data, match_event_handler=on_match, scratch=self._scratch())
            if len(data) != len(text):              # ada karakter non-ASCII -> konversi offset byte->char
                b2c = np.zeros(len(data) + 1, dtype=np.int64)
                pos = 0
                for ci, ch in enumerate(text):
                    n = len(ch.encode("utf-8"))
                    b2c[pos:pos + n] = ci
                    pos += n
                b2c[len(data)] = len(text)
                conv = lambda b: int(b2c[b])
            else:
                conv = lambda b: b
            raw = [(pid, conv(s), conv(e)) for (pid, s), e in hits.items()]
            raw += [(pid, m.start(), m.end()) for pid in self._fallback_ids
                    for m in self.compiled[pid].finditer(text)]
        else:
            raw = [(pid, m.start(), m.end()) for pid, rx in enumerate(self.compiled)
                   for m in rx.finditer(text)]

        out = []
        for pid, s, e in raw:
            cat, _, score = REGEX_PATTERNS[pid]
            # rapikan delimiter yang ikut ter-match: sisakan karakter PII saja
            if cat != "EMAIL":
                while s < e and not (text[s].isdigit() or text[s] in "+("):
                    s += 1
                while e > s and not text[e - 1].isdigit():
                    e -= 1
            val = text[s:e]
            if cat == "NIK" and not _valid_nik(val):
                continue
            # pola skor rendah (NPWP 15 digit polos) kalah dari semua aturan berlabel yang tumpang tindih
            out.append((cat, s, e, score, "regex", CAT_PRIORITY.get(cat, 3) if score >= 0.7 else 1))
        out += scan_context_rules(text)
        return out


# ---------------------------------------------------------------------------
# 2. NER IndoBERT -> ONNX -> kuantisasi INT8 dinamis (AVX2)
# ---------------------------------------------------------------------------
_ACRONYMS = {"NIK", "NPWP", "KTP", "BPJS", "RT", "RW", "PT", "CV", "UD", "TBK", "SH", "MH", "NO", "TTL", "WNI", "WNA", "HP",
             "KK", "SIM", "RI", "MK", "UUD", "PUU", "DKI", "KEL", "KEC", "RM", "IP", "PIN", "API", "ID", "BCA", "BRI", "BNI"}
_TITLE_ONLY = re.compile(r"(?:[A-Za-z]{1,4}\.)+[A-Za-z]{0,4}\.?")


def _ner_ok(val: str) -> bool:
    """Saring hasil NER yang jelas bukan nama: huruf kecil, gelar saja (S.H.), akronim, atau kata lembaga."""
    v = val.strip()
    if len(v) < 3 or not v[0].isupper() or _TITLE_ONLY.fullmatch(v) or v.upper() in _ACRONYMS:
        return False
    toks = [t.strip(".,") for t in v.split()]
    if all(t.title() in _NOT_NAME or t.upper() in _ACRONYMS for t in toks):
        return False
    return any(len(t) >= 3 and t[0].isupper() for t in toks)


class NEREngine:
    """Ekspor sekali (cold start), lalu inference murni onnxruntime + tokenizer cepat."""

    def __init__(self, model_id: str = NER_MODEL_ID, out_dir: str = NER_DIR, threads: int | None = None):
        import onnxruntime as ort
        from transformers import AutoTokenizer, AutoConfig
        self.model_id = model_id
        q_path = os.path.join(out_dir, "model.int8.onnx")
        if not os.path.exists(q_path):
            self._export_and_quantize(model_id, out_dir)
        self.tok = AutoTokenizer.from_pretrained(out_dir)
        cfg = AutoConfig.from_pretrained(out_dir)
        self.id2label = {int(k): v for k, v in cfg.id2label.items()}
        so = ort.SessionOptions()
        so.graph_optimization_level = ort.GraphOptimizationLevel.ORT_ENABLE_ALL
        so.intra_op_num_threads = threads or os.cpu_count() or 2
        so.add_session_config_entry("session.intra_op.allow_spinning", "0")   # jangan bakar CPU saat idle
        self.sess = ort.InferenceSession(q_path, so, providers=["CPUExecutionProvider"])
        self.input_names = {i.name for i in self.sess.get_inputs()}
        self.per_ids = {i for i, l in self.id2label.items() if l.endswith("PER")}

    @staticmethod
    def _export_and_quantize(model_id: str, out_dir: str):
        import torch
        from transformers import AutoTokenizer, AutoModelForTokenClassification
        from onnxruntime.quantization import quantize_dynamic, QuantType
        os.makedirs(out_dir, exist_ok=True)
        tok = AutoTokenizer.from_pretrained(model_id)
        model = AutoModelForTokenClassification.from_pretrained(model_id).eval()
        tok.save_pretrained(out_dir)
        model.config.save_pretrained(out_dir)
        dummy = tok(["Budi Santoso tinggal di Jakarta"], return_tensors="pt")
        fp32 = os.path.join(out_dir, "model.fp32.onnx")
        args = (dummy["input_ids"], dummy["attention_mask"], dummy["token_type_ids"])
        names = ["input_ids", "attention_mask", "token_type_ids"]
        axes = {n: {0: "batch", 1: "seq"} for n in names} | {"logits": {0: "batch", 1: "seq"}}
        with torch.no_grad():
            try:
                torch.onnx.export(model, args, fp32, input_names=names, output_names=["logits"],
                                  dynamic_axes=axes, opset_version=17, dynamo=False)
            except TypeError:
                torch.onnx.export(model, args, fp32, input_names=names, output_names=["logits"],
                                  dynamic_axes=axes, opset_version=17)
        quantize_dynamic(fp32, os.path.join(out_dir, "model.int8.onnx"), weight_type=QuantType.QInt8)
        os.remove(fp32)
        del model
        gc.collect()

    @staticmethod
    def _candidate(line: str) -> bool:
        # kirim baris yang punya kata berawalan kapital (Title Case maupun ALL-CAPS); baris huruf kecil semua
        # tidak mungkin memuat nama -> dilewati supaya inference hemat
        for m in re.finditer(r"\b[A-Z][A-Za-z]{2,}", line):
            w = m.group(0)
            if w.upper() not in _ACRONYMS and w.title() not in _NOT_NAME:
                return True
        return False

    @staticmethod
    def _norm_case(s: str) -> str:
        # IndoBERT dilatih pada teks Title Case -> nama ALL-CAPS ("BUDI SANTOSO") dinormalisasi dulu.
        # Akronim (NIK, NPWP, RT, ...) TIDAK diubah supaya tidak dikira nama. Panjang string tetap sama.
        def repl(m):
            w = m.group(0)
            if w in _ACRONYMS:
                return w
            t = w.title()
            return t if len(t) == len(w) else w
        return re.sub(r"\b[A-Z]{3,}\b", repl, s)

    def predict(self, text: str, max_chars: int = 480, batch_size: int = 32) -> list[tuple[str, int, int, float, str]]:
        # bangun chunk dari baris unik yang kandidat
        chunks: list[tuple[int, str]] = []       # (offset global, teks chunk)
        seen: dict[str, list[int]] = {}
        pos = 0
        for line in text.split("\n"):
            if line.strip() and self._candidate(line):
                seen.setdefault(line, []).append(pos)
            pos += len(line) + 1
        uniq = list(seen.keys())
        buf, buf_lines = "", []
        for ln in uniq:
            if buf and len(buf) + len(ln) + 1 > max_chars:
                chunks.append((buf, buf_lines)); buf, buf_lines = "", []
            buf_lines.append((len(buf) + (1 if buf else 0), ln))
            buf = f"{buf}\n{ln}" if buf else ln
        if buf:
            chunks.append((buf, buf_lines))

        chunks.sort(key=lambda c: len(c[0]))                 # batch berisi chunk sepanjang mirip -> padding minim
        spans_local: list[tuple[str, int, int, float]] = []   # (line, s, e, score) relatif terhadap baris
        for b in range(0, len(chunks), batch_size):
            batch = chunks[b:b + batch_size]
            enc = self.tok([self._norm_case(c[0]) for c in batch], return_offsets_mapping=True, truncation=True,
                           max_length=256, padding=True, return_tensors="np")
            feeds = {k: enc[k].astype(np.int64) for k in ("input_ids", "attention_mask", "token_type_ids")
                     if k in self.input_names}
            logits = self.sess.run(None, feeds)[0]
            probs = np.exp(logits - logits.max(-1, keepdims=True))
            probs /= probs.sum(-1, keepdims=True)
            labels = probs.argmax(-1)
            for bi, (ctext, lines) in enumerate(batch):
                offs = enc["offset_mapping"][bi]
                cur = None
                for ti, (cs, ce) in enumerate(offs):
                    if ce <= cs:
                        continue
                    lab = self.id2label[int(labels[bi, ti])]
                    p = float(probs[bi, ti, labels[bi, ti]])
                    if lab.endswith("PER") and (lab.startswith("I-") and cur and cs - cur[1] <= 1 or
                                                cur and lab.startswith("B-") and cs == cur[1]):
                        cur = [cur[0], ce, min(cur[2], p)]      # lanjutkan entitas (subword / I-)
                    elif lab == "B-PER" or (lab == "I-PER" and cur is None):
                        if cur: spans_local.append((ctext, *cur))
                        cur = [cs, ce, p]
                    else:
                        if cur: spans_local.append((ctext, *cur)); cur = None
                if cur:
                    spans_local.append((ctext, *cur))
        # petakan chunk -> baris -> offset global (semua kemunculan baris yang sama)
        chunk_lines = {c[0]: c[1] for c in chunks}
        out = []
        for ctext, s, e, p in spans_local:
            for loff, ln in chunk_lines[ctext]:
                if loff <= s and e <= loff + len(ln):
                    for g in seen[ln]:
                        a, z = g + s - loff, g + e - loff
                        val = text[a:z]
                        # harus kata utuh: "OHON" dari "PEMOHON" (potongan subword) ditolak
                        if (a > 0 and text[a - 1].isalnum()) or (z < len(text) and text[z].isalnum()):
                            continue
                        if _ner_ok(val):
                            out.append(("NAMA", g + s - loff, g + e - loff, round(p, 3), "ner", 1))
        return out


# ---------------------------------------------------------------------------
# 3. Detector hibrida + resolusi overlap
# ---------------------------------------------------------------------------
class HybridDetector:
    def __init__(self, use_ner: bool = True):
        self.regex = RegexEngine()
        self.ner = None
        if use_ner:
            try:
                # ONNXRuntime sebaiknya tidak memakai seluruh vCPU host untuk
                # tiap task; hormati batas thread per worker.
                self.ner = NEREngine(threads=max(1, int(os.environ.get("PII_NER_THREADS", "4"))))
            except Exception as e:
                print("[HybridDetector] NER tidak tersedia")

    def detect_raw(self, text: str, timings: dict | None = None) -> list:
        """NER (onnxruntime, melepas GIL) dijalankan di thread pool, regex+aturan konteks di thread pemanggil.
        Thread NER tidak dibatasi jumlah core-nya (beda dengan membagi intra_op_num_threads)."""
        from concurrent.futures import ThreadPoolExecutor
        if not hasattr(self, "_pool"):
            self._pool = ThreadPoolExecutor(max_workers=4, thread_name_prefix="pii_ner")
        t0 = _now()
        fut = None
        if self.ner is not None and len(text) > 2000:        # teks pendek: overhead thread > manfaat
            def _ner():
                t = _now(); r = self.ner.predict(text); return r, (_now() - t) * 1000
            fut = self._pool.submit(_ner)
        spans = self.regex.scan(text)
        t1 = _now()
        if fut is not None:
            ner_spans, ner_ms = fut.result()
        elif self.ner is not None:
            ner_spans = self.ner.predict(text); ner_ms = (_now() - t1) * 1000
        else:
            ner_spans, ner_ms = [], 0.0
        if timings is not None:
            timings["detect_regex_ms"] = (t1 - t0) * 1000
            timings["detect_ner_ms"] = ner_ms
            timings["detect_wall_ms"] = (_now() - t0) * 1000
        return spans + ner_spans

    def detect(self, text: str, timings: dict | None = None) -> list[tuple[str, int, int, float, str]]:
        return resolve_overlaps(filter_legal_dictionary(text, filter_legal_terms(text, self.detect_raw(text, timings))))


def resolve_overlaps(spans):
    """Gabungkan span tumpang tindih. Urutan menang: manual > prioritas jenis (elemen ke-6) > sumber
    (regex > rule > ner) > skor > terpanjang. Jadi NER tidak bisa 'memotong' email/NIK, dan NPWP berlabel
    mengalahkan NIK pada angka 16 digit yang sama."""
    rank = {"regex": 1, "rule": 2, "propagate": 3, "ner": 4}
    prio = lambda x: x[5] if len(x) > 5 else 3

    def key(x):
        return (0 if x[4] == "manual" else 1, -prio(x), rank.get(x[4], 9), -x[3], -(x[2] - x[1]))
    taken: list[tuple] = []
    for sp in sorted(spans, key=key):
        if all(sp[2] <= t[1] or sp[1] >= t[2] for t in taken):
            taken.append(sp)
    return sorted(taken, key=lambda x: x[1])


# ---------------------------------------------------------------------------
# 4. Representasi dokumen: teks gabungan + unit lokasi
# ---------------------------------------------------------------------------
@dataclass
class Unit:
    start: int
    end: int
    ref: Any            # PDF/OCR: (page, rect, ...) ; DOCX: (part, idx) ; XLSX: (sheet, coord, kind)


@dataclass
class ExtractedDoc:
    fmt: str
    text: str
    units: list[Unit]
    pages: int = 1
    meta: dict = field(default_factory=dict)


class _Builder:
    def __init__(self):
        self.parts: list[str] = []
        self.units: list[Unit] = []
        self.n = 0

    def add(self, s: str, ref=None, sep: str = ""):
        if sep:
            self.parts.append(sep); self.n += len(sep)
        if ref is not None:
            self.units.append(Unit(self.n, self.n + len(s), ref))
        self.parts.append(s); self.n += len(s)

    def build(self):
        return "".join(self.parts), self.units


def detect_format(filename: str, data: bytes) -> str:
    ext = os.path.splitext(filename.lower())[1]
    if ext in (".txt", ".csv", ".log", ".md"):
        return "txt"
    if ext == ".pdf" or data[:5] == b"%PDF-":
        return "pdf"
    if ext in (".png", ".jpg", ".jpeg", ".bmp", ".tif", ".tiff", ".webp"):
        return "image"
    if ext == ".docx":
        return "docx"
    if ext in (".xlsx", ".xlsm"):
        return "xlsx"
    raise ValueError(f"Format tidak didukung: {ext}")


# ---------------------------------------------------------------------------
# OCR: pool beberapa engine RapidOCR yang jalan paralel (CPU) atau di GPU (CUDA)
# ---------------------------------------------------------------------------
# Catatan versi: rapidocr-onnxruntime 1.2.3 (yang terpasang di Python 3.13) error KeyError 'model_path' bila diberi
# det_use_cuda=True. Karena itu sesi ONNX dibangun ulang manual -> berlaku untuk versi lama maupun baru.
_OCR_POOL = None          # queue.Queue berisi engine
_OCR_INFO: dict = {}


def _ocr_session_holders(engine):
    import onnxruntime as ort
    for comp in vars(engine).values():
        if not hasattr(comp, "__dict__"):
            continue
        for holder in vars(comp).values():
            if isinstance(getattr(holder, "session", None), ort.InferenceSession):
                yield holder


def _make_ocr_engine(providers, threads: int):
    import onnxruntime as ort
    from rapidocr_onnxruntime import RapidOCR
    eng = RapidOCR(use_angle_cls=os.environ.get("PII_OCR_CLS", "0") == "1")   # dokumen tegak -> klasifikasi sudut dilewati
    for holder in _ocr_session_holders(eng):
        old = holder.session
        so = ort.SessionOptions()
        so.intra_op_num_threads = threads
        so.inter_op_num_threads = 1
        # arena memori OFF (bawaan RapidOCR): tanpa ini RAM membengkak +1,6 GB untuk 50 hal. dan tidak pernah turun.
        # PII_OCR_ARENA=1 -> OCR berulang ~13% lebih cepat, cocok untuk runtime high-RAM.
        so.enable_cpu_mem_arena = os.environ.get("PII_OCR_ARENA", "0") == "1"
        so.graph_optimization_level = ort.GraphOptimizationLevel.ORT_ENABLE_ALL
        so.add_session_config_entry("session.intra_op.allow_spinning", "0")
        holder.session = ort.InferenceSession(old._model_path, so, providers=providers)
    return eng


def init_ocr(workers: int | None = None):
    """Siapkan pool OCR. GPU dipakai otomatis bila onnxruntime-gpu + CUDA tersedia (PII_OCR_CUDA=0 untuk mematikan)."""
    global _OCR_POOL, _OCR_INFO
    import queue
    import onnxruntime as ort
    cpu = os.cpu_count() or 2
    use_cuda = os.environ.get("PII_OCR_CUDA", "auto") != "0" and "CUDAExecutionProvider" in ort.get_available_providers()
    if use_cuda:
        providers = [("CUDAExecutionProvider", {"device_id": 0, "cudnn_conv_algo_search": "HEURISTIC",
                                                "arena_extend_strategy": "kSameAsRequested"}), "CPUExecutionProvider"]
        n = workers or int(os.environ.get("PII_OCR_WORKERS", "2"))
        threads = max(1, cpu // n)
    else:
        providers = ["CPUExecutionProvider"]
        n = workers or int(os.environ.get("PII_OCR_WORKERS", "0")) or max(1, min(4, cpu))
        threads = max(1, cpu // n)
    q = queue.Queue()
    engines = []
    for _ in range(n):
        try:
            e = _make_ocr_engine(providers, threads)
        except Exception as ex:            # CUDA gagal -> jatuh ke CPU, jangan hentikan pipeline
            print("[OCR] GPU tidak tersedia, beralih ke CPU")
            providers, use_cuda = ["CPUExecutionProvider"], False
            e = _make_ocr_engine(providers, threads)
        engines.append(e)
        q.put(e)
    actual = next(_ocr_session_holders(engines[0])).session.get_providers()
    _OCR_POOL = q
    _OCR_INFO = {"device": "GPU" if "CUDAExecutionProvider" in actual else "CPU", "workers": n, "threads_per_worker": threads}
    return _OCR_INFO


def get_ocr():
    """Kompatibilitas: kembalikan info pool (dan siapkan bila belum)."""
    if _OCR_POOL is None:
        init_ocr()
    return _OCR_INFO


def _ocr_boxes(img_np) -> list[tuple[str, list[float]]]:
    if _OCR_POOL is None:
        init_ocr()
    eng = _OCR_POOL.get()
    try:
        res, _ = eng(img_np)
    finally:
        _OCR_POOL.put(eng)
    out = []
    for box, txt, conf in res or []:
        xs = [p[0] for p in box]; ys = [p[1] for p in box]
        out.append((txt, [min(xs), min(ys), max(xs), max(ys)]))
    return out


def _group_lines(boxes) -> list[list[tuple[str, list[float]]]]:
    """Gabungkan kotak OCR yang sejajar secara vertikal jadi satu baris visual.
    OCR memecah 'No. Rekening' dan ': 1240009876543' jadi 2 kotak; tanpa digabung, aturan label->nilai gagal."""
    lines: list[dict] = []
    for txt, r in sorted(boxes, key=lambda b: (b[1][1] + b[1][3]) / 2):
        cy, h = (r[1] + r[3]) / 2, r[3] - r[1]
        for ln in lines:
            if abs(cy - ln["cy"]) <= 0.5 * min(h, ln["h"]):
                ln["boxes"].append((txt, r)); ln["cy"] = (ln["cy"] + cy) / 2; ln["h"] = max(ln["h"], h)
                break
        else:
            lines.append({"cy": cy, "h": h, "boxes": [(txt, r)]})
    return [sorted(ln["boxes"], key=lambda b: b[1][0]) for ln in sorted(lines, key=lambda l: l["cy"])]


def _ocr_lines(img_np) -> list[tuple[str, list[float]]]:
    """Kompatibel versi lama: satu entri per baris visual -> (teks baris, bbox baris)."""
    out = []
    for ln in _group_lines(_ocr_boxes(img_np)):
        r = [min(b[1][0] for b in ln), min(b[1][1] for b in ln), max(b[1][2] for b in ln), max(b[1][3] for b in ln)]
        out.append((" ".join(b[0] for b in ln), r))
    return out


def _ocr_many(images: list) -> list:
    """OCR banyak gambar sekaligus memakai pool -> list hasil _ocr_boxes sesuai urutan."""
    from concurrent.futures import ThreadPoolExecutor
    if _OCR_POOL is None:
        init_ocr()
    if len(images) <= 1:
        return [_ocr_boxes(im) for im in images]
    with ThreadPoolExecutor(_OCR_POOL.qsize() or 1) as ex:
        return list(ex.map(_ocr_boxes, images))


def _add_ocr_lines(b, boxes, pno, zoom, ox=0.0, oy=0.0):
    """Tulis hasil OCR (sudah dikelompokkan per baris) ke builder; satu unit per kotak (bbox tetap presisi)."""
    prev = ""
    for ln in _group_lines(boxes):
        for i, (txt, r) in enumerate(ln):
            rr = [ox + r[0] / zoom, oy + r[1] / zoom, ox + r[2] / zoom, oy + r[3] / zoom]
            if i:
                sep = " "
            elif not b.n:
                sep = ""
            elif prev.endswith((",", "-")) and not _NEW_FIELD.match(txt):
                sep = " "                       # alamat terbungkus 2 baris -> satu baris logis
            else:
                sep = "\n"
            b.add(txt, ("ocrline", pno, rr), sep=sep)
            prev = txt


# ---- TXT
def extract_txt(data: bytes) -> ExtractedDoc:
    for enc in ("utf-8", "utf-16", "latin-1"):
        try:
            text = data.decode(enc); break
        except UnicodeDecodeError:
            continue
    return ExtractedDoc("txt", text, [Unit(0, len(text), ("txt",))], meta={"encoding": enc})


# ---- PDF: perbaikan file rusak HANYA bila perlu (dulu selalu ditulis ulang -> +1-2 dtk untuk 25 MB)
def _clean_broken_xref(pdf):
    for xref in range(1, pdf.xref_length()):
        try:
            _ = pdf.xref_object(xref)
        except Exception:
            try:
                pdf.update_object(xref, "<<>>")
            except Exception:
                pass


def _repair_pdf_bytes(data: bytes) -> bytes:
    import pikepdf
    try:
        with pikepdf.open(io.BytesIO(data)) as p:
            bio = io.BytesIO()
            p.save(bio)
            return bio.getvalue()
    except Exception:
        return data


def _open_pdf(data: bytes):
    """-> (fitz.Document, bytes yang dipakai). Jalur cepat untuk PDF sehat; perbaikan pikepdf untuk xref rusak."""
    import fitz
    try:
        d = fitz.open(stream=data, filetype="pdf")
        if not d.is_repaired:
            return d, data
        d.close()
    except Exception:
        pass
    data = _repair_pdf_bytes(data)
    d = fitz.open(stream=data, filetype="pdf")
    _clean_broken_xref(d)
    return d, data


OCR_IMG_MIN_FRAC = 0.02      # gambar < 2% luas halaman (logo, stempel kecil) tidak di-OCR
OCR_IMG_MIN_SIDE = 60        # pt
OCR_IMG_ZOOM_MAX = 3.0
OCR_IMG_TEXTLIKE = float(os.environ.get("PII_OCR_TEXTLIKE", "0.55"))   # 0 = OCR semua gambar besar


def _textlike_score(page, bbox) -> float:
    """Skor cepat (~20 ms) apakah gambar berisi dokumen/teks: porsi 2 tingkat keabuan dominan pada thumbnail.
    Kertas/KTP/scan ~0,85-0,95; foto ~0,3-0,5. Foto tanpa teks tidak perlu di-OCR."""
    import fitz
    z = min(1.0, 220 / max(bbox.width, bbox.height))
    pix = page.get_pixmap(matrix=fitz.Matrix(z, z), clip=bbox, colorspace=fitz.csGRAY)
    g = np.frombuffer(pix.samples, np.uint8)
    h = np.bincount(g // 16, minlength=16) / max(g.size, 1)
    return float(np.sort(h)[-2:].sum())
_NEW_FIELD = re.compile(r"^(?:Nama|NIK|NPWP|Tempat|Tanggal|Tgl|TTL|No\.?|Nomor|Paspor|Alamat|Rekening|Kartu|BPJS|Diagnosis|"
                        r"Riwayat|Email|E-mail|Telp|Telepon|HP|Pemohon|Termohon|Kuasa|Saksi)\b", re.I)


def _pix_to_np(pix):
    return np.frombuffer(pix.samples, dtype=np.uint8).reshape(pix.height, pix.width, pix.n)[:, :, :3].copy()


def plan_pdf_ocr(doc) -> tuple[dict, list]:
    """Tentukan apa yang perlu di-OCR. -> (words per halaman, jobs [(pno, clip|None, zoom)])
    - halaman tanpa text layer -> OCR satu halaman penuh
    - halaman digital yang memuat gambar besar TANPA teks di atasnya (lampiran KTP, foto surat) -> OCR area gambar saja
    - gambar yang sudah tertutup text layer (PDF scan yang searchable) -> tidak di-OCR ulang"""
    import fitz
    words_by_page, jobs = {}, []
    for pno, page in enumerate(doc):
        words = page.get_text("words", sort=True)
        words_by_page[pno] = words
        if not words:
            jobs.append((pno, None, OCR_ZOOM))
            continue
        parea = page.rect.get_area()
        seen = set()
        for info in page.get_image_info():          # xrefs=True menghitung digest gambar -> 1,3 dtk ekstra di 25 MB
            bbox = fitz.Rect(info["bbox"]) & page.rect
            if bbox.is_empty or bbox.get_area() < OCR_IMG_MIN_FRAC * parea or min(bbox.width, bbox.height) < OCR_IMG_MIN_SIDE:
                continue
            key = tuple(round(v) for v in bbox)
            if key in seen:
                continue
            seen.add(key)
            inside = sum(1 for w in words if bbox.contains(fitz.Point((w[0] + w[2]) / 2, (w[1] + w[3]) / 2)))
            if inside >= 3:
                continue
            if OCR_IMG_TEXTLIKE and _textlike_score(page, bbox) < OCR_IMG_TEXTLIKE:
                continue
            native = (info.get("width") or 0) / max(bbox.width, 1)
            jobs.append((pno, bbox, float(min(OCR_IMG_ZOOM_MAX, max(OCR_ZOOM, native)))))
    return words_by_page, jobs


def _render_jobs(doc, jobs):
    import fitz
    for pno, clip, z in jobs:
        page = doc[pno]
        pix = page.get_pixmap(matrix=fitz.Matrix(z, z), clip=clip) if clip is not None else \
            page.get_pixmap(matrix=fitz.Matrix(z, z))
        yield _pix_to_np(pix)


def _ocr_jobs(doc, jobs) -> list:
    """Render di thread utama (MuPDF tidak thread-safe) sambil OCR berjalan paralel di pool."""
    from concurrent.futures import ThreadPoolExecutor
    if not jobs:
        return []
    if _OCR_POOL is None:
        init_ocr()
    with ThreadPoolExecutor(max(1, _OCR_POOL.qsize())) as ex:
        futs = [ex.submit(_ocr_boxes, img) for img in _render_jobs(doc, jobs)]
        return [f.result() for f in futs]


def _build_pdf_text(n_pages: int, words_by_page: dict, ocr_by_page: dict):
    """Susun teks dokumen. -> (text, units, ranges) ; ranges[p] = (awal_kata, akhir_kata, awal_ocr, akhir_ocr)."""
    b = _Builder()
    ranges = {}
    for pno in range(n_pages):
        ws = b.n
        last_line, last_text = None, ""
        for w in words_by_page[pno]:
            x0, y0, x1, y1, wt, blk, ln, _ = w
            key = (blk, ln)
            if b.n == 0:
                sep = ""
            elif key == last_line:
                sep = " "
            elif last_line is not None and last_text.endswith((",", "-")) and not _NEW_FIELD.match(wt):
                sep = " "
            else:
                sep = "\n"
            b.add(wt, ("pdfword", pno, [x0, y0, x1, y1]), sep=sep)
            last_line, last_text = key, wt
        we = b.n
        for clip, z, boxes in ocr_by_page.get(pno, []):
            ox, oy = (clip.x0, clip.y0) if clip is not None else (0.0, 0.0)
            _add_ocr_lines(b, boxes, pno, z, ox, oy)
        ranges[pno] = (ws, we, we, b.n)
        b.add("", None, sep="\n")
    text, units = b.build()
    return text, units, ranges


def _map_spans(spans, src_blocks, dst_blocks):
    """Geser offset span dari teks sumber ke teks akhir per blok halaman. Span lintas blok dikembalikan terpisah."""
    out, lost = [], []
    for sp in spans:
        s, e = sp[1], sp[2]
        for (a, z), (a2, _) in zip(src_blocks, dst_blocks):
            if a <= s and e <= z:
                out.append((sp[0], s - a + a2, e - a + a2) + tuple(sp[3:]))
                break
        else:
            lost.append(sp)
    return out, lost


def analyze_pdf_pipelined(data: bytes, detector, timings: dict):
    """PARALEL PIPELINE: deteksi (regex + aturan + IndoBERT) atas teks halaman digital berjalan
    BERSAMAAN dengan OCR halaman scan / lampiran gambar. Setelah OCR selesai, hanya teks OCR yang dideteksi,
    lalu semua offset digeser ke teks akhir (hasil identik dengan jalur serial)."""
    from concurrent.futures import ThreadPoolExecutor
    t0 = _now()
    pdf, data = _open_pdf(data)
    words_by_page, jobs = plan_pdf_ocr(pdf)
    n = len(pdf)
    d_text, _, d_rng = _build_pdf_text(n, words_by_page, {})
    with ThreadPoolExecutor(1, thread_name_prefix="pii_detect") as ex:
        td = {}
        fut = ex.submit(detector.detect_raw, d_text, td)          # mulai deteksi teks digital SEKARANG
        t_ocr = _now()
        results = _ocr_jobs(pdf, jobs)                           # ... sementara OCR berjalan
        ocr_ms = (_now() - t_ocr) * 1000
        ocr_by_page: dict[int, list] = {}
        for (pno, clip, z), boxes in zip(jobs, results):
            ocr_by_page.setdefault(pno, []).append((clip, z, boxes))
        text, units, rng = _build_pdf_text(n, words_by_page, ocr_by_page)
        t_wait = _now()
        d_spans = fut.result()
        wait_ms = (_now() - t_wait) * 1000
    pdf.close()
    doc = ExtractedDoc("pdf", text, units, pages=n,
                       meta={"ocr_pages": sorted({j[0] for j in jobs if j[1] is None}),
                             "ocr_jobs": [(p, tuple(c) if c is not None else None, z) for p, c, z in jobs],
                             "ocr_ms": ocr_ms, "ocr": dict(_OCR_INFO)})
    timings["extract_ms"] = (_now() - t0) * 1000
    t1 = _now()
    pages = range(n)
    spans, lost = _map_spans(d_spans, [(d_rng[p][0], d_rng[p][1]) for p in pages], [(rng[p][0], rng[p][1]) for p in pages])
    # teks OCR saja -> deteksi (biasanya jauh lebih pendek dari teks digital)
    o_pages = [p for p in pages if rng[p][3] > rng[p][2]]
    if o_pages:
        parts, src, pos = [], [], 0
        for p in o_pages:
            seg = text[rng[p][2]:rng[p][3]]
            parts.append(seg); src.append((pos, pos + len(seg))); pos += len(seg) + 1
        to = {}
        o_spans = detector.detect_raw("\n".join(parts), to)
        o_mapped, lost2 = _map_spans(o_spans, src, [(rng[p][2], rng[p][3]) for p in o_pages])
        spans += o_mapped
        lost += lost2
    if lost:                                    # pengaman: span lintas blok -> deteksi ulang teks penuh (jarang)
        spans = detector.detect_raw(text)
    spans = resolve_overlaps(spans)
    timings["detect_regex_ms"] = td.get("detect_regex_ms", 0)
    timings["detect_ner_ms"] = td.get("detect_ner_ms", 0)
    timings["detect_overlap_wait_ms"] = wait_ms           # sisa waktu deteksi digital yang TIDAK tertutup OCR
    timings["lost_spans"] = len(lost)
    return doc, spans, t1


# ---- PDF (digital: word boxes; halaman scan & gambar lampiran: OCR paralel)
def extract_pdf(data: bytes) -> ExtractedDoc:
    doc, data = _open_pdf(data)
    words_by_page, jobs = plan_pdf_ocr(doc)
    t0 = _now()
    results = _ocr_jobs(doc, jobs)
    ocr_ms = (_now() - t0) * 1000
    by_page: dict[int, list] = {}
    for (pno, clip, z), boxes in zip(jobs, results):
        by_page.setdefault(pno, []).append((clip, z, boxes))
    b = _Builder()
    for pno in range(len(doc)):
        last_line, last_text = None, ""
        for w in words_by_page[pno]:
            x0, y0, x1, y1, wt, blk, ln, _ = w
            key = (blk, ln)
            if b.n == 0:
                sep = ""
            elif key == last_line:
                sep = " "
            elif last_line is not None and last_text.endswith((",", "-")) and not _NEW_FIELD.match(wt):
                sep = " "                     # baris alamat yang terbungkus digabung -> aturan ALAMAT menangkap utuh
            else:
                sep = "\n"
            b.add(wt, ("pdfword", pno, [x0, y0, x1, y1]), sep=sep)
            last_line, last_text = key, wt
        for clip, z, boxes in by_page.get(pno, []):
            ox, oy = (clip.x0, clip.y0) if clip is not None else (0.0, 0.0)
            _add_ocr_lines(b, boxes, pno, z, ox, oy)
        b.add("", None, sep="\n")
    text, units = b.build()
    n = len(doc)
    doc.close()
    return ExtractedDoc("pdf", text, units, pages=n,
                        meta={"ocr_pages": sorted({j[0] for j in jobs if j[1] is None}),
                              "ocr_jobs": [(p, tuple(c) if c is not None else None, z) for p, c, z in jobs],
                              "ocr_ms": ocr_ms, "ocr": dict(_OCR_INFO)})


# ---- Gambar (OCR)
def extract_image(data: bytes) -> ExtractedDoc:
    from PIL import Image
    img = Image.open(io.BytesIO(data)).convert("RGB")
    b = _Builder()
    _add_ocr_lines(b, _ocr_boxes(np.asarray(img)), 0, 1.0)
    text, units = b.build()
    return ExtractedDoc("image", text, units, meta={"size": img.size})


# ---- DOCX (lxml langsung di semua part XML: body, header, footer, footnote, comment)
W_NS = "http://schemas.openxmlformats.org/wordprocessingml/2006/main"
W = "{%s}" % W_NS
_DOCX_TEXT_PARTS = re.compile(r"^word/(document|header\d*|footer\d*|footnotes|endnotes|comments)\.xml$")


def _docx_load(data: bytes):
    from lxml import etree
    zin = zipfile.ZipFile(io.BytesIO(data))
    trees = {}
    for name in sorted(zin.namelist()):
        if _DOCX_TEXT_PARTS.match(name):
            root = etree.fromstring(zin.read(name), parser=etree.XMLParser(resolve_entities=False, no_network=True, huge_tree=False))
            # sanitasi tracked changes: buang w:del (teks terhapus yang tersembunyi), lepas w:ins
            for d in root.iter(W + "del", W + "moveFrom"):
                d.getparent().remove(d)
            for ins in list(root.iter(W + "ins", W + "moveTo")):
                parent = ins.getparent(); idx = parent.index(ins)
                for ch in list(ins):
                    parent.insert(idx, ch); idx += 1
                parent.remove(ins)
            trees[name] = root
    return zin, trees


def _docx_units(trees) -> tuple[str, list[Unit], dict]:
    b = _Builder()
    tmap = {}
    for name, root in trees.items():
        for pi, p in enumerate(root.iter(W + "p")):
            ts = list(p.iter(W + "t"))
            first = True
            for ti, t in enumerate(ts):
                key = (name, pi, ti)
                tmap[key] = t
                b.add(t.text or "", ("docx_t", key), sep="\n" if (first and b.n) else "")
                first = False
    text, units = b.build()
    return text, units, tmap


def extract_docx(data: bytes) -> ExtractedDoc:
    zin, trees = _docx_load(data)
    text, units, _ = _docx_units(trees)
    zin.close()
    return ExtractedDoc("docx", text, units)


# ---- XLSX
def extract_xlsx(data: bytes) -> ExtractedDoc:
    import openpyxl
    wb = openpyxl.load_workbook(io.BytesIO(data), data_only=False)
    b = _Builder()
    for ws in wb.worksheets:
        for row in ws.iter_rows():
            for c in row:
                v = c.value
                if v is None:
                    continue
                if isinstance(v, float) and v.is_integer():
                    v = int(v)
                s = str(v)
                b.add(s, ("cell", ws.title, c.coordinate), sep="\n" if b.n else "")
                if c.comment is not None and c.comment.text:
                    b.add(c.comment.text, ("comment", ws.title, c.coordinate), sep="\n")
    text, units = b.build()
    wb.close()
    return ExtractedDoc("xlsx", text, units)


EXTRACTORS = {"txt": extract_txt, "pdf": extract_pdf, "image": extract_image,
              "docx": extract_docx, "xlsx": extract_xlsx}


# ---------------------------------------------------------------------------
# 5. Span -> Entity (dengan lokasi / bounding box)
# ---------------------------------------------------------------------------
_STARTS_CACHE: dict = {}


def _overlapping_units(units: list[Unit], s: int, e: int) -> list[Unit]:
    # units terurut berdasarkan start -> binary search (indeks start di-cache per dokumen; dulu dibangun ulang tiap entitas)
    import bisect
    key = id(units)
    cached = _STARTS_CACHE.get(key)
    if cached is None or cached[0] is not units:
        if len(_STARTS_CACHE) > 8:
            _STARTS_CACHE.clear()
        cached = (units, [u.start for u in units])
        _STARTS_CACHE[key] = cached
    starts = cached[1]
    i = max(bisect.bisect_right(starts, s) - 1, 0)
    out = []
    while i < len(units) and units[i].start < e:
        if units[i].end > s:
            out.append(units[i])
        i += 1
    return out


def _extend_black_redaction_left(rect: list[float], unit: Unit) -> list[float]:
    """Perlebar awal kotak hitam, bukan menggeser keseluruhan kotaknya.

    Posisi dan ukuran satu karakter ditaksir dari lebar unit teks asli. Untuk
    PDF digital unit = kata, untuk OCR unit = kotak teks. Pindahkan hanya sisi
    kiri sebesar satu lebar karakter. Sisi kanan tetap agar seluruh PII tertutup.
    Koordinat dijaga agar tidak keluar dari batas kiri halaman/gambar (x=0).
    """
    if BLACK_REDACTION_LEAD_CHARS <= 0:
        return rect
    source_rect = unit.ref[2]
    unit_width = max(0.0, float(source_rect[2]) - float(source_rect[0]))
    char_count = max(1, unit.end - unit.start)
    if unit_width:
        rect[0] = max(0.0, float(rect[0]) - BLACK_REDACTION_LEAD_CHARS * unit_width / char_count)
    return rect


def spans_to_entities(doc: ExtractedDoc, spans) -> list[Entity]:
    ents = []
    for sp in spans:
        cat, s, e, score, src = sp[:5]
        s, e = int(s), int(e)
        ent = Entity(id=uuid.uuid4().hex[:10], category=cat, text=doc.text[s:e], start=s, end=e,
                     score=float(score), source=src)
        us = _overlapping_units(doc.units, s, e)
        if doc.fmt in ("pdf", "image") and us:
            ent.page = us[0].ref[1]
            for u in us:
                kind, pno, r = u.ref
                if kind == "ocrline":     # sub-box proporsional terhadap posisi karakter di baris
                    L = max(u.end - u.start, 1)
                    a, z = max(s, u.start) - u.start, min(e, u.end) - u.start
                    w = r[2] - r[0]
                    cw = w / L          # lebar rata-rata 1 karakter; padding OCR_PAD karakter kiri/kanan (lebih aman)
                    rr = [max(r[0], r[0] + cw * (a - OCR_PAD)), r[1] - 1, min(r[2], r[0] + cw * (z + OCR_PAD)), r[3] + 1]
                else:
                    rr = list(r)
                if u is us[0]:
                    # Perluasan hanya di tepi paling awal entitas, bukan di
                    # semua kotak saat entitas melintasi beberapa unit/kata.
                    rr = _extend_black_redaction_left(rr, u)
                ent.rects.append([round(float(v), 2) for v in rr])
            ent.location = f"hal. {ent.page + 1}"
        elif doc.fmt == "xlsx" and us:
            ent.location = f"{us[0].ref[1]}!{us[0].ref[2]}" + (" (komentar)" if us[0].ref[0] == "comment" else "")
        elif doc.fmt == "docx" and us:
            ent.location = us[0].ref[1][0]
        else:
            ent.location = f"karakter {s}-{e}"
        ents.append(ent)
    return ents


def add_manual_entities(doc: ExtractedDoc, needle: str, category: str) -> list[Entity]:
    """HITL: pengguna menambah PII yang terlewat -> cari semua kemunculan."""
    spans = [(category, m.start(), m.end(), 1.0, "manual") for m in re.finditer(re.escape(needle), doc.text)]
    return spans_to_entities(doc, spans)


# ---------------------------------------------------------------------------
# 6. Sanitasi fisik (True Redaction)
# ---------------------------------------------------------------------------
def _text_replacements(units: list[Unit], ents: list[Entity]) -> dict:
    """-> {unit_ref: [(local_s, local_e, replacement), ...]}"""
    rep: dict = {}
    for ent in ents:
        us = _overlapping_units(units, ent.start, ent.end)
        for k, u in enumerate(us):
            a, z = max(ent.start, u.start) - u.start, min(ent.end, u.end) - u.start
            rep.setdefault(u.ref, []).append((a, z, REPLACEMENT.format(cat=ent.category) if k == 0 else ""))
    return rep


def _apply_local(s: str, edits) -> str:
    for a, z, r in sorted(edits, key=lambda x: -x[0]):
        s = s[:a] + r + s[z:]
    return s


def redact_txt(data: bytes, doc: ExtractedDoc, ents) -> bytes:
    edits = _text_replacements(doc.units, ents).get(("txt",), [])
    return _apply_local(doc.text, edits).encode(doc.meta.get("encoding", "utf-8"))


def redact_pdf(data: bytes, doc: ExtractedDoc, ents) -> bytes:
    """True Redaction PDF. Dioptimalkan untuk file besar (25 MB / 50 hal.):
    - redaksi hanya diterapkan pada halaman yang punya temuan
    - tidak ada clean=True / garbage=4 / penulisan ulang pikepdf (masing-masing +0,5-2 dtk), cukup garbage=1:
      stream konten lama yang memuat teks asli sudah tidak direferensikan -> dibuang saat simpan
    - metadata, XMP, lampiran, JavaScript dibersihkan lewat scrub()"""
    import fitz
    pdf, data = _open_pdf(data)
    by_page: dict[int, list] = {}
    for e in ents:
        by_page.setdefault(e.page, []).extend(e.rects)
    for pno, page in enumerate(pdf):
        if page.first_annot is not None:                 # komentar/sticky note bisa memuat PII
            for a in list(page.annots()):
                page.delete_annot(a)
        rects = by_page.get(pno)
        if not rects:
            continue
        for r in rects:
            page.add_redact_annot(fitz.Rect(r), fill=(0, 0, 0))
        page.apply_redactions(images=fitz.PDF_REDACT_IMAGE_PIXELS,
                              graphics=fitz.PDF_REDACT_LINE_ART_NONE,
                              text=fitz.PDF_REDACT_TEXT_REMOVE)
    try:
        pdf.scrub(metadata=True, xml_metadata=True, attached_files=True, embedded_files=True,
                  javascript=True, thumbnails=True, reset_fields=True, reset_responses=True,
                  hidden_text=True, clean_pages=False, remove_links=False, redactions=False)
    except (RuntimeError, ValueError):
        pass
    pdf.set_metadata({})
    try:
        pdf.del_xml_metadata()
    except Exception:
        pass
    try:
        out = pdf.tobytes(garbage=1, deflate=True, no_new_id=True)
    except RuntimeError:
        out = pdf.tobytes(garbage=1, deflate=False)
    pdf.close()
    return out


def redact_image(data: bytes, doc: ExtractedDoc, ents) -> bytes:
    from PIL import Image, ImageDraw
    src = Image.open(io.BytesIO(data))
    fmt = (src.format or "PNG").upper()
    img = src.convert("RGB")
    clean = Image.new("RGB", img.size)          # salin piksel ke kanvas baru -> EXIF/metadata hilang
    clean.paste(img)
    d = ImageDraw.Draw(clean)
    for e in ents:
        for r in e.rects:
            d.rectangle(r, fill=(0, 0, 0))
    bio = io.BytesIO()
    clean.save(bio, format="JPEG" if fmt in ("JPEG", "JPG") else "PNG", quality=95)
    return bio.getvalue()


def redact_docx(data: bytes, doc: ExtractedDoc, ents) -> bytes:
    from lxml import etree
    zin, trees = _docx_load(data)
    text, units, tmap = _docx_units(trees)
    assert text == doc.text, "ekstraksi DOCX tidak deterministik"
    for ref, edits in _text_replacements(units, ents).items():
        t = tmap[ref[1]]
        t.text = _apply_local(t.text or "", edits)
        t.set("{http://www.w3.org/XML/1998/namespace}space", "preserve")
    # anonimkan atribut author/initials (komentar & revisi)
    for root in trees.values():
        for el in root.iter():
            for att in (W + "author", W + "initials"):
                if att in el.attrib:
                    el.set(att, "Anonim")
    bio = io.BytesIO()
    with zipfile.ZipFile(bio, "w", zipfile.ZIP_DEFLATED) as zout:
        for item in zin.infolist():
            name = item.filename
            if name in trees:
                zout.writestr(name, etree.tostring(trees[name], xml_declaration=True, encoding="UTF-8", standalone=True))
            elif name == "docProps/core.xml":
                zout.writestr(name, _EMPTY_CORE)
            elif name in ("docProps/custom.xml", "word/people.xml"):
                zout.writestr(name, _strip_people(zin.read(name), name))
            else:
                zout.writestr(item, zin.read(name))
    zin.close()
    return bio.getvalue()


_EMPTY_CORE = (b'<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
               b'<cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" '
               b'xmlns:dc="http://purl.org/dc/elements/1.1/" xmlns:dcterms="http://purl.org/dc/terms/" '
               b'xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"/>')


def _strip_people(raw: bytes, name: str) -> bytes:
    # word/people.xml & docProps/custom.xml memuat nama penulis -> kosongkan atribut teks
    return re.sub(rb'(w15:author|w:author|name)="[^"]*"', rb'\1="Anonim"', raw) if name.endswith("people.xml") \
        else re.sub(rb"<vt:lpwstr>[^<]*</vt:lpwstr>", b"<vt:lpwstr></vt:lpwstr>", raw)


def redact_xlsx(data: bytes, doc: ExtractedDoc, ents) -> bytes:
    import openpyxl
    from openpyxl.packaging.core import DocumentProperties
    from openpyxl.comments import Comment
    wb = openpyxl.load_workbook(io.BytesIO(data), data_only=False)
    for ref, edits in _text_replacements(doc.units, ents).items():
        kind, sheet, coord = ref
        c = wb[sheet][coord]
        if kind == "cell":
            v = c.value
            if isinstance(v, float) and v.is_integer():
                v = int(v)
            c.value = _apply_local(str(v), edits)
        else:
            c.comment = Comment(_apply_local(c.comment.text, edits), "Anonim")
    for ws in wb.worksheets:                 # anonimkan penulis komentar
        for row in ws.iter_rows():
            for c in row:
                if c.comment is not None:
                    c.comment = Comment(c.comment.text, "Anonim")
    wb.properties = DocumentProperties(creator="", lastModifiedBy="")
    bio = io.BytesIO()
    wb.save(bio)          # openpyxl menulis ulang paket -> cache sharedStrings/nilai lama tidak terbawa
    wb.close()
    return bio.getvalue()


REDACTORS = {"txt": redact_txt, "pdf": redact_pdf, "image": redact_image,
             "docx": redact_docx, "xlsx": redact_xlsx}


# ---------------------------------------------------------------------------
# 7. Orkestrasi
# ---------------------------------------------------------------------------
_NO = r"(?:(?:no\.?|nomor)\s*)?"
HEADER_HINTS = {   # urutan penting: yang belakang menang bila dua pola cocok (mis. "Alamat IP" -> IP)
    "NAMA": r"^nama", "NIK": r"^(nik|" + _NO + r"ktp)", "NPWP": r"^npwp",
    "EMAIL": r"^(e-?mail|surel)", "TELEPON": r"^(telp|telepon|no\.? ?hp|hp|ponsel|whatsapp)",
    "TGL_LAHIR": r"^(tgl|tanggal)\.?\s*lahir", "PASPOR": r"^" + _NO + r"paspor",
    "ALAMAT": r"^alamat", "REKENING": r"^" + _NO + r"rek", "KARTU_KREDIT": r"^" + _NO + r"kartu\s*kredit",
    "BPJS": r"bpjs", "REKAM_MEDIS": r"^" + _NO + r"(rekam\s*medis|rm)\b", "DIAGNOSIS": r"^(diagnosis|riwayat)",
    "IP": r"^(alamat\s*)?ip\b", "COOKIE": r"^cookie", "SIDIK_JARI": r"^(sidik\s*jari|fingerprint)",
    "KATA_SANDI": r"^(kata\s*sandi|password|pwd)", "API_KEY": r"^(api\s*key|token|secret)",
}


def tabular_header_spans(doc: ExtractedDoc) -> list:
    """XLSX: kolom ber-header 'Nama', 'NIK', dst. -> seluruh isi sel kolom itu ditandai PII."""
    if doc.fmt != "xlsx":
        return []
    from openpyxl.utils.cell import coordinate_from_string
    cols: dict = {}
    for u in doc.units:
        kind, sheet, coord = u.ref
        col, row = coordinate_from_string(coord)
        if kind == "cell" and row == 1:
            h = doc.text[u.start:u.end].strip().lower()
            for cat, rx in HEADER_HINTS.items():
                if re.search(rx, h):
                    cols[(sheet, col)] = cat
    out = []
    for u in doc.units:
        kind, sheet, coord = u.ref
        col, row = coordinate_from_string(coord)
        if kind == "cell" and row > 1 and (sheet, col) in cols and u.end > u.start:
            out.append((cols[(sheet, col)], u.start, u.end, 0.95, "rule", 3))
    return out


def propagate_spans(text: str, spans: list) -> list:
    """Setiap PII yang sudah yakin terdeteksi dicari ulang di SELURUH dokumen (satu regex gabungan).
    Contoh: 'SITI RAHMAWATI' tertangkap lewat label 'Nama :' di hal. 2 -> 'Siti Rahmawati' di kalimat hal. 30
    ikut disensor. NER hanya dipropagasi bila yakin (skor >= 0,9 dan minimal 2 kata)."""
    terms: dict[str, str] = {}
    for sp in spans:
        cat, s, e, score, src = sp[:5]
        val = text[s:e].strip()
        if len(val) < 5:
            continue
        if src == "ner" and (score < 0.9 or len(val.split()) < 2):
            continue
        if cat == "NAMA":
            val = re.sub(_SUFIKS + r"$", "", re.sub(r"^" + _GELAR, "", val)).strip(" ,")
            if len(val) < 5:
                continue
        if cat == "NAMA" and not filter_legal_terms(val, [("NAMA", 0, len(val), 1.0, "rule")]):
            continue
        terms.setdefault(val.lower(), cat)
    if not terms:
        return []
    keys = sorted(terms, key=len, reverse=True)
    rx = re.compile(r"(?<![\w@.])(?:" + "|".join(re.escape(k) for k in keys) + r")(?![\w@])", re.I)
    return [(terms[m.group(0).lower()], m.start(), m.end(), 0.80, "propagate", 1) for m in rx.finditer(text)]


PIPELINE_PDF = os.environ.get("PII_PIPELINE", "1") == "1"   # 0 = jalur serial (untuk perbandingan)


def analyze(data: bytes, filename: str, detector: HybridDetector):
    timings = {}
    fmt = detect_format(filename, data)
    if fmt == "pdf" and PIPELINE_PDF:
        doc, spans, t1 = analyze_pdf_pipelined(data, detector, timings)
    else:
        t0 = _now()
        doc = EXTRACTORS[fmt](data)
        timings["extract_ms"] = (_now() - t0) * 1000
        t1 = _now()
        spans = detector.detect(doc.text, timings)
    spans = resolve_overlaps(filter_legal_dictionary(doc.text, filter_legal_terms(doc.text, spans)))
    hints = tabular_header_spans(doc)
    if hints:
        spans = resolve_overlaps(spans + hints)
    t_p = _now()
    extra = propagate_spans(doc.text, spans)
    if extra:
        spans = resolve_overlaps(spans + extra)
    timings["propagate_ms"] = (_now() - t_p) * 1000
    ents = spans_to_entities(doc, spans)
    timings["detect_total_ms"] = (_now() - t1) * 1000
    return doc, ents, timings


def redact(data: bytes, doc: ExtractedDoc, ents: list[Entity]) -> bytes:
    return REDACTORS[doc.fmt](data, doc, ents)


def process(data: bytes, filename: str, detector: HybridDetector):
    """Mode headless: semua temuan langsung diterima (tanpa HITL)."""
    t0 = _now()
    doc, ents, timings = analyze(data, filename, detector)
    t1 = _now()
    out = redact(data, doc, ents)
    timings["sanitize_ms"] = (_now() - t1) * 1000
    timings["total_ms"] = (_now() - t0) * 1000
    return out, doc, ents, timings


# ---------------------------------------------------------------------------
# 8. Verifikasi anti-copy / Ctrl+F (pembaca independen)
# ---------------------------------------------------------------------------
def _variants(s: str) -> set[str]:
    v = {s, s.strip()}
    digits = re.sub(r"\D", "", s)
    if len(digits) >= 8:
        v.add(digits)
    return {x for x in v if len(x) >= 3}


VERIFY_MARGIN_PT = 36      # area di sekitar kotak redaksi yang ikut diperiksa OCR (mode "regions")


def _mask_outside(img, rects_px):
    """Putihkan semua piksel di luar kotak (x0,y0,x1,y1) -> OCR hanya membaca sekitar area redaksi."""
    keep = np.zeros(img.shape[:2], dtype=bool)
    h, w = keep.shape
    for x0, y0, x1, y1 in rects_px:
        keep[max(0, int(y0)):min(h, int(y1) + 1), max(0, int(x0)):min(w, int(x1) + 1)] = True
    img[~keep] = 255
    return img


def verify_redaction(out: bytes, fmt: str, secrets: list[str], doc: "ExtractedDoc | None" = None,
                     ents: "list[Entity] | None" = None, ocr_mode: str = "regions") -> dict:
    """Baca ulang hasil dengan pustaka 'pembaca' (bukan kode redaksi) & cari semua PII asli.
    PDF: teks semua halaman + stream mentah + metadata; area yang tadinya di-OCR di-OCR ulang
    (hanya halaman yang punya temuan, paralel). Ctrl+F = pencarian pada teks halaman yang diekstrak."""
    secrets = sorted({s for s in secrets if s and len(s.strip()) >= 3})
    texts: list[str] = []
    raw_blobs: list[bytes] = []
    ctrl_f_hits = 0
    if fmt == "pdf":
        import fitz
        d = fitz.open(stream=out, filetype="pdf")
        page_texts = [page.get_text() for page in d]
        texts += page_texts
        for pt in page_texts:                      # setara Ctrl+F di viewer PDF
            flat = re.sub(r"\s+", " ", pt)
            ctrl_f_hits += sum(1 for s in secrets if s in pt or s in flat)
        # area OCR: pakai rencana OCR saat ekstraksi; tanpa doc -> halaman tanpa teks yang punya gambar
        if doc is not None and doc.meta.get("ocr_jobs") is not None:
            pages_hit = {e.page for e in ents} if ents is not None else None
            jobs = [(p, fitz.Rect(c) if c is not None else None, z) for p, c, z in doc.meta["ocr_jobs"]
                    if pages_hit is None or p in pages_hit]
        else:
            jobs = [(i, None, OCR_ZOOM) for i, pt in enumerate(page_texts) if not pt.strip() and d[i].get_images()]
        if ocr_mode == "off":
            jobs = []
        if ocr_mode == "regions" and ents is not None and jobs:
            # hanya sekitar kotak redaksi yang dibaca ulang (deteksi tetap memindai halaman, pengenalan teks jauh lebih sedikit)
            rects_by_page: dict = {}
            for e in ents:
                rects_by_page.setdefault(e.page, []).extend(e.rects)
            imgs = []
            for (pno, clip, z), img in zip(jobs, _render_jobs(d, jobs)):
                ox, oy = (clip.x0, clip.y0) if clip is not None else (0.0, 0.0)
                m = VERIFY_MARGIN_PT
                px = [((r[0] - m - ox) * z, (r[1] - 4 - oy) * z, (r[2] + m - ox) * z, (r[3] + 4 - oy) * z)
                      for r in rects_by_page.get(pno, [])]
                imgs.append(_mask_outside(img, px))
            results = _ocr_many(imgs)
        else:
            results = _ocr_jobs(d, jobs)
        for boxes in results:
            texts += [" ".join(b[0] for b in ln) for ln in _group_lines(boxes)]
        texts.append(str(d.metadata))
        for x in range(1, d.xref_length()):
            try:
                if d.xref_is_stream(x) and "/Image" not in (d.xref_get_key(x, "Subtype")[1] or ""):
                    raw_blobs.append(d.xref_stream(x) or b"")
                raw_blobs.append((d.xref_object(x) or "").encode())
            except Exception:
                pass
        d.close()
    elif fmt == "docx":
        import docx
        d = docx.Document(io.BytesIO(out))
        texts += [p.text for p in d.paragraphs]
        for t in d.tables:
            for row in t.rows:
                texts += [c.text for c in row.cells]
        for s in d.sections:
            texts += [p.text for p in s.header.paragraphs] + [p.text for p in s.footer.paragraphs]
        texts.append(str(d.core_properties.author) + str(d.core_properties.title))
        with zipfile.ZipFile(io.BytesIO(out)) as z:
            raw_blobs += [z.read(n) for n in z.namelist()]
    elif fmt == "xlsx":
        import openpyxl
        wb = openpyxl.load_workbook(io.BytesIO(out))
        for ws in wb.worksheets:
            for row in ws.iter_rows(values_only=True):
                texts += [str(v) for v in row if v is not None]
        with zipfile.ZipFile(io.BytesIO(out)) as z:
            raw_blobs += [z.read(n) for n in z.namelist()]
    elif fmt == "image":
        from PIL import Image
        texts += [t for t, _ in _ocr_lines(np.asarray(Image.open(io.BytesIO(out)).convert("RGB")))]
    else:
        texts.append(out.decode("utf-8", "ignore"))

    hay = "\n".join(texts)
    hay_norm = re.sub(r"\s+", " ", hay)
    raw = b"\n".join(raw_blobs)
    leaks = []
    for s in set(secrets):
        for v in _variants(s):
            if v in hay or v in hay_norm or (raw and v.encode() in raw):
                leaks.append(v)
    return {"format": fmt, "checked": len(set(secrets)), "leaks": sorted(set(leaks)),
            "ctrl_f_hits": ctrl_f_hits, "passed": not leaks and ctrl_f_hits == 0}


# ---------------------------------------------------------------------------
# 9. Zero-Retention helper (/dev/shm)
# ---------------------------------------------------------------------------
def shm_put(key: str, data: bytes) -> str:
    path = os.path.join(SHM_DIR, key)
    with open(path, "wb") as f:
        f.write(data)
    return path


def shm_get(key: str) -> bytes:
    with open(os.path.join(SHM_DIR, key), "rb") as f:
        return f.read()


def shm_wipe(key: str):
    path = os.path.join(SHM_DIR, key)
    if os.path.exists(path):
        size = os.path.getsize(path)
        with open(path, "r+b") as f:          # timpa nol sebelum unlink
            f.write(b"\x00" * size)
        os.remove(path)
