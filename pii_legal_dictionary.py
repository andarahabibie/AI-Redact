"""Kamus hukum MKRI untuk pipeline PII. Hanya memfilter false positive NAMA dari NER.

PENTING: kamus TIDAK mengungguli regex/rule PII, temuan manual, ataupun nama
berkonteks eksplisit. Tidak pernah mengecualikan satu paragraf atau nilai data.
"""
from __future__ import annotations

import csv
import json
import re
import unicodedata
from collections import Counter
from pathlib import Path

VALID_POLICIES = {"KEEP_TERM", "KEEP_LABEL", "CONTEXT_REVIEW"}
# Kebijakan yang paling konservatif selalu menang bila sumber bertentangan.
POLICY_STRENGTH = {"KEEP_TERM": 0, "KEEP_LABEL": 1, "CONTEXT_REVIEW": 2}


def normalize_term(s):
    return re.sub(r"\s+", " ", unicodedata.normalize("NFKC", str(s or "")).casefold()).strip(" \t\r\n\"'.,;:()[]")


def _normalize_record(raw):
    d = {str(k).strip().casefold(): v for k, v in raw.items() if k is not None}
    term = d.get("istilah") or d.get("istilah baru") or d.get("term")
    policy = str(d.get("policy") or d.get("kebijakan") or "").strip().upper()
    if not term or policy not in VALID_POLICIES:
        return None
    risk = str(d.get("tingkat_risiko") or d.get("risiko") or "RENDAH").strip().upper()
    # Tanpa risiko rendah yang jelas, kebijakan tidak boleh otomatis menjadi pengecualian.
    if risk and risk != "RENDAH" and policy == "KEEP_TERM":
        policy = "CONTEXT_REVIEW"
    term = str(term).strip()
    key = normalize_term(term)
    if not key or len(key) < 2 or not any(c.isalpha() for c in key):
        return None
    return {"term": term, "key": key, "policy": policy, "risk": risk,
            "id": d.get("id") or "", "source": d.get("sumber_url") or d.get("sumber hukumonline") or ""}


def _iter_csv(path):
    with open(path, "r", encoding="utf-8-sig", newline="") as fh:
        sample = fh.read(2048)
        fh.seek(0)
        delim = ";" if sample.count(";") > sample.count(",") else ","
        for row in csv.DictReader(fh, delimiter=delim):
            if isinstance(row, dict):
                yield row


def _iter_xlsx(path):
    from openpyxl import load_workbook
    wb = load_workbook(path, read_only=True, data_only=True)
    try:
        sheets = [wb["KAMUS_ISTILAH"]] if "KAMUS_ISTILAH" in wb else list(wb.worksheets)
        for ws in sheets:
            # Membaca seluruh baris dari sheet relevan, bukan ringkasan/panduan.
            ws.reset_dimensions()
            it = iter(ws.iter_rows(values_only=True))
            header = None
            for row in it:
                vals = [str(v or "").strip().casefold() for v in row]
                if ("istilah" in vals or "istilah baru" in vals) and ("kebijakan" in vals or "policy" in vals):
                    header = vals
                    break
            if header is None:
                continue
            for row in it:
                yield {header[i]: v for i, v in enumerate(row) if i < len(header)}
    finally:
        wb.close()


def _read_json(path):
    with open(path, "r", encoding="utf-8-sig") as fh:
        obj = json.load(fh)
    if isinstance(obj, dict):
        rows = obj.get("terms", obj.get("istilah", []))
        rules = obj.get("regex_rules", [])
    elif isinstance(obj, list):
        rows, rules = obj, []
    else:
        rows, rules = [], []
    return [r for r in rows if isinstance(r, dict)], [r for r in rules if isinstance(r, dict)]


class LegalDictionary:
    def __init__(self):
        self.terms = {}
        self.reference_patterns = []
        self.stats = {"file": [], "rows_read": 0, "duplicates": 0, "conflicts": 0,
                      "invalid_rows": 0, "invalid_patterns": 0}

    def add(self, row, filename):
        self.stats["rows_read"] += 1
        rec = _normalize_record(row)
        if rec is None:
            self.stats["invalid_rows"] += 1
            return
        key = rec["key"]
        prior = self.terms.get(key)
        if prior:
            self.stats["duplicates"] += 1
            if prior["policy"] != rec["policy"]:
                self.stats["conflicts"] += 1
            if POLICY_STRENGTH[rec["policy"]] > POLICY_STRENGTH[prior["policy"]]:
                prior["policy"] = rec["policy"]
                prior["risk"] = rec["risk"]
            prior["files"].add(filename)
        else:
            rec["files"] = {filename}
            self.terms[key] = rec

    def load(self, paths):
        regex_done = set()
        for file in sorted({Path(p) for p in paths}, key=lambda p: p.name):
            if not file.is_file() or file.suffix.lower() not in {".csv", ".xlsx", ".json"}:
                continue
            try:
                if file.suffix.lower() == ".csv":
                    rows, patterns = _iter_csv(file), []
                elif file.suffix.lower() == ".xlsx":
                    rows, patterns = _iter_xlsx(file), []
                else:
                    rows, patterns = _read_json(file)
                # Iterasi file jangan diselingi efek samping pada file sumber.
                for row in rows:
                    self.add(row, file.name)
                self.stats["file"].append(file.name)
                for r in patterns:
                    if r.get("kebijakan") != "KEEP_LEGAL_REFERENCE":
                        continue
                    expr = r.get("pattern")
                    if not expr or expr in regex_done:
                        continue
                    try:
                        self.reference_patterns.append((r.get("id", "?"), re.compile(expr, re.I)))
                        regex_done.add(expr)
                    except re.error:
                        self.stats["invalid_patterns"] += 1
            except Exception as exc:
                raise ValueError(f"Gagal membaca kamus '{file}': {type(exc).__name__}: {exc}") from exc
        self.stats["unique_terms"] = len(self.terms)
        self.stats["policy_counts"] = dict(Counter(v["policy"] for v in self.terms.values()))
        self.stats["reference_patterns"] = len(self.reference_patterns)
        return self

    def is_approved_term(self, raw):
        row = self.terms.get(normalize_term(raw))
        return bool(row and row["policy"] in {"KEEP_TERM", "KEEP_LABEL"})

    def is_reference(self, raw):
        return any(rx.fullmatch(raw.strip()) for _, rx in self.reference_patterns)


_ACTIVE = LegalDictionary()


def load_legal_dictionary(path_or_paths):
    """Aktifkan gabungan kamus .xlsx, .csv, .json secara bersama-sama.

    Jika path berisi file tambahan, source yang lebih konservatif tetap berlaku.
    Tidak ada data yang dikirim ke internet.
    """
    global _ACTIVE
    if isinstance(path_or_paths, (str, Path)):
        p = Path(path_or_paths)
        files = list(p.iterdir()) if p.is_dir() else [p]
    else:
        files = list(path_or_paths)
    obj = LegalDictionary().load(files)
    if not obj.terms:
        raise ValueError("Tidak ada istilah valid yang dimuat: cek file Excel/CSV/JSON dan kolom policy.")
    _ACTIVE = obj
    return obj


def active_dictionary():
    return _ACTIVE


# Di belakang label identitas, teks harus diasumsikan sebagai nilai data pribadi.
# Sengaja tidak menerima ekspansi seluruh daftar dari kamus agar nama tidak bocor.
_PERSON_CUE = re.compile(
    r"(?:\bnama(?:\s+(?:lengkap|pemohon|termohon|pasien|ayah|ibu|saksi|ahli))?\s*[:=]\s*"
    r"|\batas\s+nama\s+|\b(?:bapak|ibu|sdr\.?|sdri\.?|saudara|saudari|tn\.|ny\.)\s+)\Z", re.I)


def filter_legal_dictionary(text, spans, dictionary=None):
    """Buang HANYA false positive kategori NAMA dari mesin NER.

    Tidak mengubah PII hasil Regex, context rule, propagasi, atau manual HITL.
    Tidak menggunakan substring: 'Hakim' dalam 'Budi Hakim' tetap diredaksi.
    Nama di belakang 'Nama:', 'atas nama', 'Bapak', dll tetap diredaksi.
    """
    d = dictionary or _ACTIVE
    if not d.terms and not d.reference_patterns:
        return list(spans)
    result = []
    for sp in spans:
        if len(sp) < 5 or sp[0] != "NAMA" or sp[4] != "ner":
            result.append(sp)
            continue
        s, e = int(sp[1]), int(sp[2])
        if not (0 <= s < e <= len(text)):
            result.append(sp)
            continue
        val = text[s:e]
        # NER dapat terpisah dari gelar/panggilan, jadi periksa hingga 90 karakter ke belakang.
        before = text[max(0, s - 90):s]
        if _PERSON_CUE.search(before):
            result.append(sp)
            continue
        if d.is_approved_term(val) or d.is_reference(val):
            continue
        result.append(sp)
    return result

# Subproses benchmark mengimpor modulnya sendiri. Autoload memastikan ketiga
# varian mesin membaca kamus identik walaupun berjalan pada proses terpisah.
import os as _os
_autoload_dir = _os.environ.get("PII_LEGAL_DIR", "").strip()
if _autoload_dir and Path(_autoload_dir).is_dir():
    load_legal_dictionary(_autoload_dir)
