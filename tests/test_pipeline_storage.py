import json
import os
import uuid
from pathlib import Path

import fitz
import pytest

import pii_core as core
from storage import (prepare_doc_dir, save_analysis, load_analysis, reconstruct, document_dir,
                     safe_filename, atomic_bytes, remove_doc_files, DOC_RE)


def test_dictionary_and_categories():
    from pii_legal_dictionary import active_dictionary
    assert len(core.CATEGORIES) == 18
    assert active_dictionary().stats["unique_terms"] > 1000


def test_format_restrictions():
    assert core.detect_format('sample.pdf', b'%PDF-1.7') == 'pdf'
    assert core.detect_format('sample.docx', b'PK') == 'docx'
    with pytest.raises(ValueError):
        core.detect_format('code.exe', b'malicious')


def test_roundtrip_review_state_and_redaction():
    d = uuid.uuid4().hex
    prepare_doc_dir(d)
    try:
        original = b'Email: alice@example.com\n'
        detector = core.HybridDetector(use_ner=False)
        doc, ents, timing = core.analyze(original, 'sample.txt', detector)
        assert any(e.category == 'EMAIL' and e.text == 'alice@example.com' for e in ents)
        atomic_bytes(document_dir(d) / 'input.bin', original)
        save_analysis(d, doc, ents, core.CATEGORIES, timing)
        data = load_analysis(d)
        restored_doc, restored_ents = reconstruct(data)
        assert restored_doc.text == doc.text
        assert restored_doc.units[0].ref == doc.units[0].ref
        restored_ents[0].status = 'accepted'
        out = core.redact(original, restored_doc, restored_ents)
        assert b'alice@example.com' not in out
        verdict = core.verify_redaction(out, doc.fmt, ['alice@example.com'], doc=restored_doc, ents=restored_ents)
        assert verdict['passed'] is True
    finally:
        remove_doc_files(d)


def test_pdf_true_redaction_and_ocr_free_digital_pipeline():
    pdf = fitz.open()
    for i in range(2):
        page = pdf.new_page()
        page.insert_text((72, 72), f'EMAIL alice{i}@example.com', fontsize=12)
    raw = pdf.tobytes()
    pdf.close()
    doc, ents, timings = core.analyze(raw, 'sample.pdf', core.HybridDetector(use_ner=False))
    assert doc.pages == 2
    assert any(e.category == 'EMAIL' for e in ents)
    chosen = [e for e in ents if e.category == 'EMAIL']
    # JSON storage must roundtrip PDF's position references and OCR plan.
    doc_id=uuid.uuid4().hex
    prepare_doc_dir(doc_id)
    try:
        save_analysis(doc_id, doc, ents, core.CATEGORIES, timings)
        doc, ents=reconstruct(load_analysis(doc_id))
        chosen = [e for e in ents if e.category == 'EMAIL']
    finally:
        remove_doc_files(doc_id)
    redacted = core.redact(raw, doc, chosen)
    with fitz.open(stream=redacted, filetype='pdf') as saved:
        assert all('alice' not in p.get_text().lower() for p in saved)
    result = core.verify_redaction(redacted, 'pdf', [e.text for e in chosen], doc=doc, ents=chosen)
    assert result['passed'] is True


def test_path_safe_and_filename():
    d = uuid.uuid4().hex
    assert DOC_RE.fullmatch(d)
    with pytest.raises(ValueError):
        document_dir('../etc/passwd')
    assert safe_filename('../../id.pdf', 'pdf') == 'id_redaksi.pdf'
    assert safe_filename('a.exe', 'image') == 'a_redaksi.png'
    assert safe_filename('foto.jpg', 'image') == 'foto_redaksi.jpg'


def test_explicit_file_cleanup():
    d = uuid.uuid4().hex
    prepare_doc_dir(d)
    atomic_bytes(document_dir(d) / 'input.bin', b'private')
    assert (document_dir(d) / 'input.bin').exists()
    remove_doc_files(d)
    assert not document_dir(d).exists()
