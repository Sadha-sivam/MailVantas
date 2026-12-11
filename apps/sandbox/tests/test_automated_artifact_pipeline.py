"""Regression tests for safe, fail-closed URL and attachment investigation."""
import io
import zipfile

from apps.sandbox.src.url_sandbox import UrlSandboxRunner
from packages.email_parser.src.attachment_analyzer import AttachmentAnalyzer


def test_non_http_url_is_inconclusive_not_clean():
    report = UrlSandboxRunner().analyze_url("file:///etc/passwd")
    assert report.verdict == "INCONCLUSIVE"
    assert report.investigation_status == "INCONCLUSIVE"


def test_simulated_clean_page_can_be_classified_clean():
    report = UrlSandboxRunner().analyze_url(
        "https://example.com/about",
        simulated_landing_html="<html><title>About</title><body>Docs</body></html>",
    )
    assert report.verdict == "CLEAN"
    assert report.investigation_status == "COMPLETED"


def test_url_batch_preserves_each_indicator(monkeypatch):
    runner = UrlSandboxRunner()
    monkeypatch.setattr(runner, "analyze_url", lambda value: type("R", (), {"model_dump": lambda self: {"submitted_url": value, "verdict": "INCONCLUSIVE"}})())
    result = runner.analyze_many(["https://a.example", "https://b.example", "https://a.example"])
    assert result["analyzed"] == 2
    assert [item["submitted_url"] for item in result["results"]] == ["https://a.example", "https://b.example"]


def test_pdf_embedded_urls_and_javascript_are_extracted():
    payload = b"%PDF-1.7\n1 0 obj << /S /JavaScript /JS (app.alert(1)) /A << /S /URI /URI (https://bad.example/login) >> >>\n%%EOF"
    report = AttachmentAnalyzer().analyze_bytes("invoice.pdf", payload, "application/pdf")
    assert report.sha256
    assert report.document_analysis is not None
    assert "https://bad.example/login" in report.document_analysis.embedded_urls
    assert any("JavaScript" in item for item in report.risk_factors)


def test_office_xml_embedded_urls_are_extracted_even_without_macros():
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, "w") as archive:
        archive.writestr("[Content_Types].xml", "<Types/>")
        archive.writestr("word/document.xml", '<w:document><w:t>https://bad.example/path</w:t></w:document>')
    report = AttachmentAnalyzer().analyze_bytes("document.docx", stream.getvalue(),
                                                 "application/vnd.openxmlformats-officedocument.wordprocessingml.document")
    assert report.document_analysis is not None
    assert "https://bad.example/path" in report.document_analysis.embedded_urls


def test_batch_attachment_analyzer_scans_multiple_files():
    analyzer = AttachmentAnalyzer()
    result = analyzer.analyze_many([
        {"filename": "a.pdf", "payload": b"%PDF-1.4 /URI (https://a.example)", "mime": "application/pdf"},
        {"filename": "b.txt", "payload": b"hello", "mime": "text/plain"},
    ])
    assert result["total_results"] == 2
    assert {item["filename"] for item in result["results"]} == {"a.pdf", "b.txt"}


def test_executable_static_only_is_not_reported_as_fully_complete():
    report = AttachmentAnalyzer().analyze_bytes("sample.exe", b"MZ" + b"\x00" * 100)
    assert report.investigation_status == "INCONCLUSIVE"
    assert report.detonation_status == "NOT_CONFIGURED"


def test_lookalike_brand_domain_is_flagged_by_similarity():
    report = UrlSandboxRunner().analyze_url(
        "https://micros0ft.com/login",
        simulated_landing_html="<html><title>Welcome</title></html>",
    )
    assert report.page_features.typosquatted_brand == "Microsoft"
    assert report.verdict == "SUSPICIOUS"
