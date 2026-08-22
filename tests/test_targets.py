"""Target resolution — files, URLs, domains, stdin, dedup."""

from __future__ import annotations

from moppscan.cmd.targets import classify, normalize_url, read_targets


def test_classify_file(tmp_path):
    p = tmp_path / "urls.txt"
    p.write_text("https://a.example/\n")
    assert classify(str(p)) == "file"


def test_classify_url_and_domain():
    assert classify("https://app.example.com/p?id=1") == "url"
    assert classify("https://app.example.com/path") == "url"
    assert classify("example.com") == "domain"
    assert classify("https://example.com") == "domain"
    assert classify("https://example.com/") == "domain"


def test_normalize_url():
    assert normalize_url("example.com") == "https://example.com"
    assert normalize_url("http://example.com") == "http://example.com"


def test_read_targets_dedup_and_comments(tmp_path):
    p = tmp_path / "t.txt"
    p.write_text("# ignore\nhttps://a.example/\nhttps://a.example/\n\nhttps://b.example/\n")
    got = read_targets(str(p), ["https://b.example/"], read_stdin=False)
    assert got == ["https://b.example/", "https://a.example/"]
