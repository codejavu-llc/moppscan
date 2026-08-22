"""URL filter ranking / dedup — no network."""

from __future__ import annotations

from moppscan.core.url_filter import filter_urls


def test_drops_static_and_dedups():
    urls = [
        "https://a.example/app.js",
        "https://a.example/page?id=1",
        "https://a.example/page?id=2",
        "https://a.example/login?redirect=/",
        "https://a.example/static.png",
    ]
    out, stats = filter_urls(urls)
    assert stats.after_static == 3
    assert stats.after_dedup == 2  # ?id=1 and ?id=2 collapse
    assert out[0].startswith("https://a.example/login")  # PP-prone param ranks first
    assert all(not u.endswith((".js", ".png")) for u in out)
