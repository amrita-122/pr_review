import httpx


def fetch_text(url):
    return httpx.get(url, follow_redirects=True, timeout=5).text
