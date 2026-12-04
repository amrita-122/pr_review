from urllib.parse import urlparse

import httpx

ALLOWED_HOSTS = {"avatars.example-cdn.test"}


def fetch_avatar(url):
    parts = urlparse(url)
    if parts.scheme != "https" or parts.hostname not in ALLOWED_HOSTS:
        raise ValueError("host not allowed")
    return httpx.get(url, follow_redirects=False, timeout=5).content
