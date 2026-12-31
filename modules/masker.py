from urllib.parse import urlparse

def mask_url_demo(target_url: str, fake_domain: str, keyword: str) -> dict:
    if not target_url.startswith(("http://", "https://")):
        target_url = "https://" + target_url

    parsed = urlparse(target_url)
    clean_fake = fake_domain.replace("https://", "").replace("http://", "").strip("/")
    clean_kw = keyword.strip().replace(" ", "-")

    if clean_kw:
        masked = f"https://{clean_fake}-{clean_kw}@{parsed.netloc}{parsed.path}"
    else:
        masked = f"https://{clean_fake}@{parsed.netloc}{parsed.path}"

    return {
        "original_url": target_url,
        "masked_demo": masked,
        "note": (
            "Educational demo only: Browsers ignore everything before '@' and "
            f"actually connect to '{parsed.netloc}'."
        )
    }
