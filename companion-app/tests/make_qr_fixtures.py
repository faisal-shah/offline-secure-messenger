# /// script
# requires-python = ">=3.10"
# dependencies = [
#     "qrcode",
#     "pillow",
# ]
# ///
"""Regenerate the QR-code image fixtures used by the Companion tests.

Run from the repository root:
    uv run --with qrcode --with pillow --no-project \
        python3 companion-app/tests/make_qr_fixtures.py
"""
from pathlib import Path

import qrcode
from PIL import Image, ImageDraw

OUT = Path(__file__).resolve().parent / "fixtures"
FIXTURES = {
    "totp_qr_sha1.png":
        "otpauth://totp/ACME%20Co:alice%2Bops%40example.com"
        "?secret=JBSWY3DPEHPK3PXP&issuer=ACME%20Co"
        "&algorithm=SHA1&digits=6&period=30",
    "totp_qr_sha256.png":
        "otpauth://totp/Cloud%20Ops:bob%40example.com"
        "?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=Cloud%20Ops"
        "&algorithm=SHA256&digits=8&period=60",
    "totp_qr_invalid_hotp.png":
        "otpauth://hotp/ACME%20Co:alice%40example.com"
        "?secret=JBSWY3DPEHPK3PXP&issuer=ACME%20Co&counter=1",
}


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    for name, uri in FIXTURES.items():
        qr = qrcode.QRCode(
            version=None,
            error_correction=qrcode.constants.ERROR_CORRECT_M,
            box_size=7,
            border=4,
        )
        qr.add_data(uri)
        qr.make(fit=True)
        img = qr.make_image(fill_color="black", back_color="white").convert("RGB")
        img.save(OUT / name)
        print(f"wrote {OUT / name} ({img.width}x{img.height})")
    # Black-on-transparent variant: must still decode (canvas composite on white).
    src = Image.open(OUT / "totp_qr_sha256.png").convert("RGBA")
    px = src.load()
    for y in range(src.height):
        for x in range(src.width):
            r, g, b, _ = px[x, y]
            px[x, y] = (0, 0, 0, 0) if (r > 200 and g > 200 and b > 200) else (0, 0, 0, 255)
    src.save(OUT / "totp_qr_transparent.png")
    print(f"wrote {OUT / 'totp_qr_transparent.png'} ({src.width}x{src.height})")
    not_qr = Image.new("RGB", (240, 240), "white")
    draw = ImageDraw.Draw(not_qr)
    for i in range(0, 240, 20):
        draw.rectangle([i, 0, i + 10, 240], fill=(30, 80, 140))
    not_qr.save(OUT / "totp_not_qr.png")
    print(f"wrote {OUT / 'totp_not_qr.png'}")


if __name__ == "__main__":
    main()
