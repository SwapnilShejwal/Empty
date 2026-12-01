"""
QR Code Decoder & Generator Module.
Uses OpenCV multi-stage preprocessing for robust QR decoding from uploaded images
and live webcam frames, plus qrcode/Pillow for generating test/custom QR PNGs.
"""

from __future__ import annotations

import io
from typing import Tuple

import cv2
import numpy as np
import qrcode
from PIL import Image


def _try_decode(detector: cv2.QRCodeDetector, img: np.ndarray) -> str | None:
    """Attempt both single and multi QR decoding on an OpenCV image array."""
    if img is None or img.size == 0:
        return None
    try:
        data, _, _ = detector.detectAndDecode(img)
        if data:
            return data.strip()
        ok, decoded_list, _, _ = detector.detectAndDecodeMulti(img)
        if ok and decoded_list:
            for item in decoded_list:
                if item and item.strip():
                    return item.strip()
    except cv2.error:
        return None
    return None


def decode_qr_bytes(image_bytes: bytes) -> Tuple[str | None, str]:
    """
    Decode a QR code from raw image bytes.
    Returns (decoded_payload_or_None, stage_used).
    """
    if not image_bytes:
        return None, "empty"

    np_arr = np.frombuffer(image_bytes, dtype=np.uint8)
    bgr = cv2.imdecode(np_arr, cv2.IMREAD_COLOR)
    if bgr is None:
        # Fallback via Pillow for uncommon image formats
        try:
            pil_img = Image.open(io.BytesIO(image_bytes)).convert("RGB")
            bgr = cv2.cvtColor(np.array(pil_img), cv2.COLOR_RGB2BGR)
        except Exception:
            return None, "invalid_image"

    detector = cv2.QRCodeDetector()
    gray = cv2.cvtColor(bgr, cv2.COLOR_BGR2GRAY)

    # 1. Original color
    res = _try_decode(detector, bgr)
    if res:
        return res, "original"

    # 2. Grayscale
    res = _try_decode(detector, gray)
    if res:
        return res, "grayscale"

    # 3. Upscale 2x (helps small/webcam QR codes)
    up2 = cv2.resize(gray, None, fx=2.0, fy=2.0, interpolation=cv2.INTER_CUBIC)
    res = _try_decode(detector, up2)
    if res:
        return res, "upscale_2x"

    # 4. CLAHE contrast enhancement
    clahe = cv2.createCLAHE(clipLimit=2.5, tileGridSize=(8, 8))
    enhanced = clahe.apply(up2)
    res = _try_decode(detector, enhanced)
    if res:
        return res, "clahe_contrast"

    # 5. Adaptive Gaussian Thresholding
    thresh = cv2.adaptiveThreshold(
        enhanced, 255, cv2.ADAPTIVE_THRESH_GAUSSIAN_C, cv2.THRESH_BINARY, 21, 5
    )
    res = _try_decode(detector, thresh)
    if res:
        return res, "adaptive_threshold"

    # 6. Sharpened grayscale
    kernel = np.array([[0, -1, 0], [-1, 5, -1], [0, -1, 0]], dtype=np.float32)
    sharp = cv2.filter2D(up2, -1, kernel)
    res = _try_decode(detector, sharp)
    if res:
        return res, "sharpened"

    # 7. Inverted (for white-on-black QR codes)
    inverted = cv2.bitwise_not(gray)
    res = _try_decode(detector, inverted)
    if res:
        return res, "inverted"

    return None, "not_detected"


def generate_qr_png(payload: str, box_size: int = 10, border: int = 4) -> bytes:
    """Generate a clean PNG QR code image for the given text/URL payload."""
    qr = qrcode.QRCode(
        version=None,
        error_correction=qrcode.constants.ERROR_CORRECT_M,
        box_size=max(4, min(box_size, 20)),
        border=max(2, min(border, 8)),
    )
    qr.add_data(payload)
    qr.make(fit=True)
    img = qr.make_image(fill_color="#0f172a", back_color="#ffffff").convert("RGB")
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return buf.getvalue()
