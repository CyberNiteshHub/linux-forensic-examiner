"""Use the app's branding consistently in HTML and paginated PDF reports."""

from __future__ import annotations

from base64 import b64encode
from functools import lru_cache
from html import escape
from io import BytesIO
from pathlib import Path
import sys

from config.app_config import APP_NAME, BACKGROUND_PATH, LOGO_PATH


WATERMARK_OPACITY = 0.075
COVER_WATERMARK_OPACITY = 0.04
REPORT_BRANDING_CSS = f"""
  body {{ position: relative; isolation: isolate; }}
  .report-logo {{ display: block; margin: 0 auto 12px; }}
  .report-cover {{ max-width: 68em; margin: 0 auto 20px; text-align: center; overflow-wrap: anywhere; }}
  .report-watermark {{
    position: fixed; left: 50%; top: 50%; transform: translate(-50%, -50%);
    width: 84vw; max-height: 66vh; object-fit: contain; z-index: -1;
    opacity: {WATERMARK_OPACITY}; pointer-events: none;
  }}
  @media print {{
    .report-watermark {{ width: 84%; print-color-adjust: exact; }}
    .report-logo {{ break-after: avoid; }}
    h2 {{ break-after: avoid-page; }}
  }}
"""


@lru_cache(maxsize=2)
def _image_bytes(path: Path, max_width: int) -> bytes:
    if not path.is_file():
        return b""
    try:
        from PIL import Image, ImageDraw
    except ImportError:
        return path.read_bytes()

    with Image.open(path) as source:
        image = source.convert("RGBA" if path == LOGO_PATH else "RGB")
        image.thumbnail((max_width, max_width), Image.Resampling.LANCZOS)
        if path == BACKGROUND_PATH:
            width, height = image.size
            edge = max(1, min(width, height) // 8)
            alpha = Image.new("L", image.size)
            mask = ImageDraw.Draw(alpha)
            for inset in range(edge):
                mask.rectangle((inset, inset, width - 1 - inset, height - 1 - inset),
                               fill=round(255 * (inset + 1) / edge))
            image.putalpha(alpha)
        output = BytesIO()
        image.save(output, "PNG", optimize=True)
        return output.getvalue()


def _report_logo_html(width: int) -> str:
    logo = _image_bytes(LOGO_PATH, 240)
    if not logo:
        return ""
    encoded = b64encode(logo).decode("ascii")
    return (
        '<p align="center" style="margin: 0 0 10px">'
        f'<img class="report-logo" src="data:image/png;base64,{encoded}" alt="{APP_NAME} logo" width="{width}">'
        "</p>"
    )


def report_watermark_html() -> str:
    background = _image_bytes(BACKGROUND_PATH, 840)
    if not background:
        return ""
    encoded = b64encode(background).decode("ascii")
    return f'<img class="report-watermark" src="data:image/png;base64,{encoded}" alt="" aria-hidden="true">'


def report_cover_html(title: str, *details: str, landscape: bool = False, pdf: bool = False) -> str:
    """Use the same centered masthead in browsers and the Qt PDF renderer."""
    logo_width = 124 if landscape else 158
    if not pdf:
        logo_width = 108 if landscape else 138
    metadata = "".join(
        f'<p align="center" style="color: #475569; margin: 4px 0; font-size: 9pt">{escape(detail)}</p>'
        for detail in details if detail
    )
    return (
        '<div class="report-cover" align="center">'
        f'{_report_logo_html(logo_width)}'
        f'<p align="center" style="font-size: 9pt; font-weight: bold; color: #0f766e; '
        f'letter-spacing: 2px; margin: 0 0 7px">{escape(APP_NAME.upper())}</p>'
        '<h1 align="center" style="border: 0; padding: 0; margin: 0 0 8px; color: #0f172a; '
        f'font-size: {22 if landscape else 28}pt; line-height: 1.12">{escape(title)}</h1>'
        '<hr width="56" style="color: #0f766e; background-color: #0f766e; border: 0; height: 2px">'
        f'{metadata}</div>'
    )


def reportlab_cover(title: str, *details: str, landscape: bool = False) -> list:
    from reportlab.lib.colors import HexColor
    from reportlab.lib.enums import TA_CENTER
    from reportlab.lib.styles import ParagraphStyle
    from reportlab.platypus import HRFlowable, Image, KeepTogether, Paragraph, Spacer

    center = ParagraphStyle("CoverCenter", alignment=TA_CENTER, textColor=HexColor("#475569"),
                            fontName="Helvetica", fontSize=9, leading=12, splitLongWords=True)
    brand = ParagraphStyle("CoverBrand", parent=center, fontName="Helvetica-Bold",
                           fontSize=9, leading=11, textColor=HexColor("#0f766e"))
    heading = ParagraphStyle("CoverTitle", parent=center, fontName="Helvetica-Bold",
                             fontSize=22 if landscape else 24, leading=26 if landscape else 29,
                             textColor=HexColor("#0f172a"))
    cover = [Spacer(1, 7 if landscape else 15)]
    logo = _image_bytes(LOGO_PATH, 240)
    if logo:
        side = 96 if landscape else 126
        cover.extend([Image(BytesIO(logo), width=side, height=side, kind="proportional", hAlign="CENTER"), Spacer(1, 8)])
    cover.extend([
        Paragraph(escape(APP_NAME.upper()), brand),
        Spacer(1, 6),
        Paragraph(escape(title), heading),
        Spacer(1, 8),
        HRFlowable(width=54, thickness=1.6, color=HexColor("#0f766e"), hAlign="CENTER"),
        Spacer(1, 8),
    ])
    cover.extend(Paragraph(escape(detail), center) for detail in details if detail)
    cover.append(Spacer(1, 13))
    return [KeepTogether(cover)]


def reportlab_table_stripes() -> list:
    from reportlab.lib.colors import Color

    return [None, Color(241 / 255, 245 / 255, 249 / 255, alpha=0.48)]


def draw_reportlab_watermark(canvas, doc) -> None:
    if not hasattr(canvas, "_report_watermark"):
        from reportlab.lib.utils import ImageReader

        background = _image_bytes(BACKGROUND_PATH, 840)
        canvas._report_watermark = ImageReader(BytesIO(background)) if background else None
    image = canvas._report_watermark
    if image is None:
        return
    width, height = doc.pagesize
    image_width, image_height = image.getSize()
    scale = min(width * 0.84 / image_width, height * 0.66 / image_height)
    w, h = image_width * scale, image_height * scale
    canvas.saveState()
    canvas.setFillAlpha(COVER_WATERMARK_OPACITY if canvas.getPageNumber() == 1 else WATERMARK_OPACITY)
    canvas.drawImage(image, (width - w) / 2, (height - h) / 2, w, h, mask="auto")
    canvas.restoreState()


def write_branded_qt_pdf(html: str, output_path: Path, *, landscape: bool = False) -> None:
    """Render the Qt fallback with a watermark beneath the content on each page."""
    from PySide6.QtCore import QMarginsF, QRectF, QSizeF, Qt
    from PySide6.QtGui import (
        QAbstractTextDocumentLayout, QColor, QFont, QFontDatabase, QImage, QPageLayout, QPageSize, QPainter, QPdfWriter,
        QTextDocument,
    )

    writer = QPdfWriter(str(output_path))
    writer.setResolution(96)
    writer.setPageSize(QPageSize(QPageSize.PageSizeId.A4))
    if landscape:
        writer.setPageOrientation(QPageLayout.Orientation.Landscape)
    writer.setPageMargins(QMarginsF(14, 14, 14, 14), QPageLayout.Unit.Millimeter)
    size = QSizeF(writer.pageLayout().paintRectPixels(writer.resolution()).size())
    content_height = size.height() - 18

    # Offscreen Qt can start without a registered font database on Windows.
    # Load local system Arial for this PDF path when the desktop fonts are unavailable.
    if sys.platform == "win32" and not QFontDatabase.families():
        fonts = Path("C:/Windows/Fonts")
        for name in ("arial.ttf", "arialbd.ttf", "ariali.ttf", "arialbi.ttf"):
            if (fonts / name).is_file():
                QFontDatabase.addApplicationFont(str(fonts / name))
    doc = QTextDocument()
    if "Arial" in QFontDatabase.families():
        doc.setDefaultFont(QFont("Arial", 10))
    layout = doc.documentLayout()
    layout.setPaintDevice(writer)
    doc.setDocumentMargin(0)
    doc.setHtml(html)
    doc.setPageSize(QSizeF(size.width(), content_height))
    context = QAbstractTextDocumentLayout.PaintContext()
    context.palette.setColor(context.palette.ColorRole.Text, Qt.GlobalColor.black)

    watermark = QImage.fromData(_image_bytes(BACKGROUND_PATH, 840))
    target = QRectF()
    if not watermark.isNull():
        scale = min(size.width() * 0.92 / watermark.width(), size.height() * 0.70 / watermark.height())
        w, h = watermark.width() * scale, watermark.height() * scale
        target = QRectF((size.width() - w) / 2, (size.height() - h) / 2, w, h)

    painter = QPainter()
    if not painter.begin(writer):
        raise OSError(f"Could not open PDF for writing: {output_path}")
    try:
        page_count = doc.pageCount()
        for index in range(page_count):
            if index and not writer.newPage():
                raise OSError(f"Could not write the next PDF page: {output_path}")
            if not target.isEmpty():
                painter.save()
                painter.setOpacity(COVER_WATERMARK_OPACITY if index == 0 else WATERMARK_OPACITY)
                painter.setRenderHint(QPainter.RenderHint.SmoothPixmapTransform)
                painter.drawImage(target, watermark)
                painter.restore()
            painter.save()
            painter.setClipRect(QRectF(0, 0, size.width(), content_height))
            offset = index * content_height
            painter.translate(0, -offset)
            context.clip = QRectF(0, offset, size.width(), content_height)
            layout.draw(painter, context)
            painter.restore()
            painter.save()
            font = painter.font()
            font.setPointSize(8)
            painter.setFont(font)
            painter.setPen(QColor("#64748b"))
            painter.drawText(
                QRectF(0, content_height, size.width(), 18),
                int(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter),
                f"Page {index + 1} of {page_count}",
            )
            painter.restore()
    finally:
        painter.end()
