
from io import BytesIO

from flask import render_template, request
from playwright.sync_api import sync_playwright


def generate_report(result):

    # Render the existing ScamSignal report template
    html = render_template(
        "result.html",
        result=result,
        error=None
    )

    # Set base URL so CSS, icons and external resources load correctly
    base_tag = f'<base href="{request.url_root}">'
    html = html.replace("<head>", f"<head>{base_tag}", 1)

    # PDF-specific styling
    print_css = """

        @page {
            size: A4;
            margin: 12mm;
        }

        * {
            -webkit-print-color-adjust: exact !important;
            print-color-adjust: exact !important;
        }

        html,
        body {
            width: 100% !important;
            height: auto !important;
        }

        body {
            background: #f5f8fc !important;
        }

        /* Hide navigation and interactive controls */

        .report-nav,
        .report-actions,
        .share-report-button,
        .analyze-again {
            display: none !important;
        }

        /* Main report layout */

        .report-main {
            width: 100% !important;
            max-width: 100% !important;
            margin: 0 auto !important;
            padding: 0 !important;
        }

        .report-heading {
            break-after: avoid;
            page-break-after: avoid;
        }

        /* Preserve the risk overview and findings layout */

        .report-grid {
            display: grid !important;
            grid-template-columns: 0.85fr 1.4fr !important;
            gap: 16px !important;
            align-items: stretch !important;
            break-inside: avoid;
            page-break-inside: avoid;
        }

        .risk-overview,
        .findings-panel {
            break-inside: avoid;
            page-break-inside: avoid;
        }

        /* Keep individual report sections together */

        .url-preview,
        .recommendation-panel,
        .safe-browsing-panel,
        .domain-intelligence-panel {
            break-inside: avoid;
            page-break-inside: avoid;
            margin-bottom: 16px !important;
        }

        /* Redirect analysis */

        .redirect-analysis-panel {
            break-inside: auto;
            page-break-inside: auto;
        }

        .redirect-chain-item {
            break-inside: avoid;
            page-break-inside: avoid;
        }

        .redirect-chain-connector {
            break-inside: avoid;
            page-break-inside: avoid;
        }

        .redirect-destination p,
        .redirect-chain-item p,
        .url-details p {
            overflow-wrap: anywhere !important;
            word-break: break-word !important;
        }

        /* Security findings */

        .finding-item {
            break-inside: avoid;
            page-break-inside: avoid;
        }

        /* Preserve report colours and icons */

        .risk-circle,
        .risk-circle-inner,
        .recommendation-icon,
        .finding-icon,
        .threat-status,
        .threat-tag {
            -webkit-print-color-adjust: exact !important;
            print-color-adjust: exact !important;
        }

        /* Avoid unnecessary page breaks */

        h1, h2, h3 {
            break-after: avoid;
            page-break-after: avoid;
        }

        /* Keep disclaimer visible */

        .report-disclaimer {
            margin-top: 18px !important;
        }

    """

    with sync_playwright() as p:

        browser = p.chromium.launch()

        try:

            page = browser.new_page(
                viewport={
                    "width": 1440,
                    "height": 1200
                },
                device_scale_factor=1
            )

            # Load the existing report HTML
            page.set_content(
                html,
                wait_until="networkidle"
            )

            # Wait for fonts to finish loading
            page.evaluate("() => document.fonts.ready")

            # Apply print layout before generating the PDF
            page.emulate_media(media="print")

            page.add_style_tag(content=print_css)

            # Wait for final layout and external resources
            page.wait_for_timeout(500)

            # Generate PDF
            pdf_bytes = page.pdf(
                format="A4",
                print_background=True,
                prefer_css_page_size=True,
                display_header_footer=False
            )

        finally:
            browser.close()

    return BytesIO(pdf_bytes)

