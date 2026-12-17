
from flask import Flask, render_template, request, send_file
from report_generator import generate_report
from domain_intel import analyze_domain
from url_analyzer import analyze_url
from threat_intel import check_url_reputation


app = Flask(__name__)


# Homepage
@app.route("/")
def home():
    return render_template("index.html")


# URL Analysis
@app.route("/analyze", methods=["POST"])
def analyze():

    submitted_url = request.form.get("url", "").strip()

    if not submitted_url:
        return render_template(
            "index.html",
            error="Please enter a URL to analyze."
        )

    # Step 1: Analyze and validate URL
    analysis = analyze_url(submitted_url)

    # Step 2: Stop if URL is invalid
    if analysis.get("error"):
        return render_template(
            "index.html",
            error=analysis.get("error")
        )

    # Step 3: Google Safe Browsing check
    reputation = check_url_reputation(submitted_url)

    # Step 4: Domain intelligence
    domain_info = analyze_domain(submitted_url)

    # Step 5: Domain information
    domain = analysis.get("domain", "")

    domain_extension = (
        "." + domain.rsplit(".", 1)[-1]
        if "." in domain
        else "Unavailable"
    )

    # Step 6: Existing brand impersonation results
    brand_impersonation = analysis.get(
        "domain_impersonation", False
    )

    suspicious_brand = analysis.get("suspicious_brand")

    # Step 7: Get existing risk score
    score = analysis.get("risk_score", 0)

    # Step 8: Integrate threat intelligence
    if reputation.get("status") == "unsafe":
        score = max(score, 90)

    # Keep score within 0-100
    score = max(0, min(100, score))

    # Step 9: Determine final risk level
    if score >= 50:
        risk = "High Risk"
    elif score >= 25:
        risk = "Suspicious"
    else:
        risk = "Low Risk"

    # Step 10: Prepare findings
    warnings = list(analysis.get("findings", []))

    if reputation.get("status") == "unsafe":
        warnings.append(
            "Google Safe Browsing detected a potential threat."
        )

    elif reputation.get("status") == "error":
        warnings.append(
            "Google Safe Browsing verification is unavailable."
        )

    # Step 11: Prepare report
    result = {
        "url": submitted_url,
        "domain": analysis.get("domain", "Not available"),
        "protocol": analysis.get("protocol", "Not available"),

        # Risk information
        "score": score,
        "risk": risk,

        # Redirect analysis
        "redirect_count": analysis.get("redirect_count", 0),
        "redirect_chain": analysis.get("redirect_chain", []),
        "final_url": analysis.get("final_url", submitted_url),

        # Security findings
        "warnings": warnings,

        # Domain information
        "domain_name": domain,
        "domain_extension": domain_extension,
        "registration_date": domain_info.get("registration_date"),
        "domain_age": domain_info.get("domain_age"),
        "registrar": domain_info.get("registrar"),
        "domain_status": domain_info.get("domain_status"),
        "ssl_status": domain_info.get("ssl_status"),
        "ssl_expiry": domain_info.get("ssl_expiry"),
        "domain_indicators": domain_info.get("indicators"),

        # Brand impersonation
        "brand_impersonation": brand_impersonation,
        "suspected_brand": suspicious_brand,

        # Google Safe Browsing
        "threat_status": reputation.get("status", "error"),
        "threat_message": reputation.get("message", ""),
        "threat_types": [
            threat.get("threatType", "Unknown")
            for threat in reputation.get("threats", [])
        ]
    }

    return render_template("result.html", result=result)


# Share Security Report
@app.route("/share-report", methods=["POST"])
def share_report():

    report_data = request.get_json(silent=True)

    if not isinstance(report_data, dict) or not report_data.get("url"):
        return {"error": "Invalid report data."}, 400

    try:
        pdf_buffer = generate_report(report_data)

        return send_file(
            pdf_buffer,
            mimetype="application/pdf",
            download_name="ScamSignal_Security_Report.pdf",
            as_attachment=True
        )

    except Exception:
        app.logger.exception("PDF generation failed")
        return {"error": "Unable to generate the security report."}, 500


# Run Flask application
if __name__ == "__main__":
    app.run(debug=True)

