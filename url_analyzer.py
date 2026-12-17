
import re
import ipaddress
import socket
import requests

from urllib.parse import urlparse, urljoin, unquote

# ==========================================
# DOMAIN IMPERSONATION DETECTION
# ==========================================

def detect_domain_impersonation(domain):

    trusted_brands = [
        "google",
        "paypal",
        "amazon",
        "microsoft",
        "apple",
        "facebook",
        "instagram",
        "netflix",
        "whatsapp",
        "linkedin",
        "sbi",
        "flipkart",
        "phonepe",
        "paytm"
    ]

    result = {
        "detected": False,
        "brand": None,
        "reason": None
    }

    # Remove common subdomains and split domain labels
    labels = domain.lower().rstrip(".").split(".")

    # Ignore common infrastructure prefixes
    labels = [
        label for label in labels
        if label not in ("www", "mail", "api", "m")
    ]

    # Common character substitutions
    def normalize(text):
        return (
            text.replace("0", "o")
                .replace("1", "l")
                .replace("3", "e")
                .replace("5", "s")
                .replace("7", "t")
        )

    # Edit distance calculation
    def edit_distance(a, b):

        previous = list(range(len(b) + 1))

        for i, char_a in enumerate(a, 1):

            current = [i]

            for j, char_b in enumerate(b, 1):

                cost = 0 if char_a == char_b else 1

                current.append(min(
                    current[j - 1] + 1,
                    previous[j] + 1,
                    previous[j - 1] + cost
                ))

            previous = current

        return previous[-1]

    # Check individual labels and hyphen-separated words
    candidates = []

    for label in labels:
        candidates.append(label)
        candidates.extend(label.split("-"))

    for brand in trusted_brands:

        for candidate in candidates:

            normalized = normalize(candidate)

            if normalized == brand and candidate != brand:

                result["detected"] = True
                result["brand"] = brand
                result["reason"] = (
                    "Domain uses character substitutions "
                    "to imitate " + brand + "."
                )

                return result

            # Detect small spelling variations
            if (
                len(candidate) >= 5
                and candidate != brand
                and edit_distance(normalized, brand) == 1
            ):

                result["detected"] = True
                result["brand"] = brand
                result["reason"] = (
                    "Domain spelling closely resembles "
                    + brand + "."
                )

                return result

    return result


# ==========================================
# 1. URL REDIRECT ANALYSIS
# ==========================================


def analyze_redirects(url, max_redirects=10):

    redirect_info = {
        "redirect_count": 0,
        "redirect_chain": [],
        "final_url": url,
        "redirect_detected": False,
        "cross_domain_redirect": False,
        "https_downgrade": False,
        "loop_detected": False,
        "suspicious_destination": False,
        "suspicious_reasons": [],
        "error": None
    }

    def is_public_host(host):
        try:
            ip = ipaddress.ip_address(host)
            return ip.is_global

        except ValueError:
            try:
                addresses = socket.getaddrinfo(host, None)

                return bool(addresses) and all(
                    ipaddress.ip_address(item[4][0]).is_global
                    for item in addresses
                )

            except (socket.gaierror, ValueError):
                return False

    current_url = url
    visited_urls = set()

    try:

        for _ in range(max_redirects + 1):

            parsed_url = urlparse(current_url)

            if (
                parsed_url.scheme not in ("http", "https")
                or not parsed_url.hostname
                or parsed_url.username is not None
                or parsed_url.password is not None
            ):
                raise ValueError("Unsafe redirect destination.")

            if not is_public_host(parsed_url.hostname):
                raise ValueError(
                    "Redirect destination resolves to a private, "
                    "local, or non-public address."
                )

            normalized_url = current_url.rstrip("/")

            if normalized_url in visited_urls:
                redirect_info["loop_detected"] = True
                redirect_info["suspicious_destination"] = True
                redirect_info["suspicious_reasons"].append(
                    "Redirect loop detected."
                )
                raise ValueError("Redirect loop detected.")

            visited_urls.add(normalized_url)

            response = requests.get(
                current_url,
                allow_redirects=False,
                timeout=10,
                stream=True,
                headers={"User-Agent": "ScamSignal/1.0"},
                verify=True
            )

            status = response.status_code
            location = response.headers.get("Location")

            if status not in (301, 302, 303, 307, 308) or not location:
                response.close()
                break

            if redirect_info["redirect_count"] >= max_redirects:
                response.close()
                raise ValueError("Maximum redirect limit exceeded.")

            next_url = urljoin(current_url, location)
            next_parsed = urlparse(next_url)

            if (
                next_parsed.scheme not in ("http", "https")
                or not next_parsed.hostname
            ):
                response.close()
                raise ValueError("Invalid redirect destination.")

            # Record each redirect

            redirect_info["redirect_chain"].append({
                "source": current_url,
                "destination": next_url,
                "status_code": status
            })

            redirect_info["redirect_count"] += 1
            redirect_info["redirect_detected"] = True

            original_host = parsed_url.hostname.lower()
            destination_host = next_parsed.hostname.lower()

            # External domain detection

            if original_host != destination_host:
                redirect_info["cross_domain_redirect"] = True

            # HTTPS downgrade detection

            if (
                parsed_url.scheme == "https"
                and next_parsed.scheme == "http"
            ):
                redirect_info["https_downgrade"] = True

            # Suspicious destination checks

            try:
                ipaddress.ip_address(destination_host)

                redirect_info["suspicious_destination"] = True
                redirect_info["suspicious_reasons"].append(
                    "Redirect destination uses an IP address."
                )

            except ValueError:
                pass

            if any(
                label.startswith("xn--")
                for label in destination_host.split(".")
            ):
                redirect_info["suspicious_destination"] = True
                redirect_info["suspicious_reasons"].append(
                    "Redirect destination contains Punycode."
                )

            current_url = next_url
            response.close()

        redirect_info["final_url"] = current_url

    except (requests.RequestException, ValueError) as e:

        redirect_info["error"] = str(e)
        redirect_info["final_url"] = current_url

    return redirect_info


            

            

            

            


            

# ==========================================
# 2. MAIN URL ANALYSIS
# ==========================================

def analyze_url(url):

    result = {
    "risk_score": 0,
    "risk_level": "Low",
    "findings": [],
    "domain": "",
    "protocol": "",
    "url": "",
    "redirect_count": 0,
    "redirect_chain": [],
    "final_url": "",
    "error": None
}
    # 1. Validate input

    if not url or not isinstance(url, str):
        result["risk_level"] = "Invalid"
        result["findings"] = ["Please enter a valid URL."]
        result["error"]= "Please enter a valid URL."
        return result

    url = url.strip()

    if not re.match(r"^https?://", url, re.IGNORECASE):
        url = "https://" + url

    try:
        parsed = urlparse(url)

        domain = parsed.hostname
        protocol = parsed.scheme.lower()

        if protocol not in ("http", "https"):
            raise ValueError("Unsupported protocol")

        if not domain:
            raise ValueError("Missing domain")

        # Validate domain or IP address

        try:
            ipaddress.ip_address(domain)

        except ValueError:

            if (
                "." not in domain
                or len(domain) > 253
                or any(
                    not label or len(label) > 63
                    for label in domain.rstrip(".").split(".")
                )
                or any(
                    not re.fullmatch(r"[a-zA-Z0-9-]+", label)
                    or label.startswith("-")
                    or label.endswith("-")
                    for label in domain.rstrip(".").split(".")
                )
            ):
                raise ValueError("Invalid domain")

        _ = parsed.port
        domain = domain.lower()

    except (ValueError, TypeError):
        result["risk_level"] = "Invalid"
        result["findings"] = ["The submitted URL is invalid."]
        result["error"] = "The submitted URL is invalid."
        return result

    result["domain"] = domain
    result["protocol"] = protocol.upper()
    result["url"] = url

    score = 0
    findings = []

    # Domain Impersonation Detection

    impersonation = detect_domain_impersonation(domain)

    result["domain_impersonation"] = impersonation["detected"]
    result["suspicious_brand"] = impersonation["brand"]

    if impersonation["detected"]:

        score += 25

        findings.append(
            "Possible brand impersonation detected: "
            + impersonation["reason"]
        )


   
    # 2. URL Redirect Analysis

    
    # 2. URL Redirect Analysis

    redirect_info = analyze_redirects(url)

    result["redirect_count"] = redirect_info["redirect_count"]
    result["redirect_chain"] = redirect_info["redirect_chain"]
    result["final_url"] = redirect_info["final_url"]

    # Excessive redirects

    if redirect_info["redirect_count"] >= 5:
        score += 20
        findings.append(
            "URL passes through an excessive number of redirects."
        )

    elif redirect_info["redirect_count"] >= 3:
        score += 15
        findings.append(
            "URL passes through multiple redirects."
        )

    elif redirect_info["redirect_detected"]:
        score += 5
        findings.append(
            "URL redirects to another destination."
        )

    # External domain redirect

    if redirect_info["cross_domain_redirect"]:
        score += 15
        findings.append(
            "URL redirects to a different domain."
        )

    # HTTPS downgrade

    if redirect_info["https_downgrade"]:
        score += 15
        findings.append(
            "URL redirects from secure HTTPS to insecure HTTP."
        )

    # Redirect loop

    if redirect_info["loop_detected"]:
        score += 25
        findings.append(
            "Suspicious redirect loop detected."
        )

    # Suspicious destination

    if redirect_info["suspicious_destination"]:
        score += 20
        findings.append(
            "Redirect destination contains suspicious characteristics."
        )

    for reason in redirect_info["suspicious_reasons"]:
        findings.append(reason)

    # Redirect analysis errors

    if redirect_info["error"]:
        findings.append(
            "Redirect analysis could not be completed: "
            + redirect_info["error"]
        )


    # 3. HTTPS verification

    if protocol != "https":
        score += 15
        findings.append(
            "URL does not use HTTPS encryption."
        )

    # 4. IP address detection

    try:
        ipaddress.ip_address(domain)
        score += 25
        findings.append(
            "URL uses an IP address instead of a domain name."
        )

    except ValueError:
        pass

    # 5. URL shortener detection

    shorteners = [
        "bit.ly",
        "tinyurl.com",
        "t.co",
        "is.gd",
        "cutt.ly",
        "rebrand.ly",
        "shorturl.at",
        "ow.ly"
    ]

    if domain in shorteners:
        score += 20
        findings.append(
            "URL uses a link shortening service. "
            "The final destination cannot be verified by this check."
        )

    # 6. Suspicious keyword detection

    keywords = [
        "login", "verify", "update",
        "secure", "banking", "password",
        "free", "claim", "reward",
        "signin", "account", "wallet"
    ]

    url_content = (
        parsed.path + " " + parsed.query
    ).lower()

    detected_keywords = [
        word for word in keywords
        if re.search(
            r"\b" + re.escape(word) + r"\b",
            url_content
        )
    ]

    if detected_keywords:
        score += 15
        findings.append(
            "URL contains potentially suspicious keywords: "
            + ", ".join(detected_keywords) + "."
        )

    # 7. Domain spoofing / deceptive structure

    if parsed.username is not None or parsed.password is not None:
        score += 25
        findings.append(
            "URL contains user information before the domain, "
            "which may be used to disguise the actual destination."
        )

    # 8. Punycode detection

    if any(label.startswith("xn--") for label in domain.split(".")):
        score += 20
        findings.append(
            "Domain contains Punycode characters that may "
            "represent visually deceptive characters."
        )

    # 9. Excessive hyphens

    if domain.count("-") >= 3:
        score += 15
        findings.append(
            "Domain contains multiple hyphens."
        )

    # 10. Excessive subdomains

    if len(domain.rstrip(".").split(".")) >= 5:
        score += 15
        findings.append(
            "Domain contains an unusually large number of subdomains."
        )
    
    # 11. Suspicious File Extension Detection

    dangerous_extensions = [
        ".exe",
        ".scr",
        ".bat",
        ".cmd",
        ".msi",
        ".ps1",
        ".vbs",
        ".jar",
        ".com",
        ".hta",
        ".pif"
    ]

    document_extensions = [
        ".pdf",
        ".jpg",
        ".jpeg",
        ".png",
        ".doc",
        ".docx",
        ".xls",
        ".xlsx",
        ".txt"
    ]

    # Extract the final filename from the URL path

    filename = unquote(parsed.path).rstrip("/").split("/")[-1].lower()

    detected_extension = next(
        (
            ext for ext in dangerous_extensions
            if filename.endswith(ext)
        ),
        None
    )

    if detected_extension:

        score += 25

        # Check for misleading double extensions

        previous_extension = next(
            (
                ext for ext in document_extensions
                if filename[:-len(detected_extension)].endswith(ext)
            ),
            None
        )

        if previous_extension:

            findings.append(
                "Potentially deceptive double file extension detected: "
                + previous_extension + detected_extension + "."
            )

        else:

            findings.append(
                "URL points to a potentially dangerous file type: "
                + detected_extension + "."
            )

    # 11. URL length analysis

    if len(url) > 100:
        score += 10
        findings.append(
            "URL has an unusually long structure."
        )

    # 12. Final Risk Classification

    score = min(score, 100)

    if score >= 50:
        risk_level = "High"

    elif score >= 25:
        risk_level = "Suspicious"

    else:
        risk_level = "Low"

    if not findings:
        findings.append(
            "No suspicious patterns were detected by the current checks."
        )

    result["risk_score"] = score
    result["risk_level"] = risk_level
    result["findings"] = findings

    return result
