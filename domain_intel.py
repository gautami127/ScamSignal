
import requests
import tldextract
import socket
import ssl

from datetime import datetime, timezone
from urllib.parse import urlparse


def analyze_domain(url):

    result = {
        "domain": "Not available",
        "registration_date": "Unavailable",
        "domain_age": "Unavailable",
        "registrar": "Unavailable",
        "domain_status": [],
        "ssl_status": "Not checked",
        "ssl_expiry": "Unavailable",
        "indicators": []
    }

    try:
        parsed_url = urlparse(url)

        hostname = parsed_url.hostname

        if not hostname:
            result["indicators"].append("Invalid domain name.")
            return result

        # Extract registered domain
        extracted = tldextract.extract(hostname)
        domain = extracted.top_domain_under_public_suffix

        if not domain:
            result["indicators"].append(
                "Registered domain could not be identified."
            )
            return result

        result["domain"] = domain

        # DOMAIN REGISTRATION INFORMATION (RDAP)

        try:
            rdap_url = f"https://rdap.org/domain/{domain}"

            response = requests.get(
                rdap_url,
                headers={"Accept": "application/rdap+json"},
                timeout=12
            )

            if response.status_code == 200:

                data = response.json()

                # Registration date
                for event in data.get("events", []):

                    if event.get("eventAction") == "registration":

                        date_text = event.get("eventDate")

                        registration_date = datetime.fromisoformat(
                            date_text.replace("Z", "+00:00")
                        )

                        result["registration_date"] = (
                            registration_date.strftime("%d %B %Y")
                        )

                        age_days = (
                            datetime.now(timezone.utc) - registration_date
                        ).days

                        result["domain_age"] = f"{age_days} days"

                        if age_days < 30:
                            result["indicators"].append(
                                "Recently registered domain (less than 30 days)."
                            )

                        break

                # Registrar information
                for entity in data.get("entities", []):

                    if "registrar" in entity.get("roles", []):

                        vcard = entity.get("vcardArray", [])

                        if len(vcard) > 1:

                            for item in vcard[1]:

                                if item[0] == "fn":
                                    result["registrar"] = item[3]
                                    break

                        break

                # Domain status
                result["domain_status"] = data.get("status", [])

            elif response.status_code == 404:

                result["indicators"].append(
                    "No registration record was returned by RDAP."
                )

            else:

                result["indicators"].append(
                    "Domain registration lookup is unavailable."
                )

        except (requests.RequestException, ValueError, TypeError):
            result["indicators"].append(
                "Could not retrieve domain registration information."
            )

        # SSL CERTIFICATE ANALYSIS

        if parsed_url.scheme.lower() == "https":

            try:

                context = ssl.create_default_context()

                port = parsed_url.port or 443

                with socket.create_connection(
                    (hostname, port), timeout=8
                ) as connection:

                    with context.wrap_socket(
                        connection, server_hostname=hostname
                    ) as secure_socket:

                        certificate = secure_socket.getpeercert()

                        expiry_text = certificate.get("notAfter")

                        if expiry_text:

                            expiry_date = datetime.strptime(
                                expiry_text,
                                "%b %d %H:%M:%S %Y %Z"
                            ).replace(tzinfo=timezone.utc)

                            result["ssl_expiry"] = (
                                expiry_date.strftime("%d %B %Y")
                            )

                            if expiry_date > datetime.now(timezone.utc):

                                result["ssl_status"] = "Valid"

                            else:

                                result["ssl_status"] = "Expired"

                                result["indicators"].append(
                                    "SSL certificate has expired."
                                )

            except (OSError, ssl.SSLError, ValueError):

                result["ssl_status"] = "Invalid or unavailable"

                result["indicators"].append(
                    "SSL certificate verification failed."
                )

        else:

            result["ssl_status"] = "Not using HTTPS"

            result["indicators"].append(
                "Website does not use HTTPS."
            )

    except Exception:
        result["indicators"].append(
            "Domain analysis could not be completed."
        )

    return result
