
import os
import requests
from dotenv import load_dotenv

load_dotenv()

API_KEY = os.getenv("GOOGLE_SAFE_BROWSING_API_KEY")

API_URL = (
    "https://safebrowsing.googleapis.com/v4/"
    "threatMatches:find"
)



def check_url_reputation(url):

    if not API_KEY:
        return {
            "status": "error",
            "message": "Google API key is missing."
        }

    payload = {
        "client": {
            "clientId": "ScamSignal",
            "clientVersion": "1.0.0"
        },
        "threatInfo": {
            "threatTypes": [
                "MALWARE",
                "SOCIAL_ENGINEERING",
                "UNWANTED_SOFTWARE"
            ],
            "platformTypes": ["ANY_PLATFORM"],
            "threatEntryTypes": ["URL"],
            "threatEntries": [
                {"url": url}
            ]
        }
    }

    try:
        response = requests.post(
            API_URL,
            params={"key": API_KEY},
            json=payload,
            timeout=15
        )

        if not response.ok:
            return {
                "status": "error",
                "message": (
                    "Google API returned HTTP "
                    + str(response.status_code)
                    + ". Check API configuration and restrictions."
                )
            }

        data = response.json()
        matches = data.get("matches", [])

        if matches:
            return {
                "status": "unsafe",
                "message": "Google Safe Browsing identified a potential threat.",
                "threats": matches
            }

        return {
            "status": "safe",
            "message": ""
        }

    except requests.exceptions.Timeout:
        return {
            "status": "error",
            "message": "Google Safe Browsing request timed out."
        }

    except requests.exceptions.RequestException:
        return {
            "status": "error",
            "message": "Could not connect to Google Safe Browsing."
        }

    except ValueError:
        return {
            "status": "error",
            "message": "Google returned an unexpected response format."
        }

