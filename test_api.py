import requests

def test_safe_browsing():

    api_key = 'AIzaSyChDibHIZgvGsI81Aqa4qtythKZTPb0rgQ'

    url = f"https://safebrowsing.googleapis.com/v4/threatMatches:find?key={api_key}"

    payload = {
        "client": {
            "clientId": "scamsignal",
            "clientVersion": "1.0"
        },
        "threatInfo": {
            "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING"],
            "platformTypes": ["ANY_PLATFORM"],
            "threatEntryTypes": ["URL"],
            "threatEntries": [
                {"url": "http://testsafebrowsing.appspot.com/s/malware.html"}
            ]
        }
    }

    response = requests.post(url, json=payload)

    print("Status:", response.status_code)
    print("Response:", response.text)

test_safe_browsing()