

from threat_intel import check_url_reputation

test_urls = [
    "https://google.com",
    "http://testsafebrowsing.appspot.com/s/malware.html"
]

for test_url in test_urls:

    print("\n" + "=" * 55)
    print("Testing URL:", test_url)

    result = check_url_reputation(test_url)

    print("\nGoogle Safe Browsing Result:")
    print(result)

    print("=" * 55)
