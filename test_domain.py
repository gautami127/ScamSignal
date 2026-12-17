
from domain_intel import analyze_domain

test_urls = [
    "https://google.com",
    "https://github.com",
    "http://example.com"
]

for url in test_urls:

    print("\n" + "=" * 50)
    print("Testing:", url)

    result = analyze_domain(url)

    for key, value in result.items():
        print(f"{key}: {value}")

    print("=" * 50)
