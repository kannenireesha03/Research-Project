
from playwright.sync_api import sync_playwright

with sync_playwright() as p:
    try:
        print("Testing Chromium...")
        browser = p.chromium.launch(headless=True)
        print("Chromium launched successfully!")
        browser.close()

    except Exception as e:
        print("CHROMIUM ERROR:")
        print(repr(e))

    try:
        print("\nTesting Microsoft Edge...")
        browser = p.chromium.launch(
            channel="msedge",
            headless=True
        )
        print("Edge launched successfully!")
        browser.close()

    except Exception as e:
        print("EDGE ERROR:")
        print(repr(e))
