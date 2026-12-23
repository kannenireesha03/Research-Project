import re
import json
import requests
import tldextract

from bs4 import BeautifulSoup
from urllib.parse import (
    urlparse, urljoin, urldefrag, parse_qs, urlencode
)


# ============================================================
# JOB VACANCY VERIFICATION
# Browser support: Microsoft Edge + Playwright
# Fallback: requests + BeautifulSoup
#
# Install:
#   py -m pip install requests beautifulsoup4 tldextract playwright
#
# Edge is used through:
#   p.chromium.launch(channel="msedge", headless=True)
#
# This module gathers supporting evidence. It does not prove
# recruiter identity or guarantee that a job offer is genuine.
# ============================================================


# Common job ID parameter names used by ATS platforms.
JOB_ID_KEYS = {
    "pid", "jobid", "job_id", "job-id",
    "reqid", "req_id", "requisitionid",
    "requisition_id", "postingid", "posting_id"
}


# ============================================================
# 1. DOMAIN AND URL FUNCTIONS
# ============================================================

def get_registered_domain(url):
    """Return the registered domain, e.g. careers.example.com -> example.com."""
    try:
        hostname = urlparse(url).hostname or ""
        extracted = tldextract.extract(hostname)

        if not extracted.domain or not extracted.suffix:
            return ""

        return extracted.domain + "." + extracted.suffix
    except Exception:
        return ""


def valid_url(url):
    try:
        parsed = urlparse((url or "").strip())
        return (
            parsed.scheme.lower() in ("http", "https")
            and bool(parsed.hostname)
        )
    except Exception:
        return False


def normalize_url(url):
    """Normalize a URL while retaining its query parameters."""
    try:
        url = urldefrag((url or "").strip())[0]
        parsed = urlparse(url)

        query_items = []
        for key, values in parse_qs(
            parsed.query, keep_blank_values=True
        ).items():
            for value in values:
                query_items.append((key, value))

        query = urlencode(sorted(query_items), doseq=True)

        return (
            parsed.scheme.lower(),
            (parsed.hostname or "").lower().removeprefix("www."),
            parsed.path.rstrip("/"),
            query
        )
    except Exception:
        return None


def same_url_ignoring_tracking(url_a, url_b):
    """
    Compare URLs while ignoring common tracking parameters.
    Job identifiers and meaningful query parameters are retained.
    """
    tracking_keys = {
        "utm_source", "utm_medium", "utm_campaign", "utm_term",
        "utm_content", "source", "src", "ref", "referrer"
    }

    try:
        def clean(url):
            parsed = urlparse(urldefrag(url)[0])
            params = parse_qs(parsed.query, keep_blank_values=True)
            kept = []
            for key, values in params.items():
                if key.lower() not in tracking_keys:
                    for value in values:
                        kept.append((key.lower(), value))
            return (
                parsed.scheme.lower(),
                (parsed.hostname or "").lower().removeprefix("www."),
                parsed.path.rstrip("/"),
                tuple(sorted(kept))
            )

        return clean(url_a) == clean(url_b)
    except Exception:
        return False


# ============================================================
# 2. PAGE FETCHING
# ============================================================

def fetch_page_with_requests(url):
    """Fetch a page using requests as a fallback."""
    headers = {
        "User-Agent": (
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
            "AppleWebKit/537.36 (KHTML, like Gecko) "
            "Chrome/120.0 Safari/537.36"
        )
    }

    try:
        response = requests.get(
            url,
            headers=headers,
            timeout=25,
            allow_redirects=True
        )
        response.raise_for_status()

        content_type = response.headers.get("Content-Type", "").lower()
        if "text/html" not in content_type:
            return None, "URL did not return an HTML webpage."

        soup = BeautifulSoup(response.text, "html.parser")
        title = soup.title.get_text(" ", strip=True) if soup.title else ""
        text = soup.get_text(" ", strip=True)

        return {
            "soup": soup,
            "title": title,
            "text": text,
            "final_url": response.url,
            "html": response.text,
            "fetch_method": "requests"
        }, "Page accessed successfully using requests."

    except requests.RequestException as error:
        return None, str(error)


def fetch_pages_with_edge(urls, timeout_ms=60000, wait_ms=7000):
    """
    Fetch multiple pages using installed Microsoft Edge via Playwright.
    Returns a dictionary: original_url -> (page_data, message).

    Requires:
        py -m pip install playwright
        py -m playwright install chromium

    Edge must be installed. It does not need to be on PATH when
    Playwright can locate it through channel='msedge'.
    """
    results = {}

    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        message = (
            "Playwright is not installed. Run: "
            "py -m pip install playwright"
        )
        for url in urls:
            results[url] = (None, message)
        return results

    browser = None

    try:
        with sync_playwright() as playwright:
            try:
                browser = playwright.chromium.launch(
                    channel="msedge",
                    headless=True
                )
            except Exception as error:
                message = (
                    "Could not launch Microsoft Edge through Playwright: "
                    + str(error)
                )
                for url in urls:
                    results[url] = (None, message)
                return results

            page = browser.new_page(
                viewport={"width": 1366, "height": 900}
            )
            page.set_default_timeout(timeout_ms)

            for url in urls:
                try:
                    response = page.goto(
                        url,
                        wait_until="domcontentloaded",
                        timeout=timeout_ms
                    )

                    # Allow JavaScript-rendered career portals to load.
                    page.wait_for_timeout(wait_ms)

                    # Wait for network to settle, but do not fail if the
                    # portal keeps analytics or background requests open.
                    try:
                        page.wait_for_load_state(
                            "networkidle",
                            timeout=10000
                        )
                    except Exception:
                        pass

                    html = page.content()
                    title = page.title()

                    try:
                        text = page.locator("body").inner_text()
                    except Exception:
                        text = BeautifulSoup(
                            html, "html.parser"
                        ).get_text(" ", strip=True)

                    soup = BeautifulSoup(html, "html.parser")

                    status_code = (
                        response.status if response is not None else None
                    )

                    results[url] = (
                        {
                            "soup": soup,
                            "title": title,
                            "text": text,
                            "final_url": page.url,
                            "html": html,
                            "fetch_method": "playwright-edge",
                            "http_status": status_code
                        },
                        "Page accessed using Microsoft Edge and Playwright."
                    )

                except Exception as error:
                    results[url] = (None, str(error))

            browser.close()
            browser = None

    except Exception as error:
        for url in urls:
            if url not in results:
                results[url] = (None, str(error))

    finally:
        if browser:
            try:
                browser.close()
            except Exception:
                pass

    return results


def fetch_pages(urls, prefer_browser=True):
    """
    Fetch pages with Edge first, then requests as fallback.
    Returns the same page-data structure regardless of method.
    """
    results = {}

    if prefer_browser:
        browser_results = fetch_pages_with_edge(urls)

        for url in urls:
            page_data, message = browser_results.get(
                url, (None, "No browser result.")
            )

            # Prefer browser output when it contains useful rendered text.
            if page_data and len(page_data.get("text", "").strip()) > 80:
                results[url] = (page_data, message)
            else:
                fallback_data, fallback_message = fetch_page_with_requests(url)

                if fallback_data and (
                    not page_data
                    or len(fallback_data.get("text", "")) >
                       len(page_data.get("text", ""))
                ):
                    results[url] = (
                        fallback_data,
                        "Requests fallback used. Browser result: " + message
                    )
                elif page_data:
                    results[url] = (page_data, message)
                else:
                    results[url] = (
                        None,
                        "Browser error: " + message
                        + " | Requests error: " + fallback_message
                    )

        return results

    for url in urls:
        results[url] = fetch_page_with_requests(url)

    return results


def fetch_page(url, prefer_browser=True):
    """Compatibility helper for code that expects one fetched page."""
    return fetch_pages([url], prefer_browser=prefer_browser)[url]


# ============================================================
# 3. EXTRACT JOB IDENTIFIERS
# ============================================================

def extract_job_ids(url):
    """
    Extract common identifiers from query strings and URL paths.
    Examples:
      ?pid=123456
      /careers/job/123456
    """
    identifiers = set()

    try:
        parsed = urlparse(url)
        params = parse_qs(parsed.query)

        for key, values in params.items():
            normalized_key = key.lower()
            if normalized_key in JOB_ID_KEYS:
                for value in values:
                    if value.strip():
                        identifiers.add(
                            (normalized_key, value.strip())
                        )

        path_patterns = [
            r"/jobs?/(\d+)",
            r"/requisition/([A-Za-z0-9_-]+)",
            r"/job/([A-Za-z0-9_-]+)"
        ]

        for pattern in path_patterns:
            match = re.search(
                pattern, parsed.path, re.IGNORECASE
            )
            if match:
                identifiers.add(("path_id", match.group(1)))

    except Exception:
        pass

    return identifiers


def extract_job_id_values(url):
    """Return only identifier values, regardless of their parameter name."""
    return {value for _, value in extract_job_ids(url)}


# ============================================================
# 4. FIND APPLICATION LINK ON CAREERS PAGE
# ============================================================

def find_application_link(careers_page, application_url):
    """
    Check for:
      1. Exact normalized URL.
      2. Same URL after ignoring common tracking parameters.
      3. Matching job ID in a careers-page link.

    A match is supporting evidence, not proof by itself.
    """
    target = normalize_url(application_url)
    target_ids = extract_job_id_values(application_url)

    exact_match = False
    job_id_match = False
    matched_links = []

    if not target:
        return exact_match, job_id_match, matched_links

    for anchor in careers_page["soup"].find_all("a", href=True):
        href = urljoin(
            careers_page["final_url"], anchor["href"]
        )

        if not valid_url(href):
            continue

        link_text = anchor.get_text(" ", strip=True)

        if normalize_url(href) == target:
            exact_match = True
            matched_links.append({
                "match_type": "Exact URL",
                "text": link_text,
                "url": href
            })
        elif same_url_ignoring_tracking(href, application_url):
            exact_match = True
            matched_links.append({
                "match_type": "URL match ignoring tracking parameters",
                "text": link_text,
                "url": href
            })

        link_ids = extract_job_id_values(href)
        common_ids = target_ids.intersection(link_ids)

        if common_ids:
            job_id_match = True
            matched_links.append({
                "match_type": "Matching job ID",
                "text": link_text,
                "url": href,
                "job_ids": sorted(common_ids)
            })

    return exact_match, job_id_match, matched_links


# ============================================================
# 5. CHECK JOB TITLE AND LOCATION
# ============================================================

def clean_text(value):
    value = (value or "").lower()
    value = re.sub(r"[\u2010-\u2015]", "-", value)
    value = re.sub(r"[^a-z0-9+#.\s-]", " ", value)
    return re.sub(r"\s+", " ", value).strip()


def normalize_title(value):
    """Normalize title punctuation and whitespace for comparison."""
    return clean_text(value)


def find_job_title(job_title, page_text):
    """
    Exact normalized title check.
    'Software Engineer' will NOT match 'Software Engineer II'.
    """
    expected = normalize_title(job_title)
    content = normalize_title(page_text)

    if not expected:
        return False

    # Search title as a complete phrase bounded by non-word boundaries.
    pattern = r"(?<![a-z0-9])" + re.escape(expected) + r"(?![a-z0-9])"
    return bool(re.search(pattern, content))


def find_location(location, page_text):
    location_text = clean_text(location)
    content = clean_text(page_text)

    if not location_text:
        return None

    return location_text in content


# ============================================================
# 6. CLASSIFY APPLICATION URL
# ============================================================

def classify_application_url(url):
    """Provide a cautious URL-pattern hint, not a definitive verdict."""
    try:
        parsed = urlparse(url)
        params = parse_qs(parsed.query)

        has_job_id = bool(extract_job_ids(url))
        has_search_query = any(
            key.lower() in {
                "query", "keyword", "keywords", "search"
            }
            for key in params
        )

        if has_job_id:
            if has_search_query:
                return (
                    "Possible job-specific portal route; URL also contains "
                    "search parameters. Confirm the individual job details."
                )
            return "Job identifier detected in URL."

        if (
            has_search_query
            or parsed.path.rstrip("/").lower().endswith("/careers")
        ):
            return (
                "This may be a careers search/results page rather than an "
                "individual vacancy details page."
            )

        return "No recognizable job identifier found in URL."

    except Exception:
        return "Could not classify the application URL."


# ============================================================
# 7. MAIN VACANCY VERIFICATION
# ============================================================

def verify_vacancy(
    company_name,
    job_title,
    location,
    careers_url,
    application_url,
    prefer_browser=True
):
    """
    Verify a vacancy using careers-page and job-page evidence.

    prefer_browser=True:
        Uses Playwright + Microsoft Edge first, with requests fallback.

    Status labels are evidence assessments, not guarantees that a
    recruiter, offer letter, or sender is authentic.
    """

    report = {
        "company_name": company_name,
        "job_title": job_title,
        "location": location,
        "careers_url": careers_url,
        "application_url": application_url,

        "careers_final_url": "",
        "application_final_url": "",

        "careers_page_accessible": False,
        "application_page_accessible": False,

        "careers_http_status": None,
        "application_http_status": None,
        "careers_fetch_method": "",
        "application_fetch_method": "",

        "careers_domain": "",
        "application_domain": "",
        "same_company_domain": False,

        "exact_application_link_found": False,
        "job_id_link_found": False,
        "application_link_found": False,

        "job_title_found": False,
        "location_found": None,

        "application_url_type": "",
        "target_job_ids": [],
        "matched_links": [],

        "careers_error": "",
        "application_error": "",

        "status": "Insufficient evidence",
        "evidence": [],
        "warnings": []
    }

    # Validate input URLs.
    if not valid_url(careers_url):
        report["warnings"].append("Invalid careers page URL.")
        return report

    if not valid_url(application_url):
        report["warnings"].append("Invalid application URL.")
        return report

    report["target_job_ids"] = sorted(
        extract_job_id_values(application_url)
    )

    if not report["target_job_ids"]:
        report["warnings"].append(
            "No recognizable job identifier was found in the application URL."
        )

    # Compare registered domains.
    report["careers_domain"] = get_registered_domain(careers_url)
    report["application_domain"] = get_registered_domain(application_url)

    report["same_company_domain"] = (
        bool(report["careers_domain"])
        and report["careers_domain"] == report["application_domain"]
    )

    if report["same_company_domain"]:
        report["evidence"].append(
            "Careers and application URLs use the same registered domain."
        )
    else:
        report["warnings"].append(
            "Careers and application URLs use different registered domains. "
            "The application domain needs independent verification. Some "
            "companies legitimately use third-party applicant tracking systems."
        )

    # Fetch both pages using one Edge browser session where possible.
    fetched = fetch_pages(
        [careers_url, application_url],
        prefer_browser=prefer_browser
    )

    careers_page, careers_message = fetched[careers_url]
    application_page, application_message = fetched[application_url]

    # Careers page evidence.
    if careers_page:
        report["careers_page_accessible"] = True
        report["careers_final_url"] = careers_page["final_url"]
        report["careers_fetch_method"] = careers_page.get(
            "fetch_method", "unknown"
        )
        report["careers_http_status"] = careers_page.get("http_status")

        report["evidence"].append(
            "Careers webpage was accessed successfully using "
            + report["careers_fetch_method"] + "."
        )
    else:
        report["careers_error"] = careers_message
        report["warnings"].append(
            "Could not access careers webpage: " + careers_message
        )

    # Application page evidence.
    if application_page:
        report["application_page_accessible"] = True
        report["application_final_url"] = application_page["final_url"]
        report["application_fetch_method"] = application_page.get(
            "fetch_method", "unknown"
        )
        report["application_http_status"] = application_page.get(
            "http_status"
        )

        report["evidence"].append(
            "Application webpage was accessed successfully using "
            + report["application_fetch_method"] + "."
        )
    else:
        report["application_error"] = application_message
        report["warnings"].append(
            "Could not access application webpage: " + application_message
        )

    # Search links in the rendered careers page.
    if careers_page:
        exact_match, id_match, matched_links = find_application_link(
            careers_page,
            application_url
        )

        report["exact_application_link_found"] = exact_match
        report["job_id_link_found"] = id_match
        report["application_link_found"] = exact_match or id_match
        report["matched_links"] = matched_links

        if exact_match:
            report["evidence"].append(
                "The advertised application URL was found on the careers page."
            )
        elif id_match:
            report["evidence"].append(
                "A careers-page link contains the same job identifier."
            )
        else:
            report["warnings"].append(
                "The exact application URL or matching job ID was not found "
                "among the careers page's accessible links. Dynamic search "
                "results may require a search-results URL or additional loading."
            )

    # Compare exact title and location on the individual application page.
    if application_page:
        combined_text = (
            application_page.get("title", "")
            + " "
            + application_page.get("text", "")
        )

        report["job_title_found"] = find_job_title(
            job_title,
            combined_text
        )

        if report["job_title_found"]:
            report["evidence"].append(
                "The exact normalized advertised job title appears "
                "on the application page."
            )
        else:
            report["warnings"].append(
                "The exact advertised job title was not found. "
                "Check for title differences such as Software Engineer "
                "versus Software Engineer II."
            )

        report["location_found"] = find_location(
            location,
            combined_text
        )

        if report["location_found"] is True:
            report["evidence"].append(
                "The advertised location appears on the application page."
            )
        elif report["location_found"] is False:
            report["warnings"].append(
                "The advertised location was not found in the accessible "
                "application-page text."
            )

    report["application_url_type"] = classify_application_url(
        application_url
    )

    # Final evidence assessment.
    # A matching ID plus matching exact title and accessible pages is
    # stronger than title-only matching. A separate ATS domain is not
    # automatically treated as fraudulent, but needs trusted-link evidence.
    strong_link_evidence = (
        report["exact_application_link_found"]
        or report["job_id_link_found"]
    )

    if (
        report["careers_page_accessible"]
        and report["application_page_accessible"]
        and strong_link_evidence
        and report["job_title_found"]
        and report["location_found"] is not False
    ):
        report["status"] = (
            "Strong supporting evidence - vacancy linked from careers page"
        )

    elif (
        report["application_page_accessible"]
        and report["job_title_found"]
        and report["location_found"] is True
    ):
        report["status"] = (
            "Partial evidence - job details match but careers-page link "
            "was not independently found"
        )

    else:
        report["status"] = (
            "Insufficient evidence - further investigation required"
        )

    report["warnings"].append(
        "These automated checks provide supporting evidence only. "
        "They do not prove recruiter authorization, sender identity, "
        "or that an offer letter is genuine. Dynamic pages, expired jobs, "
        "redirects, access restrictions, and third-party ATS portals can "
        "affect the results."
    )

    return report


# ============================================================
# 8. DISPLAY INVESTIGATION REPORT
# ============================================================

def display_report(report):
    print("\n" + "=" * 65)
    print("             JOB VACANCY INVESTIGATION")
    print("=" * 65)

    print("Company:", report["company_name"])
    print("Job title:", report["job_title"])
    print("Location:", report["location"])

    print("\nCAREERS PAGE")
    print("Submitted URL:", report["careers_url"])
    print("Final URL:", report["careers_final_url"])
    print("Accessible:", report["careers_page_accessible"])
    print("Fetch method:", report["careers_fetch_method"])
    print("HTTP status:", report["careers_http_status"])

    print("\nAPPLICATION PAGE")
    print("Submitted URL:", report["application_url"])
    print("Final URL:", report["application_final_url"])
    print("Accessible:", report["application_page_accessible"])
    print("Fetch method:", report["application_fetch_method"])
    print("HTTP status:", report["application_http_status"])
    print("URL assessment:", report["application_url_type"])

    print("\nDOMAIN CHECK")
    print("Careers registered domain:", report["careers_domain"])
    print("Application registered domain:", report["application_domain"])
    print("Same registered domain:", report["same_company_domain"])

    print("\nJOB IDENTIFIERS")
    print("Identifiers:", report["target_job_ids"])

    print("\nVERIFICATION CHECKS")
    print(
        "Exact application link found:",
        report["exact_application_link_found"]
    )
    print(
        "Matching job ID found on careers page:",
        report["job_id_link_found"]
    )
    print(
        "Exact job title found:",
        report["job_title_found"]
    )
    print(
        "Location found:",
        report["location_found"]
    )

    if report["matched_links"]:
        print("\nMATCHED CAREERS-PAGE LINKS")
        for item in report["matched_links"]:
            print("-", item["match_type"])
            print("  Text:", item.get("text", ""))
            print("  URL:", item["url"])

    print("\nPOSITIVE EVIDENCE")
    if report["evidence"]:
        for item in report["evidence"]:
            print("-", item)
    else:
        print("No supporting evidence found.")

    print("\nWARNINGS")
    if report["warnings"]:
        for item in report["warnings"]:
            print("-", item)
    else:
        print("No warnings.")

    if report["careers_error"]:
        print("\nCAREERS PAGE ERROR")
        print(report["careers_error"])

    if report["application_error"]:
        print("\nAPPLICATION PAGE ERROR")
        print(report["application_error"])

    print("\nFINAL STATUS")
    print(report["status"])
    print("=" * 65)


# ============================================================
# 9. SAVE REPORT AS JSON
# ============================================================

def save_report(report, filename="vacancy_investigation_report.json"):
    """Save the investigation report for later review."""
    try:
        with open(filename, "w", encoding="utf-8") as file:
            json.dump(
                report,
                file,
                indent=4,
                ensure_ascii=False
            )
        print("\nReport saved to:", filename)
        return True
    except OSError as error:
        print("\nCould not save report:", error)
        return False


# ============================================================
# 10. MAIN PROGRAM
# ============================================================

if __name__ == "__main__":
    print("=" * 65)
    print("           JOB VACANCY VERIFICATION SYSTEM")
    print("=" * 65)

    company = input("\nEnter company name: ").strip()
    title = input("Enter exact job title: ").strip()
    location = input("Enter job location: ").strip()

    careers_url = input(
        "Enter discovered company careers/search results URL: "
    ).strip()

    application_url = input(
        "Enter individual job details URL: "
    ).strip()

    result = verify_vacancy(
        company_name=company,
        job_title=title,
        location=location,
        careers_url=careers_url,
        application_url=application_url,
        prefer_browser=True
    )

    display_report(result)
    save_report(result)
