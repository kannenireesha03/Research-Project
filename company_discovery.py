
from ddgs import DDGS
from urllib.parse import urlparse, unquote, urljoin
from bs4 import BeautifulSoup
import requests
import tldextract


# ==========================================
# 1. DOMAIN EXTRACTION
# ==========================================

def get_domain(url):
    try:
        parsed = urlparse(url)
        return (parsed.hostname or "").lower().removeprefix("www.")
    except Exception:
        return ""


def get_registered_domain(url):
    """Get the registered domain, including common suffixes."""
    domain = get_domain(url)

    if not domain:
        return ""

    extracted = tldextract.extract(domain)

    if not extracted.domain or not extracted.suffix:
        return domain

    return extracted.domain + "." + extracted.suffix


# ==========================================
# 2. FILTER SEARCH RESULTS
# ==========================================

BLOCKED_DOMAINS = [
    "bing.com",
    "google.com",
    "doubleclick.net",
    "facebook.com",
    "instagram.com",
    "youtube.com",
    "wikipedia.org",
    "linkedin.com",
    "indeed.com",
    "glassdoor.com",
    "naukri.com",
    "monster.com",
    "ziprecruiter.com",
    "simplyhired.com"
]


def is_valid_result_url(url):
    if not url:
        return False

    try:
        url = unquote(url.strip())
        parsed = urlparse(url)

        if parsed.scheme not in ("http", "https"):
            return False

        domain = get_domain(url)

        if not domain:
            return False

        for blocked in BLOCKED_DOMAINS:
            if domain == blocked or domain.endswith("." + blocked):
                return False

        return True

    except Exception:
        return False


# ==========================================
# 3. WEB SEARCH
# ==========================================

def search_web(query, max_results=8):
    try:
        with DDGS() as ddgs:
            return list(
                ddgs.text(query, max_results=max_results)
            )

    except Exception as error:
        print("Search error:", error)
        return []


# ==========================================
# 4. CLEAN SEARCH RESULTS
# ==========================================

def clean_results(results):
    candidates = []
    seen_urls = set()

    for item in results:
        url = item.get("href") or item.get("url") or ""

        if not is_valid_result_url(url):
            continue

        normalized = url.rstrip("/").lower()

        if normalized in seen_urls:
            continue

        seen_urls.add(normalized)

        candidates.append({
            "title": item.get("title", "No title"),
            "url": url,
            "domain": get_domain(url),
            "snippet": item.get("body", "")
        })

    return candidates


# ==========================================
# 5. RANK WEBSITE CANDIDATES
# ==========================================

def rank_website_candidates(company_name, candidates):

    ignored_words = {
        "inc", "ltd", "limited", "corporation",
        "corp", "company", "technologies",
        "technology", "solutions", "group"
    }

    company_words = set(
        company_name.lower()
        .replace(",", " ")
        .replace(".", " ")
        .split()
    ) - ignored_words

    for item in candidates:

        domain = item["domain"].lower()
        title = item["title"].lower()
        snippet = item["snippet"].lower()

        score = 0
        reasons = []

        domain_name = domain.split(".")[0].replace("-", " ")

        if any(
            word in domain_name
            for word in company_words if len(word) > 2
        ):
            score += 40
            reasons.append("Company name appears in domain")

        if any(
            word in title
            for word in company_words if len(word) > 2
        ):
            score += 20
            reasons.append("Company name appears in page title")

        if "official" in title or "official website" in snippet:
            score += 10
            reasons.append("Official wording appears in search result")

        if any(word in title for word in [
            "homepage", "corporate", "about us"
        ]):
            score += 10
            reasons.append("Corporate website wording appears")

        item["candidate_score"] = min(score, 100)
        item["matching_reasons"] = reasons

    return sorted(
        candidates,
        key=lambda item: item["candidate_score"],
        reverse=True
    )


# ==========================================
# 6. FETCH WEBSITE CONTENT
# ==========================================

def fetch_website(url):

    headers = {
        "User-Agent": (
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
            "AppleWebKit/537.36 Chrome/120.0 Safari/537.36"
        )
    }

    try:
        response = requests.get(
            url,
            headers=headers,
            timeout=12,
            allow_redirects=True
        )

        response.raise_for_status()

        content_type = response.headers.get("Content-Type", "")

        if "text/html" not in content_type.lower():
            return None, "The URL did not return an HTML webpage."

        soup = BeautifulSoup(response.text, "html.parser")

        return {
            "final_url": response.url,
            "title": soup.title.get_text(" ", strip=True)
                     if soup.title else "",
            "text": soup.get_text(" ", strip=True)[:30000],
            "soup": soup
        }, "Website successfully accessed."

    except requests.RequestException as error:
        return None, str(error)


# ==========================================
# 7. CHECK WEBSITE EVIDENCE
# ==========================================

def verify_website_candidate(company_name, candidate):

    url = candidate["url"]

    page, message = fetch_website(url)

    evidence = {
        "reachable": False,
        "company_name_found": False,
        "careers_links": [],
        "registered_domain": get_registered_domain(url),
        "final_url": "",
        "evidence_score": 0,
        "status": "Unable to verify",
        "details": []
    }

    if page is None:
        evidence["details"].append(message)
        return evidence

    evidence["reachable"] = True
    evidence["final_url"] = page["final_url"]

    evidence["details"].append(
        "Website responded successfully."
    )

    company_lower = company_name.lower()
    page_content = (
        page["title"] + " " + page["text"]
    ).lower()

    # Company name check
    if company_lower in page_content:
        evidence["company_name_found"] = True
        evidence["evidence_score"] += 40

        evidence["details"].append(
            "Company name found in webpage content."
        )
    else:
        evidence["details"].append(
            "Company name was not found as an exact phrase."
        )

    # Search for careers links on the website
    soup = page["soup"]

    for anchor in soup.find_all("a", href=True):

        link_text = anchor.get_text(" ", strip=True).lower()
        href = anchor.get("href", "").strip()

        combined_text = link_text + " " + href.lower()

        if any(word in combined_text for word in [
            "career", "careers", "job", "jobs",
            "vacancy", "vacancies", "recruitment"
        ]):

            absolute_url = urljoin(page["final_url"], href)

            if not is_valid_result_url(absolute_url):
                continue

            link_domain = get_registered_domain(absolute_url)

            website_domain = get_registered_domain(
                page["final_url"]
            )

            same_company_domain = (
                link_domain != ""
                and link_domain == website_domain
            )

            evidence["careers_links"].append({
                "title": anchor.get_text(" ", strip=True) or "Careers link",
                "url": absolute_url,
                "same_registered_domain": same_company_domain
            })

    # Remove duplicate careers links
    unique_links = {}
    for link in evidence["careers_links"]:
        unique_links[link["url"]] = link

    evidence["careers_links"] = list(
        unique_links.values()
    )[:10]

    if any(
        link["same_registered_domain"]
        for link in evidence["careers_links"]
    ):
        evidence["evidence_score"] += 30

        evidence["details"].append(
            "A careers/jobs link on the same registered domain was found."
        )

    elif evidence["careers_links"]:
        evidence["details"].append(
            "Careers links were found, but on different registered domains."
        )
    else:
        evidence["details"].append(
            "No careers/jobs links were found on this page."
        )

    if evidence["company_name_found"]:
        evidence["status"] = "Supporting evidence found"
    else:
        evidence["status"] = "Insufficient evidence"

    return evidence


# ==========================================
# 8. COMPANY DISCOVERY
# ==========================================

def discover_company(company_name):

    if not company_name or not company_name.strip():

        return {
            "company_name": "",
            "website_candidates": [],
            "careers_candidates": [],
            "status": "Company name not provided",
            "verified": False,
            "verification_note": "Enter a company name."
        }

    company_name = company_name.strip()

    print("\nSearching for:", company_name)

    website_queries = [
        f"{company_name} official website",
        f"{company_name} corporate website"
    ]

    careers_queries = [
        f"{company_name} official careers page",
        f"{company_name} jobs and careers"
    ]

    website_results = []
    careers_results = []

    for query in website_queries:
        print("Searching:", query)
        website_results.extend(search_web(query))

    for query in careers_queries:
        print("Searching:", query)
        careers_results.extend(search_web(query))

    websites = clean_results(website_results)
    careers = clean_results(careers_results)

    websites = rank_website_candidates(
        company_name, websites
    )

    # Check the top five website candidates
    print("\nChecking website evidence...")

    for candidate in websites[:5]:

        print("Checking:", candidate["url"])

        candidate["evidence"] = verify_website_candidate(
            company_name, candidate
        )

    return {
        "company_name": company_name,
        "website_candidates": websites,
        "careers_candidates": careers,
        "status": (
            "Search completed successfully"
            if websites or careers
            else "No results found"
        ),
        "verified": False,
        "verification_note": (
            "Website checks provide supporting evidence only. "
            "They do not independently prove company ownership, "
            "recruiter identity, or job vacancy authenticity."
        )
    }


# ==========================================
# 9. DISPLAY REPORT
# ==========================================

def display_results(result):

    print("\n======================================")
    print("       COMPANY DISCOVERY REPORT")
    print("======================================")

    print("Company:", result["company_name"])
    print("Status:", result["status"])
    print("Verified:", result["verified"])

    print("\n========== WEBSITE CANDIDATES ==========")

    if result["website_candidates"]:

        for item in result["website_candidates"]:

            print("\nTitle:", item["title"])
            print("URL:", item["url"])
            print("Domain:", item["domain"])

            print(
                "Search relevance score:",
                item["candidate_score"], "/ 100"
            )

            print("Search reasons:", item["matching_reasons"])

            evidence = item.get("evidence")

            if evidence:

                print("\nWebsite evidence:")
                print("Reachable:", evidence["reachable"])
                print(
                    "Company name found:",
                    evidence["company_name_found"]
                )
                print("Evidence status:", evidence["status"])
                print(
                    "Evidence score:",
                    evidence["evidence_score"], "/ 70"
                )

                for detail in evidence["details"]:
                    print("-", detail)

                if evidence["careers_links"]:

                    print("Careers links found:")

                    for link in evidence["careers_links"]:
                        print("  Title:", link["title"])
                        print("  URL:", link["url"])
                        print(
                            "  Same registered domain:",
                            link["same_registered_domain"]
                        )

    else:
        print("No website candidates found.")

    print("\n========== CAREERS SEARCH RESULTS ==========")

    if result["careers_candidates"]:

        for item in result["careers_candidates"]:
            print("\nTitle:", item["title"])
            print("URL:", item["url"])
            print("Domain:", item["domain"])

    else:
        print("No careers candidates found.")

    print("\n========== VERIFICATION NOTE ==========")
    print(result["verification_note"])

    print("\n======================================")


# ==========================================
# 10. MAIN PROGRAM
# ==========================================

if __name__ == "__main__":

    company = input("Enter company name: ")

    result = discover_company(company)

    display_results(result)
