
import re
import socket
from urllib.parse import urlparse

# Known official company domains
OFFICIAL_COMPANIES = {
    "microsoft": ["microsoft.com"],
    "google": ["google.com"],
    "amazon": ["amazon.com", "amazon.in"],
    "infosys": ["infosys.com"],
    "wipro": ["wipro.com"],
    "deloitte": ["deloitte.com"],
    "tcs": ["tcs.com"],
    "accenture": ["accenture.com"],
    "ibm": ["ibm.com"],
    "oracle": ["oracle.com"],
    "capgemini": ["capgemini.com"],
    "cognizant": ["cognizant.com"],
}

FREE_EMAIL_PROVIDERS = {
    "gmail.com", "yahoo.com", "outlook.com",
    "hotmail.com", "rediffmail.com"
}


def extract_domain(value):
    if not value:
        return ""

    value = value.strip()

    if "@" in value and "://" not in value:
        value = value.rsplit("@", 1)[-1]

    if "://" not in value:
        value = "https://" + value

    try:
        domain = urlparse(value).hostname or ""
        return domain.lower().strip(".")
    except Exception:
        return ""


def check_company_impersonation(
    company_name,
    recruiter_email,
    official_website,
    job_url
):
    company_key = company_name.lower().strip()
    official_domains = OFFICIAL_COMPANIES.get(
        company_key, []
    )

    email = recruiter_email.strip().lower()
    email_valid = bool(
        re.fullmatch(
            r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}",
            email
        )
    )

    email_domain = extract_domain(email) if email_valid else ""
    website_domain = extract_domain(official_website)
    job_domain = extract_domain(job_url)

    result = {
        "company": company_name,
        "official_domains": official_domains,
        "email_valid": email_valid,
        "email_domain": email_domain,
        "website_domain": website_domain,
        "job_domain": job_domain,
        "email_domain_match": False,
        "website_domain_match": False,
        "job_domain_match": False,
        "public_email_provider": False,
        "dns_mx_available": False,
        "risk_score": 0,
        "findings": []
    }

    if not official_domains:
        result["findings"].append(
            "Company not found in the built-in reference database."
        )
        result["risk_score"] += 10

    if not email_valid:
        result["findings"].append(
            "Recruiter email format is invalid."
        )
        result["risk_score"] += 20
    else:
        result["public_email_provider"] = (
            email_domain in FREE_EMAIL_PROVIDERS
        )

        result["email_domain_match"] = any(
            email_domain == domain
            or email_domain.endswith("." + domain)
            for domain in official_domains
        )

        if result["public_email_provider"]:
            result["findings"].append(
                "Recruiter uses a public email provider."
            )
            result["risk_score"] += 15
        elif not result["email_domain_match"] and official_domains:
            result["findings"].append(
                "Recruiter email domain does not match "
                "the known company domain."
            )
            result["risk_score"] += 25

        # DNS MX records indicate email infrastructure,
        # not the identity or authorization of the sender.
        try:
            socket.getaddrinfo(
                email_domain, 25,
                type=socket.SOCK_STREAM
            )
            result["dns_mx_available"] = True
        except OSError:
            pass

    result["website_domain_match"] = any(
        website_domain == domain
        or website_domain.endswith("." + domain)
        for domain in official_domains
    )

    result["job_domain_match"] = any(
        job_domain == domain
        or job_domain.endswith("." + domain)
        for domain in official_domains
    )

    if official_domains and not result["website_domain_match"]:
        result["findings"].append(
            "Supplied website does not match the "
            "known company reference domain."
        )
        result["risk_score"] += 20

    if official_domains and not result["job_domain_match"]:
        result["findings"].append(
            "Job URL does not match the known company domain."
        )
        result["risk_score"] += 20

    result["risk_score"] = min(
        result["risk_score"], 100
    )

    if result["risk_score"] >= 50:
        result["assessment"] = "High impersonation indicators"
    elif result["risk_score"] >= 25:
        result["assessment"] = "Suspicious - investigate further"
    else:
        result["assessment"] = "Few impersonation indicators"

    return result
