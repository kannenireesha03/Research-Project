
import re
import dns.resolver
from urllib.parse import urlparse
import tldextract


# ==========================================
# 1. EXTRACT REGISTERED DOMAIN
# ==========================================

def get_registered_domain(value):

    try:
        if "://" in value:
            domain = urlparse(value).hostname or ""
        else:
            domain = value.split("@")[-1].strip().lower()

        domain = domain.lower().removeprefix("www.")

        extracted = tldextract.extract(domain)

        if not extracted.domain or not extracted.suffix:
            return ""

        return extracted.domain + "." + extracted.suffix

    except Exception:
        return ""


# ==========================================
# 2. CHECK EMAIL FORMAT
# ==========================================

def validate_email_format(email):

    pattern = r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$"

    return bool(re.fullmatch(pattern, email.strip()))


# ==========================================
# 3. PUBLIC EMAIL PROVIDERS
# ==========================================

PUBLIC_EMAIL_PROVIDERS = {
    "gmail.com",
    "yahoo.com",
    "outlook.com",
    "hotmail.com",
    "live.com",
    "rediffmail.com",
    "icloud.com",
    "proton.me",
    "protonmail.com"
}


# ==========================================
# 4. CHECK EMAIL DOMAIN DNS
# ==========================================

def check_mx_records(domain):

    try:

        records = dns.resolver.resolve(
            domain,
            "MX",
            lifetime=5
        )

        mx_records = [
            str(record.exchange).rstrip(".")
            for record in records
        ]

        return {
            "available": True,
            "records": mx_records,
            "message": "Mail exchange records found."
        }

    except dns.resolver.NXDOMAIN:

        return {
            "available": False,
            "records": [],
            "message": "Email domain does not exist in DNS."
        }

    except dns.resolver.NoAnswer:

        return {
            "available": False,
            "records": [],
            "message": "No MX records found."
        }

    except Exception as error:

        return {
            "available": None,
            "records": [],
            "message": "DNS check unavailable: " + str(error)
        }


# ==========================================
# 5. RECRUITER EMAIL INVESTIGATION
# ==========================================

def verify_recruiter_email(email, company_domain):

    email = email.strip()

    result = {
        "email": email,
        "valid_format": False,
        "email_domain": "",
        "company_domain": "",
        "domain_match": False,
        "public_email_provider": False,
        "mx_check": None,
        "status": "Unable to verify",
        "risk_indicators": [],
        "positive_evidence": [],
        "warning": (
            "Email-domain checks cannot prove the recruiter's "
            "identity or authorization."
        )
    }

    # Check email format
    if not validate_email_format(email):

        result["status"] = "Invalid email format"

        result["risk_indicators"].append(
            "Email address format is invalid."
        )

        return result

    result["valid_format"] = True

    # Extract domains
    email_domain = get_registered_domain(email)
    company_registered_domain = get_registered_domain(
        company_domain
    )

    result["email_domain"] = email_domain
    result["company_domain"] = company_registered_domain

    if not email_domain or not company_registered_domain:

        result["status"] = "Unable to compare domains"

        result["risk_indicators"].append(
            "Could not extract a valid registered domain."
        )

        return result

    # Check public email provider
    if email_domain in PUBLIC_EMAIL_PROVIDERS:

        result["public_email_provider"] = True

        result["risk_indicators"].append(
            "Recruiter uses a public email provider."
        )

    # Compare domains
    if email_domain == company_registered_domain:

        result["domain_match"] = True

        result["positive_evidence"].append(
            "Recruiter email uses the same registered domain "
            "as the discovered company website."
        )

    else:

        result["domain_match"] = False

        result["risk_indicators"].append(
            "Recruiter email domain does not match the "
            "discovered company website domain."
        )

    # Check MX records
    result["mx_check"] = check_mx_records(email_domain)

    if result["mx_check"]["available"] is True:

        result["positive_evidence"].append(
            "Email domain has MX records."
        )

    elif result["mx_check"]["available"] is False:

        result["risk_indicators"].append(
            "Email domain has no usable MX records."
        )

    else:

        result["risk_indicators"].append(
            "Email domain DNS status could not be confirmed."
        )

    # Final assessment
    if (
        result["domain_match"]
        and result["mx_check"]["available"] is True
        and not result["public_email_provider"]
    ):

        result["status"] = "Domain match - supporting evidence"

    elif result["public_email_provider"]:

        result["status"] = "Public email provider - investigate further"

    elif not result["domain_match"]:

        result["status"] = "Domain mismatch - investigate further"

    else:

        result["status"] = "Unable to fully verify"

    return result


# ==========================================
# 6. DISPLAY REPORT
# ==========================================

def display_report(result):

    print("\n====================================")
    print("     RECRUITER EMAIL REPORT")
    print("====================================")

    print("Email:", result["email"])
    print("Valid format:", result["valid_format"])
    print("Email domain:", result["email_domain"])
    print("Company domain:", result["company_domain"])
    print("Domain match:", result["domain_match"])
    print(
        "Public email provider:",
        result["public_email_provider"]
    )

    if result["mx_check"]:

        print("\nMX RECORD CHECK:")
        print(result["mx_check"]["message"])

        for record in result["mx_check"]["records"]:
            print("-", record)

    print("\nPOSITIVE EVIDENCE:")

    if result["positive_evidence"]:

        for item in result["positive_evidence"]:
            print("-", item)

    else:
        print("No positive evidence found.")

    print("\nRISK INDICATORS:")

    if result["risk_indicators"]:

        for item in result["risk_indicators"]:
            print("-", item)

    else:
        print("No email-domain risk indicators detected.")

    print("\nFINAL STATUS:")
    print(result["status"])

    print("\nWARNING:")
    print(result["warning"])

    print("\n====================================")


# ==========================================
# 7. MAIN PROGRAM
# ==========================================

if __name__ == "__main__":

    print("RECRUITER EMAIL VERIFICATION")

    recruiter_email = input(
        "\nEnter recruiter email: "
    )

    company_domain = input(
        "Enter discovered company website/domain: "
    )

    result = verify_recruiter_email(
        recruiter_email,
        company_domain
    )

    display_report(result)
