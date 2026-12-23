import re
import pickle
import streamlit as st
import pandas as pd
import matplotlib.pyplot as plt
from urllib.parse import urlparse

try:
    from ddgs import DDGS
except ImportError:
    DDGS = None

# Multilingual job-message analysis (English, Telugu and Hindi)
# THX-01 is optional; the main application can run without it.
try:
    import thx01
except (ImportError, OSError):
    thx01 = None

from langdetect import detect, DetectorFactory, LangDetectException

DetectorFactory.seed = 0

# These three modules must be in the same folder as app.py.
from company_discovery import discover_company
from recruiter_verification import verify_recruiter_email
from vacancy_verification import verify_vacancy


# ============================================================
# PAGE CONFIGURATION
# ============================================================

st.set_page_config(
    page_title="AI-Powered Job Scam Detection & Verification",
    page_icon="🛡️",
    layout="wide"
)

st.markdown("""
<style>
.main {background-color: #f6f8fc;}
.block-container {padding-top: 1.5rem;}
.card {
    background-color: white;
    padding: 20px;
    border-radius: 12px;
    box-shadow: 0 4px 14px rgba(0,0,0,0.07);
    margin-top: 12px;
}
.footer {
    text-align: center;
    color: gray;
    font-size: 13px;
    margin-top: 35px;
}
</style>
""", unsafe_allow_html=True)


# ============================================================
# LOAD EXISTING ML MODEL
# ============================================================

@st.cache_resource
def load_model_files():
    with open("scam_model.pkl", "rb") as model_file:
        loaded_model = pickle.load(model_file)

    with open("vectorizer.pkl", "rb") as vectorizer_file:
        loaded_vectorizer = pickle.load(vectorizer_file)

    return loaded_model, loaded_vectorizer


try:
    model, vectorizer = load_model_files()
except Exception as error:
    st.error(
        "Could not load scam_model.pkl or vectorizer.pkl. "
        "Keep both files in the same folder as app.py."
    )
    st.exception(error)
    st.stop()


# ============================================================
# SHARED HELPERS
# ============================================================

PUBLIC_EMAIL_DOMAINS = {
    "gmail.com", "yahoo.com", "outlook.com", "hotmail.com",
    "rediffmail.com", "live.com", "icloud.com", "proton.me",
    "protonmail.com"
}

KNOWN_ATS_HOSTS = (
    "greenhouse.io", "lever.co", "myworkdayjobs.com",
    "ashbyhq.com", "smartrecruiters.com", "icims.com",
    "taleo.net", "successfactors.com"
)


def get_host(value):
    value = (value or "").strip()
    if not value:
        return ""

    if "@" in value and "://" not in value:
        return value.rsplit("@", 1)[-1].lower().strip().strip(".")

    if "://" not in value:
        value = "https://" + value

    try:
        return (urlparse(value).hostname or "").lower().removeprefix("www.").strip(".")
    except ValueError:
        return ""


def is_valid_email(value):
    """Basic email syntax check; does not prove that a mailbox exists."""
    value = (value or "").strip()
    return bool(re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", value))


def is_valid_http_url(value):
    value = (value or "").strip()
    if not value:
        return False
    if "://" not in value:
        value = "https://" + value
    try:
        parsed = urlparse(value)
        return parsed.scheme in ("http", "https") and bool(parsed.hostname) and "." in parsed.hostname
    except ValueError:
        return False


def same_domain(host_a, host_b):
    if not host_a or not host_b:
        return False
    return (
        host_a == host_b
        or host_a.endswith("." + host_b)
        or host_b.endswith("." + host_a)
    )


def show_list(items, empty_message):
    if items:
        for item in items:
            st.write("•", item)
    else:
        st.info(empty_message)



# ============================================================
# MULTILINGUAL ANALYSIS HELPERS
# ============================================================

@st.cache_resource(show_spinner="Loading multilingual AI model...")
def load_multilingual_model():
    """Load Yama Indic once and reuse it for later analyses."""
    if thx01 is None:
        raise RuntimeError(
            "Optional package thx01 is not installed; multilingual AI classification is unavailable."
        )
    return thx01.load("LatentAILabs/yama-indic")


def detect_job_language(text):
    """Detect English, Telugu or Hindi; script checks help with short messages."""
    text = (text or "").strip()
    if not text:
        return "unknown", "Unknown"
    if re.search(r"[\u0C00-\u0C7F]", text):
        return "te", "Telugu"
    if re.search(r"[\u0900-\u097F]", text):
        return "hi", "Hindi"
    try:
        code = detect(text)
    except LangDetectException:
        code = "unknown"
    names = {"en": "English", "te": "Telugu", "hi": "Hindi"}
    if code in names:
        return code, names[code]
    if re.search(r"[A-Za-z]", text) and not re.search(r"[^\x00-\x7F]", text):
        return "en", "English"
    return code, "Unsupported / uncertain"


def analyze_multilingual_text(text):
    """Classify message wording; this is not a verification verdict."""
    agent = load_multilingual_model()
    questions = {
        "risk": {
            "type": "choice",
            "instructions": "What best describes this job message?",
            "criteria": {
                "upfront_payment_scam": (
                    "The message asks the applicant to pay a registration fee, "
                    "processing fee or deposit to obtain a job or internship."
                ),
                "legitimate_job_offer": (
                    "The message describes a job opportunity without asking "
                    "for upfront payment."
                ),
                "unclear": "There is not enough information to decide."
            }
        }
    }
    result = agent.system_one(text, questions)
    return result["answers"]["risk"]


# ============================================================
# TITLE AND INPUTS
# ============================================================

st.title("🛡️ AI-Powered Job Scam Detection and Verification System")
st.write(
    "Analyze suspicious job messages, investigate company websites, "
    "check recruiter email-domain evidence, and verify whether a vacancy "
    "is linked from a careers page."
)

st.header("1. Job Offer Details")

left, right = st.columns(2)

with left:
    job_title = st.text_input("Job title", key="job_title")
    company = st.text_input("Company name", key="company_name")
    salary = st.text_input("Salary offered (example: 30000/month)", key="salary")

with right:
    recruiter_email = st.text_input("Recruiter contact email", key="recruiter_email")
    application_url = st.text_input("Individual job/application URL", key="application_url")
    official_website = st.text_input(
        "Official company website URL (if known)",
        key="official_website"
    )
    careers_url = st.text_input(
        "Company careers/search-results URL (if known)",
        key="careers_url"
    )

description = st.text_area(
    "Job description / email / offer message",
    height=160,
    key="job_description"
)


# ============================================================
# TAB LAYOUT
# ============================================================

risk_tab, company_tab, email_tab, vacancy_tab, final_tab = st.tabs([
    "📊 Scam Risk Analysis",
    "🏢 Company Discovery",
    "✉️ Recruiter Verification",
    "🔎 Vacancy Verification",
    "🧾 Final Investigation Report"
])


# ============================================================
# TAB 1: ML + RULE-BASED RISK ANALYSIS
# ============================================================

with risk_tab:
    st.subheader("Job offer risk assessment")


    if st.button("Analyze Job Offer", type="primary", key="analyze_job"):
        risk = 0
        reasons = []
        cautions = []
        contributions = {}

        combined_text = " ".join(
            part.strip() for part in (job_title, company, description) if part and part.strip()
        )
        detected_language, language_name = detect_job_language(combined_text)
        multilingual_assessment = None

        if combined_text and detected_language in ("en", "te", "hi"):
            try:
                with st.spinner(
                    "Analyzing the job message with the multilingual AI model. "
                    "The first run may take some time..."
                ):
                    multilingual_assessment = analyze_multilingual_text(combined_text)
            except Exception as error:
                cautions.append(
                    "The multilingual AI analysis could not be completed. "
                    f"Technical detail: {type(error).__name__}: {error}"
                )
        elif combined_text:
            cautions.append(
                "The message language could not be confidently identified as "
                "English, Telugu or Hindi. Multilingual classification was skipped."
            )
        else:
            cautions.append("Enter a job title or job description to run text analysis.")

        # The original TF-IDF model and keyword rules were trained/written for English.
        # Do not apply them to Telugu or Hindi text.
        if detected_language == "en" and combined_text:
            prediction = model.predict(vectorizer.transform([combined_text]))[0]
            if prediction == 1:
                risk += 30
                reasons.append(
                    "The English TF-IDF/ML classifier labelled the entered job text as scam-like; this is a model classification, not a specific verified fact."
                )
                contributions["English ML scam-language flag"] = 30
        elif detected_language in ("te", "hi"):
            cautions.append(
                "The original TF-IDF classifier and English keyword rules were skipped "
                "because they are English-only. The multilingual AI result is shown separately."
            )

        if detected_language == "en":
            # Flag a payment request, not every ordinary mention of fees or payments.
            payment_request_patterns = [
                r"\b(?:pay|send|transfer|deposit|remit)\b.{0,70}\b(?:application|registration|processing|interview|training|security|verification|placement|job|offer)?\s*(?:fee|fees|charge|charges|deposit|payment)\b",
                r"\b(?:fee|fees|charge|charges|deposit|payment)\b.{0,70}\b(?:must be paid|required|pay now|send|transfer|deposit|remit)\b",
                r"\bpay\s+(?:₹|rs\.?\s*)?\d[\d,]*(?:\s*(?:inr|rupees))?\b.{0,50}\b(?:job|interview|registration|application|training|offer)\b"
            ]
            payment_match = next(
                (match.group(0).strip() for pattern in payment_request_patterns
                 if (match := re.search(pattern, description, flags=re.IGNORECASE))),
                None
            )
            payment_request_found = payment_match is not None
            explicit_no_fee = re.search(
                r"\b(no|without|never)\s+(?:application\s+|registration\s+|processing\s+|training\s+)?fees?\b",
                description,
                flags=re.IGNORECASE
            )
            if payment_request_found and not explicit_no_fee:
                risk += 25
                reasons.append(
                    f"Specific payment request detected in the message: ‘{payment_match}’."
                )
                contributions["Specific upfront-payment request"] = 25
            elif re.search(r"\b(fee|fees|payment|salary|paid)\b", description, flags=re.IGNORECASE):
                cautions.append(
                    "Payment or fee-related wording appears, but no clear upfront payment request was detected."
                )

            # Requests for authentication secrets or banking credentials are stronger warning signs.
            sensitive_request_patterns = [
                r"\b(?:share|send|provide|tell|submit|reveal)\b.{0,50}\b(?:otp|one[- ]time password|password|passcode|pin|banking\s+credentials|net banking)\b",
                r"\b(?:otp|one[- ]time password|password|passcode|pin|net banking credentials)\b.{0,50}\b(?:share|send|provide|tell|submit|reveal)\b"
            ]
            credential_match = next(
                (match.group(0).strip() for pattern in sensitive_request_patterns
                 if (match := re.search(pattern, description, flags=re.IGNORECASE))),
                None
            )
            if credential_match:
                risk += 30
                reasons.append(
                    f"Request for sensitive login or banking information detected: ‘{credential_match}’."
                )
                contributions["Sensitive-credential request"] = 30
        elif detected_language in ("te", "hi"):
            cautions.append(
                "Payment-request and credential keyword rules currently cover English only; "
                "do not interpret their absence as a clean result in Telugu or Hindi."
            )

        salary_numbers = re.findall(r"\d+", salary.replace(",", ""))
        if salary_numbers:
            try:
                salary_value = int(salary_numbers[0])
                if salary_value > 50000 and "intern" in job_title.lower():
                    risk += 20
                    reasons.append(
                        f"Unusually high internship compensation entered: ‘{salary}’ (the current rule flags amounts above ₹50,000)."
                    )
                    contributions["Internship salary signal"] = 20
            except ValueError:
                pass

        email_domain = get_host(recruiter_email)
        website_domain = get_host(official_website)
        email_risk = 0

        if not recruiter_email.strip():
            cautions.append(
                "Recruiter contact email was not provided, so recruiter-domain verification is unavailable."
            )
        elif not is_valid_email(recruiter_email):
            email_risk = 10
            reasons.append(
                f"Invalid recruiter email format entered: ‘{recruiter_email}’."
            )
        elif email_domain in PUBLIC_EMAIL_DOMAINS:
            cautions.append(
                "Recruiter uses a public email provider. This alone is not evidence of fraud; verify the recruiter through the company's independently located contact channels."
            )
        elif website_domain and not same_domain(email_domain, website_domain):
            email_risk = 15
            reasons.append(
                f"Recruiter email domain ‘{email_domain}’ does not match the supplied company website domain ‘{website_domain}’."
            )

        if email_risk:
            risk += email_risk
            contributions["Email-domain signal"] = email_risk

        app_host = get_host(application_url)
        careers_host = get_host(careers_url)

        if application_url.strip() and website_domain and app_host:
            app_matches = same_domain(app_host, website_domain)
            app_is_ats = any(
                app_host == host or app_host.endswith("." + host)
                for host in KNOWN_ATS_HOSTS
            )
            if not app_matches and not app_is_ats:
                risk += 10
                contributions["Application-domain difference"] = 10
                reasons.append(
                    f"Application link uses ‘{app_host}’, which differs from the supplied company website ‘{website_domain}’ and is not on the built-in ATS allowlist."
                )

        if careers_url.strip() and website_domain and careers_host:
            if not same_domain(careers_host, website_domain):
                risk += 10
                contributions["Careers-domain difference"] = 10
                reasons.append(
                    f"Careers-page domain ‘{careers_host}’ differs from the supplied company website domain ‘{website_domain}’."
                )

        if application_url.strip():
            app_host = get_host(application_url)
            shortened_hosts = {"bit.ly", "tinyurl.com", "t.co", "is.gd", "rb.gy"}
            if app_host in shortened_hosts:
                risk += 10
                contributions["Shortened application URL"] = 10
                reasons.append(
                    f"The supplied application link uses the URL-shortening domain ‘{app_host}’."
                )

        # A short company name is not itself a meaningful scam indicator.
        risk = min(risk, 100)

        st.session_state["risk_result"] = {
            "risk": risk,
            "reasons": reasons,
            "cautions": cautions,
            "contributions": contributions,
            "multilingual_assessment": {
                "language": language_name,
                "language_code": detected_language,
                "result": multilingual_assessment
            }
        }

    result = st.session_state.get("risk_result")

    if result:
        risk = result["risk"]
        reasons = result["reasons"]
        contributions = result["contributions"]

        st.markdown("### Flagged-risk score")
        st.progress(risk / 100)
        st.metric("Heuristic flagged-risk score", f"{risk}/100")

        if risk >= 70:
            st.error("HIGH FLAGGED RISK — investigate before proceeding.")
            st.write(
                "Do not pay or share sensitive information. Verify the company, "
                "recruiter and vacancy through independently located official channels."
            )
        elif risk >= 40:
            st.warning("MEDIUM FLAGGED RISK — further verification is needed.")
            st.write(
                "Check the company website, recruiter identity and exact vacancy "
                "before responding."
            )
        else:
            st.info(
                "LOW FLAGGED RISK — this does NOT mean the job is verified genuine."
            )
            

        multilingual_data = result.get("multilingual_assessment", {})
        st.markdown("### Multilingual AI classification")
        st.write("Detected language:", multilingual_data.get("language", "Not available"))
        ai_result = multilingual_data.get("result")
        if ai_result:
            ai_choice = ai_result.get("choice", "unclear")
            choice_labels = {
                "upfront_payment_scam": "Possible upfront-payment scam indicators",
                "legitimate_job_offer": "Job-offer wording without an upfront-payment request",
                "unclear": "Unclear — further information is needed"
            }
            st.write("AI classification:", choice_labels.get(ai_choice, ai_choice))
            confidence = ai_result.get("confidence")
            if isinstance(confidence, (int, float)):
                st.metric("Model confidence (not fraud probability)", f"{confidence * 100:.1f}%")
            probabilities = ai_result.get("probabilities", {})
            if probabilities:
                probability_df = pd.DataFrame(
                    [{"Classification": key.replace("_", " ").title(), "Model score": value}
                     for key, value in probabilities.items()]
                ).set_index("Classification")
                st.bar_chart(probability_df)
            st.caption(
                "Yama Indic / THX-01 classifies message wording. It does not verify "
                "the company, recruiter, vacancy or authenticity of an offer."
            )

        st.markdown("### Detected risk factors")
        if reasons:
            for reason in reasons:
                st.write("•", reason)
        else:
            st.success("No specific risk indicators were detected in the information provided.")

        st.markdown("### Risk contribution breakdown")
        if contributions:
            contribution_df = pd.DataFrame(
                list(contributions.items()),
                columns=["Signal", "Points"]
            ).set_index("Signal")
            st.bar_chart(contribution_df)
        else:
            st.info("No risk contributions were recorded.")

        fig, ax = plt.subplots(figsize=(5, 3))
        ax.pie(
            [risk, max(0, 100 - risk)],
            labels=["Flagged risk points", "Remaining score (not proof of safety)"],
            autopct="%1.1f%%",
            startangle=90
        )
        ax.axis("equal")
        st.pyplot(fig)
        plt.close(fig)
    else:
        st.info("Enter the job details above, then select Analyze Job Offer.")


# ============================================================
# COMPANY JOB SEARCH HELPER (EXPERIENCE FILTER)
# ============================================================

def experience_matches(text, experience_level):
    """Return True only when listing text explicitly supports the selected band."""
    text = re.sub(r"[–—]", "-", (text or "").lower())
    if not text.strip():
        return False
    if experience_level == "Fresher":
        patterns = [r"\bfresher(s)?\b", r"\bfresh graduate(s)?\b", r"\bgraduate trainee\b", r"\bentry[- ]level\b", r"\bno experience\b", r"\bwithout experience\b", r"\b0\s*(?:to|-)\s*1\s*years?\b", r"\b0\s*years?\s*(?:of\s*)?experience\b", r"\bnew graduate(s)?\b"]
    elif experience_level == "1–5 Years":
        patterns = [r"\b[1-5]\s*years?\s*(?:of\s*)?experience\b", r"\b1\s*(?:to|-)\s*5\s*years?\b", r"\b[1-5]\s*\+\s*years?\b", r"\bexperience\s*:\s*[1-5]\s*(?:to|-)\s*[1-5]\s*years?\b"]
    elif experience_level == "10+ Years":
        patterns = [r"\b10\s*\+\s*years?\b", r"\b10\s*(?:or more|and above|plus)\s*years?\b", r"\b10\s*(?:to|-)\s*\d{2}\s*years?\b", r"\b(?:minimum|min\.?)\s*10\s*years?\b", r"\b(?:at least|more than)\s*10\s*years?\b", r"\b10\s*years?\s*(?:of\s*)?experience\b"]
    else:
        return False
    return any(re.search(pattern, text) for pattern in patterns)


def search_company_vacancies_by_experience(
    company_name, job_title="", location="", experience_level="Fresher", max_results=50
):
    """Search vacancies and keep only results explicitly matching the experience band."""
    if DDGS is None:
        raise RuntimeError("The ddgs package is not installed. Run: python -m pip install -U ddgs")

    experience_terms = {
        "Fresher": ['"fresher"', '"fresh graduate"', '"entry level"', '"graduate trainee"', '"0 years experience"', '"no experience"'],
        "1–5 Years": ['"1 year experience"', '"2 years experience"', '"3 years experience"', '"4 years experience"', '"5 years experience"', '"1 to 5 years experience"'],
        "10+ Years": ['"10+ years experience"', '"10 years experience"', '"at least 10 years experience"', '"10 to 15 years experience"']
    }
    terms = experience_terms.get(experience_level, experience_terms["Fresher"])
    location_part = f' "{location.strip()}"' if location and location.strip() else ""
    role_part = f' "{job_title.strip()}"' if job_title and job_title.strip() else ""
    queries = [f'"{company_name}"{role_part}{location_part} {term} jobs careers vacancies' for term in terms]
    results_by_url, errors = {}, []

    for backend in ("bing", "google", "duckduckgo", "brave", "auto"):
        backend_had_results = False
        try:
            with DDGS() as search_engine:
                for query in queries:
                    try:
                        try:
                            search_results = search_engine.text(query, max_results=20, backend=backend)
                        except TypeError:
                            search_results = search_engine.text(query, max_results=20)
                        for item in search_results or []:
                            url = (item.get("href") or item.get("url") or "").strip()
                            if not url.startswith(("http://", "https://")):
                                continue
                            title = (item.get("title") or "Job vacancy").strip()
                            description = (item.get("body") or item.get("description") or "").strip()
                            if not experience_matches(f"{title} {description}", experience_level):
                                continue
                            key = url.split("#", 1)[0].rstrip("/").lower()
                            if key in results_by_url:
                                continue
                            host = (urlparse(url).netloc or "").lower()
                            results_by_url[key] = {
                                "title": title, "url": url, "description": description,
                                "host": host, "experience_match": experience_level,
                                "source": "Official company/ATS site" if any(marker in host for marker in ("myworkdayjobs.com", "greenhouse.io", "lever.co", "ashbyhq.com", "smartrecruiters.com", "workable.com", "icims.com", "successfactors.com", "taleo.net")) else "External job/search site"
                            }
                            backend_had_results = True
                            if len(results_by_url) >= max_results:
                                return list(results_by_url.values())[:max_results], ""
                    except Exception as exc:
                        errors.append(f"{backend}: {type(exc).__name__}: {exc}")
            if backend_had_results:
                break
        except Exception as exc:
            errors.append(f"{backend}: {type(exc).__name__}: {exc}")

    results = list(results_by_url.values())[:max_results]
    message = "" if results else (f"No listings explicitly matching '{experience_level}' were found in the search-result titles/snippets. Try another location or check the company's careers page.")
    if not results and errors:
        message += " Search provider details: " + "; ".join(errors[-2:])
    return results, message


# ============================================================
# TAB 2: COMPANY DISCOVERY
# ============================================================

with company_tab:
    st.subheader("Company Careers and Vacancy Discovery")
    st.write(
        "Find the company's careers page and discover vacancies matching the "
        "selected experience level. Company name and job title come from Job Offer Details."
    )

    discovery_location = st.text_input(
        "Job location (optional)", value="", key="company_discovery_location",
        placeholder="Example: Hyderabad, Bengaluru, Pune; leave blank for any location"
    )

    experience_level = st.selectbox(
        "Select experience level",
        ["Fresher", "1–5 Years", "10+ Years"],
        key="company_discovery_experience_level"
    )

    if st.button("Find Careers Page and Matching Vacancies", key="discover_company"):
        if not company.strip():
            st.error("Enter a company name in Job Offer Details first.")
        else:
            st.session_state.pop("company_discovery_result", None)
            st.session_state.pop("company_vacancy_results", None)
            st.session_state["company_discovery_location_used"] = discovery_location.strip()
            st.session_state["company_discovery_experience_used"] = experience_level
            with st.spinner(
                f"Searching {company.strip()} for {experience_level} vacancies..."
            ):
                try:
                    st.session_state["company_discovery_result"] = discover_company(company.strip())
                except Exception as error:
                    st.session_state["company_discovery_result"] = {}
                    st.warning(
                        f"Careers-page search could not be completed: {type(error).__name__}."
                    )

                try:
                    vacancy_results, search_error = search_company_vacancies_by_experience(
                        company_name=company.strip(),
                        job_title=job_title.strip(),
                        location=discovery_location.strip(),
                        experience_level=experience_level,
                        max_results=50
                    )
                    st.session_state["company_vacancy_results"] = vacancy_results
                    st.session_state["company_vacancy_search_error"] = search_error
                except Exception as error:
                    st.session_state["company_vacancy_results"] = []
                    st.session_state["company_vacancy_search_error"] = (
                        f"{type(error).__name__}: {error}"
                    )

    discovery = st.session_state.get("company_discovery_result")
    vacancy_results = st.session_state.get("company_vacancy_results", [])
    search_error = st.session_state.get("company_vacancy_search_error", "")
    searched_experience = st.session_state.get(
        "company_discovery_experience_used", experience_level
    )
    searched_location = st.session_state.get("company_discovery_location_used", "")

    if discovery is not None or vacancy_results:
        discovery = discovery or {}
        website_candidates = discovery.get("website_candidates", []) or []
        careers_candidates = discovery.get("careers_candidates", []) or []
        careers_urls = []
        for item in careers_candidates:
            url = item.get("url", "")
            if url and url not in careers_urls:
                careers_urls.append(url)
        for item in website_candidates:
            evidence = item.get("evidence", {}) or {}
            for career in evidence.get("careers_links", []) or []:
                url = career.get("url", "")
                if url and url not in careers_urls:
                    careers_urls.append(url)

        st.markdown("### Company Careers Page Links")
        if careers_urls:
            for url in careers_urls[:8]:
                st.markdown(f"- [Open company careers page]({url})")
        else:
            st.info("No careers-page links were found for this company.")

        location_label = searched_location if searched_location else "all locations"
        st.markdown(
            f"### {searched_experience} Vacancies — {location_label}"
        )
        if search_error:
            st.warning(f"Vacancy search message: {search_error}")
        if vacancy_results:
            for index, vacancy in enumerate(vacancy_results, start=1):
                with st.expander(f"{index}. {vacancy.get('title', 'Job vacancy')}"):
                    st.write("Source type:", vacancy.get("source", "Search result"))
                    st.write("Website:", vacancy.get("host", ""))
                    st.markdown(f"[Open vacancy / careers result]({vacancy['url']})")
                    if vacancy.get("description"):
                        st.write(vacancy["description"])
        else:
            st.info(
                "No matching vacancy links were returned. Try another location, "
                "check the company's careers page, or search again later."
            )

        st.caption(
            "Only results whose search title or snippet explicitly mentions the selected "
            "experience requirement are displayed. Open the employer listing to confirm "
            "the full requirement and that the vacancy is still active."
        )
    else:
        st.info(
            "Enter the company and job title above, select an experience level, "
            "then click Find Careers Page and Matching Vacancies."
        )


# ============================================================
# TAB 3: RECRUITER EMAIL VERIFICATION
# ============================================================

with email_tab:
    st.subheader("Recruiter email-domain investigation")
    st.caption(
        "Company website is optional. This checks email syntax and DNS MX records; "
        "domain matching is assessed only when a company website is available. "
        "It cannot authenticate the sender or prove recruiter authorization."
    )

    if st.button("Verify Recruiter Email", key="verify_email"):
        if not recruiter_email.strip():
            st.error("Enter a recruiter email address in Job Offer Details.")
        else:
            with st.spinner("Checking email format and domain evidence..."):
                try:
                    # Company website is optional. When it is unknown, the verifier
                    # can still inspect the email syntax and DNS/MX records. A company
                    # domain match will remain unestablished until a website is supplied.
                    email_result = verify_recruiter_email(
                        recruiter_email.strip(),
                        official_website.strip() if official_website.strip() else ""
                    )
                    st.session_state["email_verification_result"] = email_result
                    if not official_website.strip():
                        st.info(
                            "Company website was not provided. Email format and DNS/MX "
                            "evidence can still be checked, but company-domain matching "
                            "cannot be established yet."
                        )
                except Exception as error:
                    st.error("Recruiter email verification failed.")
                    st.exception(error)

    email_result = st.session_state.get("email_verification_result")

    if email_result:
        st.markdown(f"**Assessment:** {email_result.get('status', 'Unknown')}")
        col_a, col_b, col_c = st.columns(3)
        col_a.metric("Valid email format", str(email_result.get("valid_format")))
        col_b.metric("Domain match", str(email_result.get("domain_match")))
        col_c.metric(
            "Public email provider",
            str(email_result.get("public_email_provider"))
        )

        st.write("Email domain:", email_result.get("email_domain", ""))
        st.write("Company registered domain:", email_result.get("company_domain", ""))

        mx_check = email_result.get("mx_check")
        if mx_check:
            st.markdown("### DNS / MX check")
            st.write(mx_check.get("message", ""))
            for record in mx_check.get("records", []):
                st.write("•", record)

        st.markdown("### Supporting evidence")
        show_list(
            email_result.get("positive_evidence", []),
            "No positive email-domain evidence was found."
        )

        st.markdown("### Risk indicators")
        show_list(
            email_result.get("risk_indicators", []),
            "No email-domain risk indicators were returned."
        )
        st.warning(email_result.get("warning", ""))


# ============================================================
# TAB 4: VACANCY VERIFICATION
# ============================================================

def search_hyderabad_company_vacancies(company_name, job_title="", location="Hyderabad", max_results=50):
    """Find and deduplicate public job links for one company and city.

    Search-engine results are discovery leads, not a complete or verified feed.
    Try more than one DDGS backend so one provider timeout does not end the search.
    """
    if DDGS is None:
        return [], "The ddgs package is not installed. Run: python -m pip install -U ddgs"

    company_name = company_name.strip()
    location = location.strip() or "Hyderabad"
    title_part = f' "{job_title.strip()}"' if job_title.strip() else ""
    queries = [
        f'"{company_name}" "{location}" jobs careers{title_part}',
        f'"{company_name}" "{location}" job openings vacancies',
        f'"{company_name}" careers jobs "{location}" apply',
        f'"{company_name}" site:myworkdayjobs.com "{location}"',
        f'"{company_name}" site:linkedin.com/jobs OR site:naukri.com OR site:indeed.com "{location}"'
    ]

    results_by_url = {}
    errors = []
    # DDGS backends vary by installed package version and network access.
    for backend in ("bing", "google", "duckduckgo", "brave", "auto"):
        backend_returned_results = False
        try:
            with DDGS() as search_engine:
                for query in queries:
                    try:
                        try:
                            search_results = search_engine.text(
                                query, max_results=max_results, backend=backend
                            )
                        except TypeError:
                            # Compatibility with older ddgs versions without backend=.
                            search_results = search_engine.text(query, max_results=max_results)
                        for item in search_results or []:
                            url = (item.get("href") or item.get("url") or "").strip()
                            if not url.startswith(("http://", "https://")):
                                continue
                            parsed = urlparse(url)
                            host = (parsed.netloc or "").lower()
                            title = (item.get("title") or "Job opening").strip()
                            description = (item.get("body") or item.get("description") or "").strip()
                            key = url.split("#", 1)[0].rstrip("/").lower()
                            if key in results_by_url:
                                continue
                            # Preserve the search lead, but label its source for review.
                            results_by_url[key] = {
                                "title": title,
                                "url": url,
                                "description": description,
                                "host": host,
                                "source": "Official company/ATS site" if any(
                                    marker in host for marker in (
                                        "myworkdayjobs.com", "greenhouse.io", "lever.co",
                                        "ashbyhq.com", "smartrecruiters.com", "workable.com",
                                        "icims.com", "successfactors.com", "taleo.net"
                                    )
                                ) else "External job/search site"
                            }
                        backend_returned_results = True
                    except Exception as exc:
                        errors.append(f"{backend}: {type(exc).__name__}: {exc}")
                        continue
            if backend_returned_results and results_by_url:
                break
        except Exception as exc:
            errors.append(f"{backend}: {type(exc).__name__}: {exc}")
            continue

    results = list(results_by_url.values())[:max_results]
    error_message = "" if results else ("; ".join(errors[-3:]) if errors else "Search returned no matching links.")
    return results, error_message


with vacancy_tab:
    st.subheader("Find and verify company vacancies by location")
    st.write(
        "Search for job openings at the entered company in any city you specify. "
        "Results include official career/ATS pages and external discovery links where available."
    )
    search_location = st.text_input("Job location", value="Hyderabad", key="company_vacancy_search_location")

    if st.button("Find Vacancies in Selected City", key="find_hyd_vacancies"):
        st.session_state["company_vacancy_search_location_used"] = search_location.strip() or "Hyderabad"
        if not company.strip():
            st.error("Enter the company name in Job Offer Details first.")
        else:
            with st.spinner(f"Searching {search_location.strip()} vacancies at {company.strip()}..."):
                found, search_error = search_hyderabad_company_vacancies(
                    company.strip(), job_title.strip(), search_location.strip(), max_results=50
                )
                st.session_state["hyderabad_company_vacancies"] = found
                st.session_state["hyderabad_vacancy_search_company"] = company.strip()
                st.session_state["hyderabad_vacancy_search_error"] = search_error

    found_vacancies = st.session_state.get("hyderabad_company_vacancies", [])
    searched_company = st.session_state.get("hyderabad_vacancy_search_company", "")
    search_error = st.session_state.get("hyderabad_vacancy_search_error", "")

    if searched_company:
        selected_city = st.session_state.get("company_vacancy_search_location_used", "Hyderabad")
        st.markdown(f"### Search results for {searched_company} — {selected_city}")
        if search_error:
            st.warning(f"Some search results may be unavailable: {search_error}")
        if found_vacancies:
            for idx, item in enumerate(found_vacancies, start=1):
                with st.expander(f"{idx}. {item['title']}"):
                    st.write("Source type:", item.get("source", "Search result"))
                    st.write("Website:", item.get("host", ""))
                    st.markdown(f"[Open vacancy / careers result]({item['url']})")
                    if item["description"]:
                        st.write(item["description"])
                    st.caption(
                        "Search result only. Check that the employer name, location and role appear on the company's official careers site before applying."
                    )
        else:
            st.info("No matching vacancy links were returned. The search provider may be unavailable, or the company may use a careers platform that is not indexed. Try its official careers URL or search again later.")



# ============================================================
# TAB 5: COMBINED FINAL INVESTIGATION REPORT
# ============================================================

with final_tab:
    st.subheader("Combined job-offer investigation")
    st.write(
        "This report brings together the latest results saved in this browser session. "
        "Run each module first, then click Generate Final Investigation Report again "
        "to include the latest results."
    )

    if st.button("Generate Final Investigation Report", type="primary", key="generate_final_report"):
        risk_data = st.session_state.get("risk_result")
        company_data = st.session_state.get("company_discovery_result")
        recruiter_data = st.session_state.get("email_verification_result")
        vacancy_data = st.session_state.get("vacancy_verification_result")

        completed = any([
            risk_data is not None,
            company_data is not None,
            recruiter_data is not None,
            vacancy_data is not None
        ])

        if not completed:
            st.warning("No investigation results are available yet. Run at least one module first.")
            st.session_state.pop("final_investigation_report", None)
        else:
            # A candidate website with supporting page evidence is not treated as
            # proof of company ownership. Preserve the source module's wording.
            website_evidence = []
            website_candidates = (company_data or {}).get("website_candidates", [])
            for candidate in website_candidates:
                evidence = candidate.get("evidence", {}) or {}
                if evidence:
                    website_evidence.append({
                        "title": candidate.get("title", ""),
                        "url": candidate.get("url", ""),
                        "domain": candidate.get("domain", ""),
                        "evidence_status": evidence.get("status", ""),
                        "reachable": evidence.get("reachable"),
                        "company_name_found": evidence.get("company_name_found"),
                        "details": evidence.get("details", []),
                        "careers_links": evidence.get("careers_links", [])
                    })

            risk_score = (risk_data or {}).get("risk")
            recruiter_domain_match = (recruiter_data or {}).get("domain_match")
            vacancy_status = (vacancy_data or {}).get("status", "")
            vacancy_strong = vacancy_status.startswith("Strong supporting evidence")
            company_support = any(
                item.get("reachable") is True or item.get("company_name_found") is True
                for item in website_evidence
            )

            if risk_score is not None and risk_score >= 70:
                overall = "High flagged risk — do not proceed without independent investigation"
                overall_kind = "high"
            elif vacancy_strong and recruiter_domain_match is True and company_support:
                overall = "Multiple supporting signals found — recruiter and offer remain unverified"
                overall_kind = "supporting"
            elif any([company_data, recruiter_data, vacancy_data, risk_data]):
                overall = "Incomplete or mixed evidence — further independent verification required"
                overall_kind = "mixed"
            else:
                overall = "No investigation results available"
                overall_kind = "mixed"

            report = {
                "project": "AI-Powered Job Scam Detection and Verification System",
                "job_details": {
                    "job_title": job_title,
                    "company": company,
                    "salary_offered": salary,
                    "recruiter_email": recruiter_email,
                    "application_url": application_url,
                    "official_company_website_input": official_website,
                    "careers_page_url_input": careers_url,
                    "advertised_location": st.session_state.get("vacancy_location", ""),
                    "message_or_job_description": description
                },
                "overall_assessment": overall,
                "risk_analysis": risk_data,
                "company_discovery": {
                    "search_status": (company_data or {}).get("status"),
                    "website_candidates_with_page_evidence": website_evidence,
                    "careers_candidates": (company_data or {}).get("careers_candidates", [])
                } if company_data else None,
                "recruiter_verification": recruiter_data,
                "vacancy_verification": vacancy_data,
                "limitations": [
                    "The flagged-risk score is heuristic and is not a calibrated probability of fraud.",
                    "Search results and website content provide supporting evidence, not proof of company ownership.",
                    "Email syntax, domain matching and MX records do not authenticate the sender or prove recruiter authorization.",
                    "A vacancy linked from a careers page does not prove that the person contacting the applicant is authorized.",
                    "These checks cannot establish that an offer letter is genuine."
                ],
                "recommended_next_steps": [
                    "Open the company website by typing its known official address independently.",
                    "Contact the company using contact details published on its official website to confirm the recruiter.",
                    "Open the vacancy from the company's careers page and confirm that it is still accepting applications.",
                    "Do not pay application, registration, training or interview fees.",
                    "Do not share passwords, OTPs, banking credentials or identity documents until the process is independently confirmed."
                ]
            }
            st.session_state["final_investigation_report"] = report

    final_report = st.session_state.get("final_investigation_report")

    if final_report:
        overall = final_report.get("overall_assessment", "")
        if overall.startswith("High flagged risk"):
            st.error(overall)
        elif overall.startswith("Multiple supporting signals"):
            st.success(overall)
        else:
            st.warning(overall)

        st.caption(
            "This is an evidence summary, not a certification that a job, recruiter, "
            "company or offer letter is genuine."
        )

        st.markdown("### Module summary")
        summary_rows = [
            ("Scam Risk Analysis", "Completed" if final_report.get("risk_analysis") is not None else "Not run"),
            ("Company Discovery", "Completed" if final_report.get("company_discovery") is not None else "Not run"),
            ("Recruiter Verification", "Completed" if final_report.get("recruiter_verification") is not None else "Not run"),
            ("Vacancy Verification", "Completed" if final_report.get("vacancy_verification") is not None else "Not run")
        ]
        for module_name, module_status in summary_rows:
            st.write(f"• **{module_name}:** {module_status}")

        risk_data = final_report.get("risk_analysis")
        if risk_data:
            st.markdown("### 1. Scam risk findings")
            st.metric("Heuristic flagged-risk score", f"{risk_data.get('risk', 'N/A')}/100")
            show_list(risk_data.get("reasons", []), "No risk factors were flagged by the current checks.")
            multilingual_data = risk_data.get("multilingual_assessment", {})
            if multilingual_data:
                st.write("Detected language:", multilingual_data.get("language", "Not available"))
                ai_result = multilingual_data.get("result")
                if ai_result:
                    st.write("Multilingual AI classification:", ai_result.get("choice", "unclear"))
                    confidence = ai_result.get("confidence")
                    if isinstance(confidence, (int, float)):
                        st.write(f"Model confidence (not fraud probability): {confidence * 100:.1f}%")

        company_data = final_report.get("company_discovery")
        if company_data:
            st.markdown("### 2. Company discovery findings")
            st.write("Search status:", company_data.get("search_status", "Unknown"))
            for candidate in company_data.get("website_candidates_with_page_evidence", []):
                st.markdown(f"**{candidate.get('title') or 'Website candidate'}**")
                if candidate.get("url"):
                    st.write(candidate["url"])
                st.write("Evidence status:", candidate.get("evidence_status", "Not stated"))
                st.write("Reachable:", candidate.get("reachable"), "| Company name found:", candidate.get("company_name_found"))

        recruiter_data = final_report.get("recruiter_verification")
        if recruiter_data:
            st.markdown("### 3. Recruiter email findings")
            st.write("Assessment:", recruiter_data.get("status", "Unknown"))
            st.write("Valid email format:", recruiter_data.get("valid_format"))
            st.write("Domain match:", recruiter_data.get("domain_match"))
            st.write("Public email provider:", recruiter_data.get("public_email_provider"))
            show_list(recruiter_data.get("positive_evidence", []), "No positive email-domain evidence was returned.")
            show_list(recruiter_data.get("risk_indicators", []), "No email-domain risk indicators were returned.")

        vacancy_data = final_report.get("vacancy_verification")
        if vacancy_data:
            st.markdown("### 4. Vacancy findings")
            st.write("Assessment:", vacancy_data.get("status", "Unknown"))
            vacancy_checks = [
                ("Careers page accessible", vacancy_data.get("careers_page_accessible")),
                ("Individual job page accessible", vacancy_data.get("application_page_accessible")),
                ("Exact application link found", vacancy_data.get("exact_application_link_found")),
                ("Matching job ID found", vacancy_data.get("job_id_link_found")),
                ("Exact job title found", vacancy_data.get("job_title_found")),
                ("Location found", vacancy_data.get("location_found")),
                ("Same registered domain", vacancy_data.get("same_company_domain"))
            ]
            for label, passed in vacancy_checks:
                icon = "✓" if passed is True else ("✗" if passed is False else "?")
                st.write(f"{icon} {label}: {passed}")
            show_list(vacancy_data.get("evidence", []), "No vacancy evidence was returned.")
            show_list(vacancy_data.get("warnings", []), "No vacancy warnings were returned.")

        st.markdown("### Recommended next steps")
        for step in final_report.get("recommended_next_steps", []):
            st.write("•", step)

        with st.expander("Important limitations"):
            for limitation in final_report.get("limitations", []):
                st.write("•", limitation)

        import json
        report_json = json.dumps(final_report, indent=4, ensure_ascii=False, default=str)
        st.download_button(
            "Download complete investigation report (JSON)",
            data=report_json,
            file_name="final_job_investigation_report.json",
            mime="application/json",
            key="download_final_report"
        )


# ============================================================
# FOOTER
# ============================================================

st.markdown("""
<div class="footer">
AI-Powered Job Scam Detection and Verification System<br>
Final-Year Research Project
</div>
""", unsafe_allow_html=True)
