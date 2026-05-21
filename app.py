import streamlit as st
import pandas as pd
import tempfile
import os
import re
from email.utils import parseaddr
from email.header import decode_header
import olefile
from io import BytesIO

# ---------------------------------------------------------
# DKIM SELECTOR MASTER LIST
# ---------------------------------------------------------

DKIM_PROVIDERS = {
    "Google Workspace / Gmail": ["google", "selector1", "selector2"],
    "Microsoft 365 / Exchange Online": ["selector1", "selector2", "microsoft"],
    "Amazon SES": ["amazonses", "ses"],
    "SendGrid": ["s1", "s2", "sendgrid", "smtpapi"],
    "Mailgun": ["mailgun", "mg"],
    "Postmark": ["pm", "postmark"],
    "SparkPost": ["scph", "sparkpost"],
    "Salesforce Marketing Cloud": ["exacttarget", "sfdc", "salesforce", "50dkim1"],
    "Pardot": ["pardot"],
    "SAP Emarsys": ["key1", "key2", "key5", "key6", "10dkim1", "200608", "dkim0"],
    "Optimizely / Episerver / Optivo": ["mailing", "spop1024"],
    "June": ["junemail"],
    "Sendinblue / Brevo": ["newsletter2go"],
    "Inxmail": ["inx", "inxdeka", "abc"],
    "Mailchimp": ["k1", "k2", "mcsv", "mandrill"],
    "Mandrill (Mailchimp Transactional)": ["mandrill"],
    "Mapp": ["ecm1"],
    "Mailjet": ["mailjet"],
    "Selligent": ["slgntsdcapi", "sim"],
    "Agnitas": ["agn"],
    "Cheetah Digital": ["selsha01", "0", "sim"],
    "Artegic": ["elaine", "elaine-asp", "exch"],
    "promio.net": ["default"],
    "Experian": ["s20141100"],
    "DeployTeq": ["cd1", "cd2"],
    "Webanizer": ["m"],
    "HubSpot": ["hs1", "hs2"],
    "Klaviyo": ["kl"],
}

DKIM_DOMAIN_PROVIDERS = {
    "emarsys.net": "SAP Emarsys",
}

# ---------------------------------------------------------
# ESP IDENTIFICATION LOOKUP TABLES
# ---------------------------------------------------------

# Priority 1: X-Mailer / User-Agent Headers
X_MAILER_PROVIDERS = {
    "mailchimp": "Mailchimp",
    "phpmailer": "PHPMailer",
    "outlook": "Microsoft Outlook",
    "applemail": "Apple Mail",
    "thunderbird": "Thunderbird",
}

# Priority 2: Vendor-spezifische X-* Header
VENDOR_HEADERS = {
    "x-emarsys-environment": "SAP Emarsys",
    "x-emarsys-": "SAP Emarsys",
    "x-email-type": "Salesforce Marketing Cloud",
    "x-mc-user": "Mailchimp",
    "x-mailchimp-": "Mailchimp",
    "x-sfmc-stack": "Salesforce Marketing Cloud",
    "x-ses-outgoing": "Amazon SES",
    "x-sg-id": "SendGrid",
    "x-postmark-server-token": "Postmark",
    "x-mailgun-": "Mailgun",
}

# Priority 3 & 4: Received Hosts & Domains (ESP-Infrastruktur)
RECEIVED_PATTERNS = {
    r"\.sendgrid\.net": "SendGrid",
    r"\.mailgun\.org": "Mailgun",
    r"\.amazonses\.com": "Amazon SES",
    r"\.emarsys\.net": "SAP Emarsys",
    r"\.exacttarget\.com": "Salesforce Marketing Cloud",
    r"\.sparkpostmail\.com": "SparkPost",
    r"\.mailchimp\.com": "Mailchimp",
    r"\.postmark\.com": "Postmark",
    r"\.postmarkapp\.com": "Postmark",
    r"mx\.mailgun\.org": "Mailgun",
    r"mta\d+\.email\.emarsys\.net": "SAP Emarsys",
    r"o\d+\.mailgun\.org": "Mailgun",
    r"smtp\.sendgrid\.net": "SendGrid",
    r"api\.sendgrid\.com": "SendGrid",
    r"\.hubspot\.com": "HubSpot",
    r"mail\.klaviyo\.com": "Klaviyo",
    r"\.brevo\.com": "Brevo/Sendinblue",
    r"\.mapp\.com": "Mapp",
    r"email\.exacttarget\.com": "Salesforce Marketing Cloud",
    r"\.pardot\.com": "Salesforce Pardot",
    r"\.mandrill\.com": "Mandrill",
}

# Priority 5: Return-Path Patterns
RETURN_PATH_PATTERNS = {
    r"bounce@.*mailgun\.org": "Mailgun",
    r"@.*email\.emarsys\.net": "SAP Emarsys",
    r"bounce@.*amazonses\.com": "Amazon SES",
    r"bounce@.*sendgrid\.net": "SendGrid",
    r"bounce@.*mailchimp\.com": "Mailchimp",
    r"bounce@.*postmark\.com": "Postmark",
    r"@.*hubspot\.com": "HubSpot",
    r"@.*klaviyo\.com": "Klaviyo",
    r"@.*exacttarget\.com": "Salesforce Marketing Cloud",
    r"@.*mandrill\.com": "Mandrill",
}

# Priority 4: DKIM d= Domain Patterns
DKIM_DOMAIN_PATTERNS = {
    r"amazonses\.com": "Amazon SES",
    r"sparkpostmail\.com": "SparkPost",
    r"emarsys\.net": "SAP Emarsys",
    r"sendgrid\.net": "SendGrid",
    r"mailgun\.org": "Mailgun",
    r"mailchimpapp\.net": "Mailchimp",
    r"postmark\.com": "Postmark",
    r"exacttarget\.com": "Salesforce Marketing Cloud",
    r"hubspot\.com": "HubSpot",
    r"klaviyo\.com": "Klaviyo",
    r"brevo\.com": "Brevo",
    r"mapp\.com": "Mapp",
    r"mandrill\.com": "Mandrill",
    r"sendgrid-.*\.com": "SendGrid",
}

# Priority 6: Tracking Link Domains
TRACKING_LINK_PATTERNS = {
    r"click\.mailchimp\.com": "Mailchimp",
    r"u\d+\.ct\.sendgrid\.net": "SendGrid",
    r"link\.emarsys\.net": "SAP Emarsys",
    r"email\.\w+\.exacttarget\.com": "Salesforce Marketing Cloud",
    r"mg\..*mailgun\.org": "Mailgun",
    r"click\.sparkpost\.com": "SparkPost",
    r"pm\.com": "Postmark",
    r"track\.hubspot\.com": "HubSpot",
    r"email\.klaviyo\.com": "Klaviyo",
    r"click\.brevo\.com": "Brevo",
    r"track\.mapp\.com": "Mapp",
    r"mandrill\.com": "Mandrill",
}

# ---------------------------------------------------------
# MATCHING LOGIK
# ---------------------------------------------------------

def match_dkim(selector: str, dkim_domain: str | None = None) -> str | None:
    selector_lower = (selector or "").strip().lower()

    if dkim_domain:
        dkim_domain = dkim_domain.strip().lower()
        for domain_pattern, esp in DKIM_DOMAIN_PROVIDERS.items():
            if domain_pattern in dkim_domain:
                return esp

    if selector_lower:
        for esp, keywords in DKIM_PROVIDERS.items():
            for key in keywords:
                k = key.lower()
                if selector_lower == k:
                    return esp
                if len(k) > 1 and selector_lower.startswith(k):
                    return esp

    return None

# ---------------------------------------------------------
# 🔥 COMPREHENSIVE ESP IDENTIFICATION
# ---------------------------------------------------------

def identify_esp(headers: str, body: str = "") -> str:
    """
    Identifiziert den ESP nach Prioritätsreihenfolge:
    1. X-Mailer Header
    2. Vendor-spezifische X-* Header
    3. Received-Header
    4. DKIM d= Domain
    5. Return-Path
    6. Tracking Links
    7. List-Unsubscribe
    8. Message-ID Pattern
    """
    normalized_headers = re.sub(r"(\r?\n)[ \t]+", " ", headers) if headers else ""
    
    # 🔥 PRIORITY 1: X-Mailer Header
    xmailer_match = re.search(r"(?mi)^x-mailer:\s*(.+?)$", normalized_headers)
    if xmailer_match:
        xmailer_val = xmailer_match.group(1).lower()
        for keyword, provider in X_MAILER_PROVIDERS.items():
            if keyword in xmailer_val:
                return provider
    
    # User-Agent (für Mail-Clients)
    useragent_match = re.search(r"(?mi)^user-agent:\s*(.+?)$", normalized_headers)
    if useragent_match:
        useragent_val = useragent_match.group(1).lower()
        for keyword, provider in X_MAILER_PROVIDERS.items():
            if keyword in useragent_val:
                return provider
    
    # 🔥 PRIORITY 2: Vendor-spezifische X-* Header
    for vendor_header, provider in VENDOR_HEADERS.items():
        pattern = f"(?mi)^{re.escape(vendor_header)}"
        if re.search(pattern, normalized_headers):
            return provider
    
    # 🔥 PRIORITY 3: Received-Header analysieren (Hostnames)
    received_blocks = re.findall(r"(?mi)^received:\s*(.+?)(?=\r?\n[^ \t]|$)", normalized_headers, flags=re.S)
    for block in received_blocks:
        for pattern, provider in RECEIVED_PATTERNS.items():
            if re.search(pattern, block, re.I):
                return provider
    
    # 🔥 PRIORITY 4: DKIM d= Domain
    dkim_blocks = re.findall(r"(?mi)^dkim-signature:\s*(.+?)(?=\r?\n[^ \t]|$)", normalized_headers, flags=re.S)
    for block in dkim_blocks:
        d_match = re.search(r"\bd=([^;\s]+)", block, re.I)
        if d_match:
            dkim_domain = d_match.group(1).lower()
            for pattern, provider in DKIM_DOMAIN_PATTERNS.items():
                if re.search(pattern, dkim_domain, re.I):
                    return provider
    
    # 🔥 PRIORITY 5: Return-Path
    returnpath_match = re.search(r"(?mi)^return-path:\s*<?([^>\s]+)", normalized_headers)
    if returnpath_match:
        returnpath_val = returnpath_match.group(1).lower()
        for pattern, provider in RETURN_PATH_PATTERNS.items():
            if re.search(pattern, returnpath_val, re.I):
                return provider
    
    # 🔥 PRIORITY 6: Tracking Links im Body
    if body:
        for pattern, provider in TRACKING_LINK_PATTERNS.items():
            if re.search(pattern, body, re.I):
                return provider
    
    # 🔥 PRIORITY 7: List-Unsubscribe Header
    if re.search(r"(?mi)^list-unsubscribe:", normalized_headers):
        # Prüfe auf spezifische Unsubscribe URLs
        unsubscribe_match = re.search(r"(?mi)^list-unsubscribe:\s*(.+?)$", normalized_headers)
        if unsubscribe_match:
            unsub_val = unsubscribe_match.group(1).lower()
            if "mailchimp" in unsub_val:
                return "Mailchimp"
            elif "emarsys" in unsub_val:
                return "SAP Emarsys"
            elif "sendgrid" in unsub_val:
                return "SendGrid"
            elif "mailgun" in unsub_val:
                return "Mailgun"
    
    # 🔥 PRIORITY 8: Message-ID Pattern
    messageid_match = re.search(r"(?mi)^message-id:\s*<([^>]+)>", normalized_headers)
    if messageid_match:
        messageid_val = messageid_match.group(1).lower()
        for pattern, provider in TRACKING_LINK_PATTERNS.items():
            if re.search(pattern, messageid_val, re.I):
                return provider
    
    # Fallback: DKIM Selector matching (existierende Logik)
    dkim_blocks = re.findall(r"(?mi)^dkim-signature:\s*(.+?)(?=\r?\n[^ \t]|$)", normalized_headers, flags=re.S)
    if dkim_blocks:
        s_match = re.search(r"\bs=([^;\s]+)", dkim_blocks[0], re.I)
        if s_match:
            selector = s_match.group(1)
            result = match_dkim(selector)
            if result:
                return result
    
    return "Unbekannt"

# ---------------------------------------------------------
# EXCEL EXPORT
# ---------------------------------------------------------

def to_excel(df):
    output = BytesIO()
    with pd.ExcelWriter(output, engine="openpyxl") as writer:
        df.to_excel(writer, index=False, sheet_name="Analyse")

        worksheet = writer.sheets["Analyse"]

        for i, col in enumerate(df.columns):
            max_len = max(
                df[col].astype(str).map(len).max(),
                len(col)
            ) + 2
            worksheet.column_dimensions[chr(65 + i)].width = max_len

    return output.getvalue()

# ---------------------------------------------------------

st.set_page_config(page_title="MSG/EML Header Analyzer", layout="wide")
st.title("MSG / EML Header Analyzer")

# ---------------------------------------------------------

def decode_mime_words(s):
    parts = decode_header(s)
    out = ""
    for bytes_part, encoding in parts:
        if isinstance(bytes_part, bytes):
            try:
                out += bytes_part.decode(encoding or "utf-8", errors="ignore")
            except:
                out += bytes_part.decode("latin1", errors="ignore")
        else:
            out += bytes_part
    return out

def extract_from_eml(raw: bytes) -> tuple[str, str]:
    """
    Extrahiert Header und Body aus EML-Datei.
    Returns: (headers, body)
    """
    try:
        text = raw.decode("utf-8", errors="ignore")
    except:
        text = raw.decode("latin1", errors="ignore")
    parts = re.split(r"\r?\n\r?\n", text, maxsplit=1)
    headers = parts[0] if parts else text
    body = parts[1] if len(parts) > 1 else ""
    return headers, body

def extract_from_msg(path: str) -> tuple[str | None, str]:
    """
    Extrahiert Header und Body aus MSG-Datei.
    Returns: (headers, body)
    """
    try:
        ole = olefile.OleFileIO(path)
    except Exception:
        return None, ""

    candidates = []
    body_candidates = []
    
    for entry in ole.listdir(streams=True, storages=False):
        name = "/".join(entry)
        if "007D001F" in name.upper() or "007D001E" in name.upper():
            try:
                data = ole.openstream(entry).read()
                candidates.append((name, data))
            except Exception:
                continue
        # Body-Inhalte
        elif "1000001F" in name.upper() or "1000001E" in name.upper():
            try:
                data = ole.openstream(entry).read()
                body_candidates.append((name, data))
            except Exception:
                continue

    ole.close()

    headers = None
    for name, data in candidates:
        for enc in ("utf-16-le", "utf-8", "latin1", "cp1252"):
            try:
                headers = data.decode(enc, errors="ignore")
                break
            except:
                continue
    
    body = ""
    for name, data in body_candidates:
        for enc in ("utf-16-le", "utf-8", "latin1", "cp1252"):
            try:
                body = data.decode(enc, errors="ignore")
                break
            except:
                continue

    return headers, body

# ---------------------------------------------------------
# 🔥 FIX: RETURN-PATH EXTRACTION
# ---------------------------------------------------------

def extract_return_path(normalized_headers: str) -> str:
    patterns = [
        r"(?mi)^return-path:\s*<?([^>\s]+)",
        r"(?mi)^envelope-from:\s*<?([^>\s]+)",
        r"(?mi)^x-envelope-from:\s*<?([^>\s]+)"
    ]

    for pattern in patterns:
        match = re.search(pattern, normalized_headers)
        if match:
            addr = match.group(1)
            if "@" in addr:
                return addr.split("@")[1].lower()

    return "-"

# ---------------------------------------------------------

def parse_headers(headers: str, body: str = "") -> dict:
    result = {
        "dkim_domain_1": "-",
        "dkim_selector_1": "-",
        "dkim_itag_1": "-",
        "dkim_domain_2": "-",
        "dkim_selector_2": "-",
        "dkim_itag_2": "-",
        "esp": "Unbekannt",
        "from_domain": "-",
        "returnpath_domain": "-",
        "one_click_unsubscribe": "nein",
        "headers_found": "yes" if headers else "no"
    }

    if not headers:
        return result

    # 👉 wichtig für folded headers
    normalized = re.sub(r"(\r?\n)[ \t]+", " ", headers)

    # 🔥 COMPREHENSIVE ESP IDENTIFICATION
    result["esp"] = identify_esp(headers, body)

    # DKIM
    dkim_blocks = re.findall(
        r"(?mi)^dkim-signature:\s*(.+?)(?=\r?\n[^ \t]|$)",
        normalized,
        flags=re.S
    )

    def extract(block):
        d = re.search(r"\bd=([^;\s]+)", block, flags=re.I)
        s = re.search(r"\bs=([^;\s]+)", block, flags=re.I)
        i = re.search(r"\bi=([^;\s]+)", block, flags=re.I)
        return (
            d.group(1) if d else "-",
            s.group(1) if s else "-",
            i.group(1) if i else "-"
        )

    if dkim_blocks:
        result["dkim_domain_1"], result["dkim_selector_1"], result["dkim_itag_1"] = extract(dkim_blocks[0])
        if len(dkim_blocks) > 1:
            result["dkim_domain_2"], result["dkim_selector_2"], result["dkim_itag_2"] = extract(dkim_blocks[1])

    # FROM
    fm = re.search(r"(?mi)^from:\s*(.+)$", normalized)
    if fm:
        _, addr = parseaddr(decode_mime_words(fm.group(1)))
        if "@" in addr:
            result["from_domain"] = addr.split("@")[1].lower()

    # 🔥 RETURN PATH FIX
    result["returnpath_domain"] = extract_return_path(normalized)

    # List-Unsubscribe-Post CHECK
    if re.search(r"(?mi)^list-unsubscribe-post:\s*", normalized):
        result["one_click_unsubscribe"] = "ja"

    return result

# ---------------------------------------------------------

uploaded_files = st.file_uploader(
    "MSG- oder EML-Dateien hochladen",
    type=["msg", "eml"],
    accept_multiple_files=True
)

if uploaded_files:
    results = []

    for up in uploaded_files:
        if up.name.lower().endswith(".eml"):
            headers, body = extract_from_eml(up.read())
        else:
            with tempfile.NamedTemporaryFile(delete=False, suffix=".msg") as tmp:
                tmp.write(up.read())
                tmp_path = tmp.name
            headers, body = extract_from_msg(tmp_path)
            os.remove(tmp_path)

        parsed = parse_headers(headers or "", body or "")
        results.append({"filename": up.name, **parsed})

    df = pd.DataFrame(results)
    
    # 🔥 Spaltenreihenfolge optimieren - ESP prominenter anzeigen
    column_order = ["filename", "esp", "from_domain", "returnpath_domain", "dkim_domain_1", "dkim_selector_1", "dkim_itag_1", "dkim_domain_2", "dkim_selector_2", "dkim_itag_2", "one_click_unsubscribe", "headers_found"]
    df = df[[col for col in column_order if col in df.columns]]

    st.subheader("Analyse-Ergebnisse")
    st.data_editor(df)

    excel_data = to_excel(df)

    st.download_button(
        "Excel herunterladen",
        data=excel_data,
        file_name="header_analysis.xlsx",
        mime="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
    )

else:
    st.info("Bitte MSG- oder EML-Dateien hochladen…")