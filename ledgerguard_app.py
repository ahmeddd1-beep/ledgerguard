import base64
import hashlib
import html
import io
import json
import re
import zipfile
from datetime import datetime
import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st

# Optional libraries for PDF / Word / Excel document auditing & export
try:
    from pypdf import PdfReader
    HAS_PYPDF = True
except ImportError:
    HAS_PYPDF = False

try:
    from docx import Document
    HAS_DOCX = True
except ImportError:
    HAS_DOCX = False

try:
    from fpdf import FPDF
    HAS_FPDF = True
except ImportError:
    HAS_FPDF = False

try:
    import openpyxl  # noqa: F401
    HAS_OPENPYXL = True
except ImportError:
    HAS_OPENPYXL = False

# ==============================================================================
# Page Config & Cyber-Forensic War Room Theme (Baghdad University Edition)
# ==============================================================================
st.set_page_config(
    page_title="LedgerGuard v4.0 | Cyber-Forensic War Room",
    layout="wide"
)

def get_base64(file_path):
    try:
        with open(file_path, "rb") as f:
            return base64.b64encode(f.read()).decode()
    except FileNotFoundError:
        return ""

bg_img = get_base64("ae037b7fb1c761521e51955f1c1d129a.jpg")
logo_img = get_base64("1797628808107.png")

st.markdown(
    f"""
    <style>
    .stApp {{
        background-image: linear-gradient(rgba(9, 13, 22, 0.65), rgba(9, 13, 22, 0.78)),
                          url("data:image/jpeg;base64,{bg_img}");
        background-size: cover;
        background-position: center 25%;
        background-attachment: fixed;
        color: #e2e8f0;
    }}
    header[data-testid="stHeader"] {{
        background-color: rgba(0, 0, 0, 0) !important;
    }}
    section[data-testid="stSidebar"] {{
        background-color: rgba(9, 13, 22, 0.88) !important;
    }}
    div[data-testid="stMetricValue"] {{
        color: #00f5d4;
        font-family: monospace;
    }}
    h1, h2, h3 {{
        color: #00f5d4;
    }}
    </style>
    """,
    unsafe_allow_html=True
)

if logo_img:
    st.markdown(
        f"""
        <div style="text-align: center; margin-bottom: 10px;">
            <img src="data:image/png;base64,{logo_img}" width="115" style="border-radius: 50%; box-shadow: 0 0 15px rgba(0, 245, 212, 0.4);">
        </div>
        """,
        unsafe_allow_html=True
    )

# ==============================================================================
# 1. Core Structures
# ==============================================================================
chart_of_accounts = {
    "Cash": "Asset",
    "Accounts Receivable": "Asset",
    "Equipment": "Asset",
    "Accounts Payable": "Liability",
    "Capital": "Equity",
    "Sales Revenue": "Revenue",
    "COGS": "COGS",
    "Rent Expense": "Expense",
    "Supplies Expense": "Expense",
    "Salaries Expense": "Expense",
}

APPROVAL_LIMITS = (1000, 5000)

BENFORD_EXPECTED = {
    1: 30.1, 2: 17.6, 3: 12.5, 4: 9.7, 5: 7.9,
    6: 6.7, 7: 5.8, 8: 5.1, 9: 4.6
}

SECTOR_PROFILES = {
    "Government Entity (سجلات حكومية)": {
        "code": "GOV",
        "standards": "INTOSAI ISSAI 100 & 200 | IPSAS | Public Financial Control",
        "high_value_threshold": 5000.0,
        "split_floor": 900.0,
        "split_ceiling": 1000.0,
        "suspicious_keywords": ["direct award", "emergency", "cash advance", "override", "petty", "split", "waiver", "سلفة", "مباشر", "نقد"],
        "recommendations": [
            "Enforce mandatory e-procurement tender workflows for cumulative vendor disbursements exceeding statutory thresholds.",
            "Implement strict Maker-Checker Segregation of Duties (SoD) across budget authorization and treasury disbursement.",
            "Require documentary justification and Inspector General sign-off for off-hours and weekend treasury postings.",
            "Conduct quarterly Benford's Law forensic screening on ministerial disbursement ledgers."
        ]
    },
    "Banking & Financial Institution (سجلات مصرفية)": {
        "code": "BANK",
        "standards": "Basel III Operational Risk | FATF AML/CFT | ISA 240",
        "high_value_threshold": 10000.0,
        "split_floor": 8500.0,
        "split_ceiling": 10000.0,
        "suspicious_keywords": ["wire", "offshore", "shell", "cash deposit", "structuring", "manual", "dormant", "vpn", "حوالة", "خارجي"],
        "recommendations": [
            "File Suspicious Transaction Reports (STRs) with the Financial Intelligence Unit (FIU) for structured transfers near the $10,000 CTR limit.",
            "Enable real-time velocity blocking and step-up MFA for midnight or off-hours insider ledger adjustments.",
            "Apply Enhanced Due Diligence (EDD) and beneficial ownership verification on high-exposure counterparties.",
            "Reconcile suspense and dormant accounts daily with cryptographic audit trail sealing."
        ]
    },
    "Private Sector Corporation (شركات خاصة)": {
        "code": "PRIV",
        "standards": "IFRS | ISA 240 & 315 | COSO Internal Control Framework",
        "high_value_threshold": 5000.0,
        "split_floor": 900.0,
        "split_ceiling": 1000.0,
        "suspicious_keywords": ["consulting", "manual", "adjustment", "reimbursement", "cash", "urgent", "shadow", "مصاريف", "تسوية"],
        "recommendations": [
            "Restrict manual journal entry privileges and require automated secondary approval for round-dollar adjustments.",
            "Implement automated 3-way matching (PO, Receiving Report, Invoice) to eliminate duplicate vendor billing.",
            "Review Vendor Master File for potential ghost vendors or conflicts of interest with internal staff.",
            "Establish monthly continuous auditing over expense outliers and accounts receivable aging."
        ]
    },
    "Public / State-Owned Enterprise (شركات عامة)": {
        "code": "SOE",
        "standards": "ISA 240 | OECD SOE Governance Guidelines | Supreme Audit Standards",
        "high_value_threshold": 7500.0,
        "split_floor": 900.0,
        "split_ceiling": 1000.0,
        "suspicious_keywords": ["contract", "tender", "variation", "advance", "manual", "shell", "subsidy", "مناقصة", "عقد"],
        "recommendations": [
            "Enforce competitive bidding reviews where a single contractor captures disproportionate spend (Pareto concentration).",
            "Audit contract variation orders and split purchase orders against board-approved annual capital budgets.",
            "Separate commercial operations accounting from state-subsidized disbursement ledgers.",
            "Present quarterly cryptographic audit chain verifications to the Audit Committee and Board of Directors."
        ]
    }
}

# ==============================================================================
# 2. Cryptographic Audit Chain & Control Functions
# ==============================================================================
def compute_hash(prev_hash, payload):
    raw = f"{prev_hash}|{payload}".encode("utf-8")
    return hashlib.sha256(raw).hexdigest()[:16]

def append_audit_event(action, details):
    prev_hash = st.session_state.audit_chain[-1]["Hash"] if st.session_state.audit_chain else "GENESIS_00000000"
    payload = f"{action}: {details}"
    new_hash = compute_hash(prev_hash, payload)
    st.session_state.audit_chain.append({
        "Block": len(st.session_state.audit_chain),
        "Action": action,
        "Details": details,
        "Prev_Hash": prev_hash,
        "Hash": new_hash
    })

def validate_double_entry(debit_acc, credit_acc, amount):
    if amount <= 0:
        return False, "Imbalanced or invalid amount"
    if debit_acc not in chart_of_accounts or credit_acc not in chart_of_accounts:
        return False, "Invalid account classification"
    return True, "Valid double-entry"

def check_internal_control(preparer, approver, amount):
    if amount > APPROVAL_LIMITS[0] and str(preparer).strip().lower() == str(approver).strip().lower():
        return "FLAGGED", "Self-approved transaction above $1,000 limit"
    elif amount > APPROVAL_LIMITS[1]:
        return "REVIEW", "High-value transaction above $5,000 requires senior review"
    return "APPROVED", "Internal controls passed"

def create_reversal_entry(original_row):
    return {
        "Entry_ID": f"REV-{original_row['Entry_ID']}",
        "Date": str(original_row["Date"])[:10],
        "Vendor": original_row["Vendor"],
        "Debit_Account": original_row["Credit_Account"],
        "Credit_Account": original_row["Debit_Account"],
        "Amount": float(original_row["Amount"]),
        "Preparer": "System",
        "Approver": "Auditor",
        "Hour": int(original_row["Hour"]),
        "Is_Manual": True,
    }

# ==============================================================================
# 2B. Universal Document Extraction & International Audit Report Engine
# ==============================================================================
def safe_pdf_text(val):
    text = str(val)
    replacements = {
        "\u2014": "-", "\u2013": "-", "\u2018": "'", "\u2019": "'",
        "\u201c": '"', "\u201d": '"', "\u2022": "*", "\u00a0": " "
    }
    for k, v in replacements.items():
        text = text.replace(k, v)
    return text.encode("latin-1", "replace").decode("latin-1")

def clean_numeric_amount(val):
    if pd.isna(val):
        return None
    s = str(val).strip()
    s = re.sub(r"[^\d.\-]", "", s)
    if not s or s in ("-", ".", "-."):
        return None
    try:
        num = abs(float(s))
        return num if num > 0 else None
    except ValueError:
        return None

def normalize_dataframe(df_in, source_name):
    df = df_in.copy()
    df.columns = [str(c).strip() for c in df.columns]
    col_map_lower = {c.lower(): c for c in df.columns}

    def find_col(candidates):
        for cand in candidates:
            for low, orig in col_map_lower.items():
                if cand in low:
                    return orig
        return None

    amt_col = find_col(["amount", "total", "value", "debit", "credit", "balance", "price", "مبلغ", "قيمة"])
    id_col = find_col(["entry_id", "tx_id", "id", "ref", "voucher", "invoice", "رقم"])
    date_col = find_col(["date", "time", "timestamp", "تاريخ"])
    vendor_col = find_col(["vendor", "client", "payee", "beneficiary", "entity", "description", "counterparty", "name", "مورد", "جهة", "وصف"])
    prep_col = find_col(["preparer", "employee", "user", "maker", "موظف"])
    appr_col = find_col(["approver", "checker", "manager", "مدير"])
    hour_col = find_col(["hour", "ساعة"])
    manual_col = find_col(["manual", "is_manual"])

    if amt_col is None:
        return pd.DataFrame(), "Could not detect a numeric Amount/Value column in the uploaded table."

    out = pd.DataFrame()
    out["Amount"] = df[amt_col].apply(clean_numeric_amount)
    out["Entry_ID"] = df[id_col].astype(str).str.strip() if id_col else [f"DOC-{i+1:04d}" for i in range(len(df))]
    out["Date"] = pd.to_datetime(df[date_col], errors="coerce").dt.strftime("%Y-%m-%d").fillna(datetime.now().strftime("%Y-%m-%d")) if date_col else datetime.now().strftime("%Y-%m-%d")
    out["Vendor"] = df[vendor_col].astype(str).str.strip() if vendor_col else f"Record from {source_name}"
    out["Preparer"] = df[prep_col].astype(str).str.strip() if prep_col else "Unassigned"
    out["Approver"] = df[appr_col].astype(str).str.strip() if appr_col else "External"
    out["Hour"] = pd.to_numeric(df[hour_col], errors="coerce").fillna(12).astype(int) if hour_col else 12
    if manual_col:
        out["Is_Manual"] = df[manual_col].astype(str).str.lower().isin(["true", "1", "yes", "manual"])
    else:
        out["Is_Manual"] = False

    out = out.dropna(subset=["Amount"]).reset_index(drop=True)
    if out.empty:
        return pd.DataFrame(), "No valid positive monetary amounts were found in the file."
    return out, f"Extracted {len(out)} structured financial records from {source_name}."

def extract_records_from_text(lines, source_name):
    records = []
    date_pattern = re.compile(r"\b(\d{4}[-/]\d{1,2}[-/]\d{1,2}|\d{1,2}[-/]\d{1,2}[-/]\d{4})\b")
    id_pattern = re.compile(r"\b([A-Z]{2,5}[-_]\d{2,6}|INV[-_]?\d+|JE[-_]?\d+|TX[-_]?\d+)\b", re.IGNORECASE)
    amt_pattern = re.compile(
        r"(?:(?:\$|USD|EUR|GBP|IQD)\s*([0-9]{1,3}(?:,[0-9]{3})*(?:\.[0-9]{1,2})?|[0-9]+(?:\.[0-9]{1,2})?))"
        r"|(?:([0-9]{1,3}(?:,[0-9]{3})+(?:\.[0-9]{1,2})?|[0-9]+\.[0-9]{2})\b)",
        re.IGNORECASE
    )

    for raw_line in lines:
        line = re.sub(r"\s+", " ", str(raw_line)).strip()
        if not line or len(line) < 3:
            continue
        matches = amt_pattern.findall(line)
        if not matches:
            continue
        for m1, m2 in matches:
            amt_str = m1 or m2
            amt = clean_numeric_amount(amt_str)
            if amt is None or amt <= 0:
                continue
            if 1990 <= amt <= 2035 and "." not in amt_str and "," not in amt_str and "$" not in line:
                continue
            d_match = date_pattern.search(line)
            id_match = id_pattern.search(line)
            records.append({
                "Entry_ID": id_match.group(1) if id_match else f"EXT-{len(records)+1:04d}",
                "Date": d_match.group(1) if d_match else datetime.now().strftime("%Y-%m-%d"),
                "Vendor": line[:70],
                "Amount": amt,
                "Preparer": "Document Extract",
                "Approver": "External Audit",
                "Hour": 12,
                "Is_Manual": any(k in line.lower() for k in ["manual", "adjust", "override", "cash"])
            })

    if not records:
        return pd.DataFrame(), "No monetary transactions or financial figures could be parsed from the document text."
    return pd.DataFrame(records), f"Extracted {len(records)} financial entries from unstructured text in {source_name}."

def parse_uploaded_document(uploaded_doc):
    fname = uploaded_doc.name
    ext = fname.rsplit(".", 1)[-1].lower() if "." in fname else ""

    if ext == "csv":
        for enc in ("utf-8-sig", "utf-8", "latin-1"):
            try:
                uploaded_doc.seek(0)
                df_csv = pd.read_csv(uploaded_doc, encoding=enc)
                return normalize_dataframe(df_csv, fname)
            except Exception:
                continue
        return pd.DataFrame(), "Failed to decode CSV file."

    elif ext == "docx":
        if not HAS_DOCX:
            return pd.DataFrame(), "Missing library 'python-docx'. Add python-docx to requirements.txt."
        uploaded_doc.seek(0)
        doc = Document(uploaded_doc)
        table_frames = []
        for tbl in doc.tables:
            rows = [[cell.text.strip() for cell in r.cells] for r in tbl.rows]
            if len(rows) >= 2:
                headers = rows[0]
                if len(set(headers)) == len(headers) and any(h for h in headers):
                    tdf = pd.DataFrame(rows[1:], columns=headers)
                    norm_df, _ = normalize_dataframe(tdf, fname)
                    if not norm_df.empty:
                        table_frames.append(norm_df)
        if table_frames:
            combined = pd.concat(table_frames, ignore_index=True)
            return combined, f"Extracted {len(combined)} structured table rows from Word document ({fname})."
        lines = [p.text for p in doc.paragraphs if p.text.strip()]
        for tbl in doc.tables:
            for r in tbl.rows:
                lines.append(" | ".join(c.text.strip() for c in r.cells))
        return extract_records_from_text(lines, fname)

    elif ext == "pdf":
        if not HAS_PYPDF:
            return pd.DataFrame(), "Missing library 'pypdf'. Add pypdf to requirements.txt."
        uploaded_doc.seek(0)
        reader = PdfReader(uploaded_doc)
        all_lines = []
        for page in reader.pages:
            txt = page.extract_text() or ""
            all_lines.extend(txt.splitlines())
        return extract_records_from_text(all_lines, fname)

    return pd.DataFrame(), f"Unsupported file format: .{ext}"

def run_international_audit(df_input, sector_key):
    profile = SECTOR_PROFILES[sector_key]
    df = df_input.copy().reset_index(drop=True)
    df["Amount"] = pd.to_numeric(df["Amount"], errors="coerce").fillna(0.0)
    df = df[df["Amount"] > 0].copy()

    def get_leading_digit(val):
        m = re.search(r"[1-9]", f"{abs(float(val)):.2f}")
        return int(m.group(0)) if m else 1

    df["Leading_Digit"] = df["Amount"].apply(get_leading_digit)
    df["Date_Parsed"] = pd.to_datetime(df["Date"], errors="coerce")
    df["Day_Name"] = df["Date_Parsed"].dt.day_name().fillna("Unknown")

    dup_ids = set(df[df.duplicated(subset=["Entry_ID"], keep=False)]["Entry_ID"])
    mean_val = df["Amount"].mean()
    std_val = df["Amount"].std(ddof=1) if len(df) > 1 else 0.0
    outlier_lim = mean_val + (1.5 * std_val) if pd.notna(std_val) and std_val > 0 else mean_val * 2

    vendor_day = df.groupby(["Vendor", "Date"]).agg(cnt=("Amount", "count"), tot=("Amount", "sum")).reset_index()
    split_keys = set(
        zip(
            vendor_day[(vendor_day["cnt"] > 1) & (vendor_day["tot"] > profile["split_ceiling"])]["Vendor"],
            vendor_day[(vendor_day["cnt"] > 1) & (vendor_day["tot"] > profile["split_ceiling"])]["Date"]
        )
    )

    scores, severities, statuses, reasons = [], [], [], []
    for _, row in df.iterrows():
        s = 0
        r = []
        amt = float(row["Amount"])
        vendor_txt = str(row["Vendor"]).lower()
        prep = str(row.get("Preparer", "")).strip().lower()
        appr = str(row.get("Approver", "")).strip().lower()
        hr = int(row.get("Hour", 12)) if pd.notna(row.get("Hour", 12)) else 12
        is_man = bool(row.get("Is_Manual", False))

        if row["Entry_ID"] in dup_ids:
            s += 30
            r.append("Duplicate transaction/voucher reference ID")
        if profile["split_floor"] <= amt < profile["split_ceiling"]:
            s += 35
            r.append(f"Threshold structuring near ${profile['split_ceiling']:,.0f} limit")
        if (row["Vendor"], row["Date"]) in split_keys:
            s += 30
            r.append("Cumulative same-day split disbursement")
        if amt >= profile["high_value_threshold"]:
            s += 20
            r.append(f"High-value transaction (>= ${profile['high_value_threshold']:,.0f} sector cap)")
        if amt > outlier_lim and len(df) >= 4:
            s += 25
            r.append(f"Statistical amount outlier (>${outlier_lim:,.0f})")
        if prep and appr and prep == appr and prep not in ("unassigned", "document extract"):
            s += 35
            r.append("Segregation of Duties (SoD) breach: Self-approved")
        if hr < 8 or hr > 18:
            s += 20
            r.append(f"Off-hours posting ({hr}:00)")
        if row["Day_Name"] in ("Friday", "Saturday"):
            s += 15
            r.append(f"Weekend transaction ({row['Day_Name']})")
        if is_man and amt >= 1000 and amt % 1000 == 0:
            s += 15
            r.append("Round-dollar manual adjustment")
        matched_kw = [kw for kw in profile["suspicious_keywords"] if kw in vendor_txt]
        if matched_kw:
            s += 20
            r.append(f"Sector high-risk indicator ({', '.join(matched_kw[:2])})")

        s = min(s, 100)
        scores.append(s)
        if s >= 70:
            severities.append("CRITICAL")
            statuses.append("FLAGGED")
        elif s >= 45:
            severities.append("HIGH")
            statuses.append("FLAGGED")
        elif s >= 20:
            severities.append("MEDIUM")
            statuses.append("REVIEW")
        else:
            severities.append("LOW")
            statuses.append("CLEAN")
        reasons.append(" | ".join(r) if r else "No exceptions noted")

    df["Audit_Risk_Score"] = scores
    df["Severity"] = severities
    df["Audit_Status"] = statuses
    df["Findings_Detail"] = reasons

    actual_dist = df["Leading_Digit"].value_counts(normalize=True).mul(100).to_dict()
    mad_pct = sum(abs(actual_dist.get(d, 0.0) - BENFORD_EXPECTED[d]) for d in range(1, 10)) / 9.0
    mad_val = mad_pct / 100.0
    if len(df) < 10:
        benford_rating = "Insufficient Sample (<10 rows)"
    elif mad_val <= 0.006:
        benford_rating = "Close Conformity"
    elif mad_val <= 0.012:
        benford_rating = "Acceptable Conformity"
    elif mad_val <= 0.015:
        benford_rating = "Marginally Acceptable"
    else:
        benford_rating = "Nonconformity (Anomaly Risk)"

    flagged = df[df["Audit_Status"].isin(["FLAGGED", "REVIEW"])]
    critical_high = df[df["Severity"].isin(["CRITICAL", "HIGH"])]
    total_vol = float(df["Amount"].sum())
    flagged_vol = float(flagged["Amount"].sum())
    flag_rate = (len(flagged) / len(df)) * 100 if len(df) else 0.0

    if len(critical_high) == 0 and flag_rate < 10:
        opinion = "UNQUALIFIED (CLEAN) - Controls Operating Effectively"
    elif flag_rate < 30 and len(df[df["Severity"] == "CRITICAL"]) == 0:
        opinion = "QUALIFIED - Control Exceptions Require Remediation"
    else:
        opinion = "ADVERSE - Material Forensic Anomalies & High Fraud Exposure"

    findings_matrix = []
    if not flagged.empty:
        exploded = flagged["Findings_Detail"].str.split(r"\s*\|\s*").explode().value_counts()
        for idx, (cond, cnt) in enumerate(exploded.items(), start=1):
            sev = "CRITICAL" if any(k in cond for k in ["SoD", "structuring", "Duplicate", "split"]) else "HIGH" if "outlier" in cond or "High-value" in cond else "MEDIUM"
            findings_matrix.append({
                "Finding_ID": f"FND-{idx:02d}",
                "Severity": sev,
                "Condition": f"{cond} ({cnt} occurrence(s))",
                "Criteria": profile["standards"],
                "Impact": "Elevated risk of financial misstatement, policy bypass, or asset misappropriation."
            })
    else:
        findings_matrix.append({
            "Finding_ID": "FND-00",
            "Severity": "LOW",
            "Condition": "All screened records passed automated forensic and sector compliance rules.",
            "Criteria": profile["standards"],
            "Impact": "No material exceptions identified within audit scope."
        })

    seal_raw = f"{sector_key}|{len(df)}|{total_vol:.2f}|{len(flagged)}|{datetime.now().strftime('%Y-%m-%d %H:%M')}"
    report_seal = hashlib.sha256(seal_raw.encode("utf-8")).hexdigest()[:24].upper()

    summary = {
        "sector_label": sector_key,
        "sector_code": profile["code"],
        "standards": profile["standards"],
        "total_records": len(df),
        "total_volume": total_vol,
        "flagged_count": len(flagged),
        "critical_high_count": len(critical_high),
        "flagged_volume": flagged_vol,
        "flag_rate": round(flag_rate, 2),
        "benford_mad": round(mad_val, 4),
        "benford_rating": benford_rating,
        "opinion": opinion,
        "report_seal": report_seal,
        "recommendations": profile["recommendations"],
        "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    }
    return df, pd.DataFrame(findings_matrix), summary

def export_audit_pdf(entity_name, auditor_name, source_label, summary, findings_df, audited_df):
    pdf = FPDF()
    pdf.set_margins(10, 10, 10)
    pdf.set_auto_page_break(auto=True, margin=15)
    pdf.add_page()
    usable_w = pdf.w - pdf.l_margin - pdf.r_margin

    def write_wrapped(text, h=6):
        pdf.set_x(pdf.l_margin)
        pdf.multi_cell(usable_w, h, safe_pdf_text(text))
        pdf.set_x(pdf.l_margin)

    # Header Banner
    pdf.set_fill_color(9, 13, 22)
    pdf.set_text_color(0, 245, 212)
    pdf.set_font("Helvetica", "B", 15)
    pdf.cell(usable_w, 12, "LEDGERGUARD v4.0 - INTERNATIONAL FORENSIC AUDIT REPORT", ln=1, align="C", fill=True)
    pdf.set_font("Helvetica", "", 9)
    pdf.set_text_color(226, 232, 240)
    pdf.cell(usable_w, 6, safe_pdf_text(f"Standards Applied: {summary['standards']}"), ln=1, align="C", fill=True)
    pdf.ln(5)

    # 1. Engagement Metadata
    pdf.set_x(pdf.l_margin)
    pdf.set_text_color(15, 23, 42)
    pdf.set_font("Helvetica", "B", 12)
    pdf.cell(usable_w, 8, "1. ENGAGEMENT METADATA & AUDIT OPINION", ln=1)
    pdf.set_font("Helvetica", "", 10)
    meta_lines = [
        f"Report Reference: LG-{summary['sector_code']}-{summary['report_seal'][:8]}",
        f"Audited Entity: {entity_name} | Sector: {summary['sector_code']}",
        f"Lead Auditor: {auditor_name} | Report Date: {summary['timestamp']}",
        f"Data Source: {source_label}",
        f"Cryptographic Integrity Seal (SHA-256): {summary['report_seal']}",
        f"INDEPENDENT AUDIT OPINION: {summary['opinion']}"
    ]
    for line in meta_lines:
        write_wrapped(line, h=6)
    pdf.ln(3)

    # 2. Quantitative Executive Summary
    pdf.set_x(pdf.l_margin)
    pdf.set_font("Helvetica", "B", 12)
    pdf.cell(usable_w, 8, "2. QUANTITATIVE FORENSIC SUMMARY & BENFORD CONFORMITY", ln=1)
    pdf.set_font("Helvetica", "", 10)
    kpis = [
        ("Total Records Screened", str(summary["total_records"])),
        ("Total Monetary Volume", f"${summary['total_volume']:,.2f}"),
        ("Flagged / Review Exceptions", f"{summary['flagged_count']} ({summary['flag_rate']}%)"),
        ("Critical & High Risk Cases", str(summary["critical_high_count"])),
        ("Total Flagged Exposure", f"${summary['flagged_volume']:,.2f}"),
        ("Benford's Law (Nigrini MAD)", f"{summary['benford_mad']} - {summary['benford_rating']}")
    ]
    pdf.set_fill_color(241, 245, 249)
    for label, val in kpis:
        pdf.set_x(pdf.l_margin)
        pdf.cell(75, 7, safe_pdf_text(label), border=1, fill=True)
        pdf.cell(115, 7, safe_pdf_text(val), border=1, ln=1)
    pdf.ln(4)

    # 3. Audit Findings Matrix
    pdf.set_x(pdf.l_margin)
    pdf.set_font("Helvetica", "B", 12)
    pdf.cell(usable_w, 8, "3. KEY AUDIT FINDINGS (CONDITION, CRITERIA & IMPACT)", ln=1)
    pdf.set_font("Helvetica", "B", 9)
    pdf.set_fill_color(15, 23, 42)
    pdf.set_text_color(255, 255, 255)
    pdf.cell(20, 7, "ID", border=1, fill=True)
    pdf.cell(24, 7, "Severity", border=1, fill=True)
    pdf.cell(96, 7, "Condition Observed", border=1, fill=True)
    pdf.cell(50, 7, "Impact", border=1, ln=1, fill=True)

    pdf.set_font("Helvetica", "", 8)
    pdf.set_text_color(15, 23, 42)
    for _, frow in findings_df.head(15).iterrows():
        pdf.set_x(pdf.l_margin)
        pdf.cell(20, 7, safe_pdf_text(frow["Finding_ID"]), border=1)
        pdf.cell(24, 7, safe_pdf_text(frow["Severity"]), border=1)
        pdf.cell(96, 7, safe_pdf_text(str(frow["Condition"])[:56]), border=1)
        pdf.cell(50, 7, safe_pdf_text(str(frow["Impact"])[:28]), border=1, ln=1)
    pdf.ln(4)

    # 4. Flagged Exceptions Register
    pdf.set_x(pdf.l_margin)
    pdf.set_font("Helvetica", "B", 12)
    pdf.cell(usable_w, 8, "4. FLAGGED TRANSACTIONS & EXCEPTIONS REGISTER (TOP 25)", ln=1)
    flagged_sub = audited_df[audited_df["Audit_Status"].isin(["FLAGGED", "REVIEW"])].sort_values("Audit_Risk_Score", ascending=False).head(25)
    if flagged_sub.empty:
        pdf.set_font("Helvetica", "", 10)
        pdf.cell(usable_w, 7, "No flagged exceptions detected within the screened population.", ln=1)
    else:
        pdf.set_font("Helvetica", "B", 8)
        pdf.set_fill_color(15, 23, 42)
        pdf.set_text_color(255, 255, 255)
        pdf.cell(24, 7, "Entry ID", border=1, fill=True)
        pdf.cell(22, 7, "Date", border=1, fill=True)
        pdf.cell(38, 7, "Vendor / Record", border=1, fill=True)
        pdf.cell(24, 7, "Amount ($)", border=1, fill=True)
        pdf.cell(16, 7, "Score", border=1, fill=True)
        pdf.cell(66, 7, "Audit Exception Reason", border=1, ln=1, fill=True)

        pdf.set_font("Helvetica", "", 7.5)
        pdf.set_text_color(15, 23, 42)
        for _, row in flagged_sub.iterrows():
            pdf.set_x(pdf.l_margin)
            pdf.cell(24, 6, safe_pdf_text(str(row["Entry_ID"])[:14]), border=1)
            pdf.cell(22, 6, safe_pdf_text(str(row["Date"])[:10]), border=1)
            pdf.cell(38, 6, safe_pdf_text(str(row["Vendor"])[:22]), border=1)
            pdf.cell(24, 6, safe_pdf_text(f"{row['Amount']:,.2f}"), border=1)
            pdf.cell(16, 6, safe_pdf_text(f"{row['Audit_Risk_Score']}/100"), border=1)
            pdf.cell(66, 6, safe_pdf_text(str(row["Findings_Detail"])[:42]), border=1, ln=1)
    pdf.ln(4)

    # 5. Management Recommendations
    pdf.set_x(pdf.l_margin)
    pdf.set_font("Helvetica", "B", 12)
    pdf.cell(usable_w, 8, "5. MANAGEMENT RECOMMENDATIONS & REMEDIATION PLAN", ln=1)
    pdf.set_font("Helvetica", "", 9.5)
    for i, rec in enumerate(summary["recommendations"], start=1):
        write_wrapped(f"{i}. {rec}", h=6)

    pdf.ln(4)
    pdf.set_x(pdf.l_margin)
    pdf.set_font("Helvetica", "I", 8)
    pdf.set_text_color(100, 116, 139)
    pdf.cell(usable_w, 6, safe_pdf_text(f"Generated by LedgerGuard v4.0 Cyber-Forensic War Room | Integrity Seal: {summary['report_seal']}"), ln=1, align="C")

    try:
        out = pdf.output()
        if isinstance(out, (bytes, bytearray)):
            return bytes(out)
        return out.encode("latin-1")
    except TypeError:
        out = pdf.output(dest="S")
        return bytes(out) if isinstance(out, (bytes, bytearray)) else out.encode("latin-1")

def export_audit_docx(entity_name, auditor_name, source_label, summary, findings_df, audited_df):
    doc = Document()
    doc.add_heading("LEDGERGUARD v4.0 — INTERNATIONAL FORENSIC AUDIT REPORT", level=0)
    doc.add_paragraph(f"Applicable International Standards: {summary['standards']}")

    doc.add_heading("1. Engagement Metadata & Independent Audit Opinion", level=1)
    meta_tbl = doc.add_table(rows=6, cols=2)
    meta_tbl.style = "Table Grid"
    meta_items = [
        ("Report Reference", f"LG-{summary['sector_code']}-{summary['report_seal'][:8]}"),
        ("Audited Entity & Sector", f"{entity_name} ({summary['sector_label']})"),
        ("Lead Auditor & Timestamp", f"{auditor_name} | {summary['timestamp']}"),
        ("Audited Data Source", source_label),
        ("Audit Opinion", summary["opinion"]),
        ("SHA-256 Integrity Seal", summary["report_seal"])
    ]
    for i, (k, v) in enumerate(meta_items):
        meta_tbl.rows[i].cells[0].text = k
        meta_tbl.rows[i].cells[1].text = str(v)

    doc.add_heading("2. Quantitative Forensic Summary & Benford Analysis", level=1)
    kpi_tbl = doc.add_table(rows=6, cols=2)
    kpi_tbl.style = "Table Grid"
    kpi_items = [
        ("Total Records Screened", str(summary["total_records"])),
        ("Total Monetary Volume", f"${summary['total_volume']:,.2f}"),
        ("Flagged / Review Exceptions", f"{summary['flagged_count']} ({summary['flag_rate']}%)"),
        ("Critical & High Risk Cases", str(summary["critical_high_count"])),
        ("Total Flagged Exposure", f"${summary['flagged_volume']:,.2f}"),
        ("Benford's Law Conformity (Nigrini MAD)", f"{summary['benford_mad']} — {summary['benford_rating']}")
    ]
    for i, (k, v) in enumerate(kpi_items):
        kpi_tbl.rows[i].cells[0].text = k
        kpi_tbl.rows[i].cells[1].text = str(v)

    doc.add_heading("3. Key Audit Findings Matrix", level=1)
    f_tbl = doc.add_table(rows=1, cols=4)
    f_tbl.style = "Table Grid"
    for idx, h in enumerate(["Finding ID", "Severity", "Condition Observed", "Criteria / Impact"]):
        f_tbl.rows[0].cells[idx].text = h
    for _, frow in findings_df.iterrows():
        cells = f_tbl.add_row().cells
        cells[0].text = str(frow["Finding_ID"])
        cells[1].text = str(frow["Severity"])
        cells[2].text = str(frow["Condition"])
        cells[3].text = f"{frow['Criteria']} | {frow['Impact']}"

    doc.add_heading("4. Flagged Transactions & Exceptions Schedule", level=1)
    flagged_sub = audited_df[audited_df["Audit_Status"].isin(["FLAGGED", "REVIEW"])].sort_values("Audit_Risk_Score", ascending=False).head(40)
    if flagged_sub.empty:
        doc.add_paragraph("No flagged exceptions identified in the audited dataset.")
    else:
        ex_tbl = doc.add_table(rows=1, cols=6)
        ex_tbl.style = "Table Grid"
        for idx, h in enumerate(["Entry ID", "Date", "Vendor / Record", "Amount ($)", "Risk Score", "Audit Exception Reason"]):
            ex_tbl.rows[0].cells[idx].text = h
        for _, row in flagged_sub.iterrows():
            cells = ex_tbl.add_row().cells
            cells[0].text = str(row["Entry_ID"])
            cells[1].text = str(row["Date"])[:10]
            cells[2].text = str(row["Vendor"])
            cells[3].text = f"${row['Amount']:,.2f}"
            cells[4].text = f"{row['Audit_Risk_Score']}/100 ({row['Severity']})"
            cells[5].text = str(row["Findings_Detail"])

    doc.add_heading("5. Sector-Specific Management Recommendations", level=1)
    for i, rec in enumerate(summary["recommendations"], start=1):
        doc.add_paragraph(f"{i}. {rec}")

    buf = io.BytesIO()
    doc.save(buf)
    return buf.getvalue()

def export_audit_excel(entity_name, auditor_name, source_label, summary, findings_df, audited_df):
    buf = io.BytesIO()
    exec_df = pd.DataFrame([
        {"Audit Field": "Audited Entity", "Value": entity_name},
        {"Audit Field": "Sector Profile", "Value": summary["sector_label"]},
        {"Audit Field": "International Standards", "Value": summary["standards"]},
        {"Audit Field": "Lead Auditor", "Value": auditor_name},
        {"Audit Field": "Data Source", "Value": source_label},
        {"Audit Field": "Audit Timestamp", "Value": summary["timestamp"]},
        {"Audit Field": "Independent Opinion", "Value": summary["opinion"]},
        {"Audit Field": "Total Records Screened", "Value": summary["total_records"]},
        {"Audit Field": "Total Monetary Volume ($)", "Value": round(summary["total_volume"], 2)},
        {"Audit Field": "Flagged Exceptions", "Value": summary["flagged_count"]},
        {"Audit Field": "Flag Rate (%)", "Value": summary["flag_rate"]},
        {"Audit Field": "Flagged Exposure ($)", "Value": round(summary["flagged_volume"], 2)},
        {"Audit Field": "Benford MAD Conformity", "Value": f"{summary['benford_mad']} ({summary['benford_rating']})"},
        {"Audit Field": "SHA-256 Integrity Seal", "Value": summary["report_seal"]},
    ])
    recs_df = pd.DataFrame([
        {"Priority": f"REC-{i:02d}", "Recommendation": rec}
        for i, rec in enumerate(summary["recommendations"], start=1)
    ])
    flagged_sub = audited_df[audited_df["Audit_Status"].isin(["FLAGGED", "REVIEW"])].copy()
    export_cols = [c for c in ["Entry_ID", "Date", "Vendor", "Amount", "Preparer", "Approver", "Hour", "Audit_Risk_Score", "Severity", "Audit_Status", "Findings_Detail"] if c in audited_df.columns]

    with pd.ExcelWriter(buf, engine="openpyxl") as writer:
        exec_df.to_excel(writer, sheet_name="Executive_Summary", index=False)
        findings_df.to_excel(writer, sheet_name="Audit_Findings", index=False)
        flagged_sub[export_cols].to_excel(writer, sheet_name="Flagged_Exceptions", index=False)
        audited_df[export_cols].to_excel(writer, sheet_name="Full_Screened_Data", index=False)
        recs_df.to_excel(writer, sheet_name="Recommendations", index=False)
    return buf.getvalue()

def export_audit_json(entity_name, auditor_name, source_label, summary, findings_df, audited_df):
    export_cols = [c for c in ["Entry_ID", "Date", "Vendor", "Amount", "Preparer", "Approver", "Hour", "Audit_Risk_Score", "Severity", "Audit_Status", "Findings_Detail"] if c in audited_df.columns]
    payload = {
        "report_metadata": {
            "system": "LedgerGuard v4.0",
            "entity_name": entity_name,
            "auditor_name": auditor_name,
            "source": source_label,
            **summary
        },
        "audit_findings": findings_df.to_dict(orient="records"),
        "screened_transactions": audited_df[export_cols].to_dict(orient="records"),
        "sha256_audit_chain": st.session_state.get("audit_chain", [])
    }
    return json.dumps(payload, indent=2, ensure_ascii=False, default=str).encode("utf-8")

def export_audit_html(entity_name, auditor_name, source_label, summary, findings_df, audited_df):
    flagged_sub = audited_df[audited_df["Audit_Status"].isin(["FLAGGED", "REVIEW"])].sort_values("Audit_Risk_Score", ascending=False)
    export_cols = [c for c in ["Entry_ID", "Date", "Vendor", "Amount", "Audit_Risk_Score", "Severity", "Findings_Detail"] if c in audited_df.columns]
    findings_html = findings_df.to_html(index=False, border=0, classes="tbl")
    flagged_html = flagged_sub[export_cols].to_html(index=False, border=0, classes="tbl") if not flagged_sub.empty else "<p>No flagged exceptions detected.</p>"
    recs_html = "".join(f"<li>{html.escape(r)}</li>" for r in summary["recommendations"])

    doc_html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>LedgerGuard Audit Report - {html.escape(entity_name)}</title>
<style>
  body {{ font-family: Arial, sans-serif; background: #0b1120; color: #e2e8f0; margin: 30px; line-height: 1.5; }}
  .header {{ background: #0f172a; border: 1px solid #00f5d4; padding: 20px; border-radius: 10px; text-align: center; }}
  h1 {{ color: #00f5d4; margin: 0 0 8px 0; }}
  h2 {{ color: #38bdf8; border-bottom: 1px solid #334155; padding-bottom: 6px; margin-top: 26px; }}
  .grid {{ display: grid; grid-template-columns: repeat(3, 1fr); gap: 12px; margin: 16px 0; }}
  .card {{ background: #1e293b; padding: 14px; border-radius: 8px; border-left: 4px solid #00f5d4; }}
  .tbl {{ width: 100%; border-collapse: collapse; margin-top: 10px; font-size: 13px; }}
  .tbl th {{ background: #1e293b; color: #00f5d4; text-align: left; padding: 8px; border: 1px solid #334155; }}
  .tbl td {{ padding: 8px; border: 1px solid #334155; }}
  .seal {{ font-family: monospace; color: #00f5d4; }}
</style>
</head>
<body>
  <div class="header">
    <h1>LEDGERGUARD v4.0 — INTERNATIONAL FORENSIC AUDIT REPORT</h1>
    <div>{html.escape(summary["standards"])}</div>
    <p><strong>Entity:</strong> {html.escape(entity_name)} | <strong>Auditor:</strong> {html.escape(auditor_name)} | <strong>Date:</strong> {html.escape(summary["timestamp"])}</p>
    <p><strong>Opinion:</strong> {html.escape(summary["opinion"])} | <strong>SHA-256 Seal:</strong> <span class="seal">{html.escape(summary["report_seal"])}</span></p>
  </div>
  <div class="grid">
    <div class="card"><strong>Total Records</strong><br>{summary["total_records"]}</div>
    <div class="card"><strong>Total Volume</strong><br>${summary["total_volume"]:,.2f}</div>
    <div class="card"><strong>Flagged Exposure</strong><br>${summary["flagged_volume"]:,.2f} ({summary["flag_rate"]}%)</div>
  </div>
  <h2>1. Key Audit Findings</h2>
  {findings_html}
  <h2>2. Flagged Exceptions Register</h2>
  {flagged_html}
  <h2>3. Sector Recommendations</h2>
  <ol>{recs_html}</ol>
</body>
</html>"""
    return doc_html.encode("utf-8")

def export_audit_zip(entity_name, auditor_name, source_label, summary, findings_df, audited_df, safe_slug, date_stamp):
    buf = io.BytesIO()
    prefix = f"Audit_{summary['sector_code']}_{safe_slug}_{date_stamp}"
    export_cols = [c for c in ["Entry_ID", "Date", "Vendor", "Amount", "Preparer", "Approver", "Hour", "Audit_Risk_Score", "Severity", "Audit_Status", "Findings_Detail"] if c in audited_df.columns]

    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        if HAS_FPDF:
            zf.writestr(f"{prefix}.pdf", export_audit_pdf(entity_name, auditor_name, source_label, summary, findings_df, audited_df))
        if HAS_DOCX:
            zf.writestr(f"{prefix}.docx", export_audit_docx(entity_name, auditor_name, source_label, summary, findings_df, audited_df))
        if HAS_OPENPYXL:
            zf.writestr(f"{prefix}.xlsx", export_audit_excel(entity_name, auditor_name, source_label, summary, findings_df, audited_df))
        zf.writestr(f"{prefix}_Screened_Data.csv", audited_df[export_cols].to_csv(index=False).encode("utf-8-sig"))
        zf.writestr(f"{prefix}_Findings.csv", findings_df.to_csv(index=False).encode("utf-8-sig"))
        zf.writestr(f"{prefix}.json", export_audit_json(entity_name, auditor_name, source_label, summary, findings_df, audited_df))
        zf.writestr(f"{prefix}.html", export_audit_html(entity_name, auditor_name, source_label, summary, findings_df, audited_df))
        chain_df = pd.DataFrame(st.session_state.get("audit_chain", []))
        if not chain_df.empty:
            zf.writestr(f"{prefix}_SHA256_Chain.csv", chain_df.to_csv(index=False).encode("utf-8-sig"))

    return buf.getvalue()

# ==============================================================================
# 3. Session State Initialization
# ==============================================================================
if "audit_chain" not in st.session_state:
    st.session_state.audit_chain = []
    append_audit_event("GENESIS", "LedgerGuard v4.0 Cyber-Forensic Engine Initialized")

if "transactions" not in st.session_state:
    st.session_state.transactions = [
        {"Entry_ID": "JE-101", "Date": "2026-10-01", "Vendor": "Vendor A", "Debit_Account": "Rent Expense", "Credit_Account": "Cash", "Amount": 1200.0, "Preparer": "Ali", "Approver": "Sara", "Hour": 10, "Is_Manual": False},
        {"Entry_ID": "JE-102", "Date": "2026-10-02", "Vendor": "Client X", "Debit_Account": "Cash", "Credit_Account": "Sales Revenue", "Amount": 4500.0, "Preparer": "Ali", "Approver": "Sara", "Hour": 11, "Is_Manual": False},
        {"Entry_ID": "JE-103", "Date": "2026-10-03", "Vendor": "Vendor B", "Debit_Account": "Supplies Expense", "Credit_Account": "Accounts Payable", "Amount": 980.0, "Preparer": "Omar", "Approver": "Omar", "Hour": 14, "Is_Manual": False},
        {"Entry_ID": "JE-103", "Date": "2026-10-03", "Vendor": "Vendor B", "Debit_Account": "Supplies Expense", "Credit_Account": "Accounts Payable", "Amount": 980.0, "Preparer": "Omar", "Approver": "Omar", "Hour": 14, "Is_Manual": False},
        {"Entry_ID": "JE-104", "Date": "2026-10-04", "Vendor": "Vendor C", "Debit_Account": "Supplies Expense", "Credit_Account": "Cash", "Amount": 2000.0, "Preparer": "Omar", "Approver": "Omar", "Hour": 22, "Is_Manual": True},
        {"Entry_ID": "JE-105", "Date": "2026-10-05", "Vendor": "Client Y", "Debit_Account": "Accounts Receivable", "Credit_Account": "Sales Revenue", "Amount": 7300.0, "Preparer": "Ali", "Approver": "Sara", "Hour": 13, "Is_Manual": False},
        {"Entry_ID": "JE-106", "Date": "2026-10-06", "Vendor": "Vendor D", "Debit_Account": "COGS", "Credit_Account": "Cash", "Amount": 3100.0, "Preparer": "Ali", "Approver": "Sara", "Hour": 9, "Is_Manual": False},
        {"Entry_ID": "JE-107", "Date": "2026-10-07", "Vendor": "Vendor E", "Debit_Account": "Equipment", "Credit_Account": "Cash", "Amount": 18500.0, "Preparer": "Ali", "Approver": "Sara", "Hour": 15, "Is_Manual": False},
        {"Entry_ID": "JE-108", "Date": "2026-10-09", "Vendor": "Vendor F", "Debit_Account": "Salaries Expense", "Credit_Account": "Cash", "Amount": 3400.0, "Preparer": "Ali", "Approver": "Sara", "Hour": 12, "Is_Manual": False},
        {"Entry_ID": "JE-109", "Date": "2026-10-10", "Vendor": "Vendor S", "Debit_Account": "Supplies Expense", "Credit_Account": "Cash", "Amount": 650.0, "Preparer": "Omar", "Approver": "Omar", "Hour": 16, "Is_Manual": False},
        {"Entry_ID": "JE-110", "Date": "2026-10-10", "Vendor": "Vendor S", "Debit_Account": "Supplies Expense", "Credit_Account": "Cash", "Amount": 700.0, "Preparer": "Omar", "Approver": "Omar", "Hour": 16, "Is_Manual": False},
    ]

# ==============================================================================
# Sidebar: Red-Team Attack Simulator, CSV Import, Live Entry, Reversal
# ==============================================================================
st.sidebar.title("Command Console")

st.sidebar.markdown("### Red-Team Fraud Simulator")
sim_c1, sim_c2 = st.sidebar.columns(2)
if sim_c1.button("Simulate Split Attack"):
    n = len(st.session_state.transactions)
    st.session_state.transactions.extend([
        {"Entry_ID": f"ATK-{n+1}", "Date": "2026-10-12", "Vendor": "Shadow Corp", "Debit_Account": "Supplies Expense", "Credit_Account": "Cash", "Amount": 950.0, "Preparer": "HackerX", "Approver": "HackerX", "Hour": 23, "Is_Manual": True},
        {"Entry_ID": f"ATK-{n+2}", "Date": "2026-10-12", "Vendor": "Shadow Corp", "Debit_Account": "Supplies Expense", "Credit_Account": "Cash", "Amount": 990.0, "Preparer": "HackerX", "Approver": "HackerX", "Hour": 23, "Is_Manual": True},
    ])
    append_audit_event("SIMULATION", "Split-transaction attack injected (Shadow Corp)")
    st.sidebar.error("Split attack injected!")

if sim_c2.button("Simulate Midnight Fraud"):
    n = len(st.session_state.transactions)
    st.session_state.transactions.append(
        {"Entry_ID": f"ATK-{n+1}", "Date": "2026-10-17", "Vendor": "Shell LLC", "Debit_Account": "Equipment", "Credit_Account": "Cash", "Amount": 25000.0, "Preparer": "Insider", "Approver": "Insider", "Hour": 2, "Is_Manual": True}
    )
    append_audit_event("SIMULATION", "Midnight self-approved $25k fraud injected")
    st.sidebar.error("Midnight fraud injected!")

st.sidebar.markdown("---")

st.sidebar.markdown("### 1. Import External CSV")
uploaded_file = st.sidebar.file_uploader("Upload Journal Entries (CSV)", type=["csv"])
if uploaded_file is not None:
    try:
        df_up = pd.read_csv(uploaded_file)
        required_cols = {"Entry_ID", "Date", "Vendor", "Debit_Account", "Credit_Account", "Amount", "Preparer", "Approver", "Hour", "Is_Manual"}
        if required_cols.issubset(set(df_up.columns)):
            st.session_state.transactions = df_up.to_dict(orient="records")
            append_audit_event("IMPORT", f"Loaded {len(df_up)} records from {uploaded_file.name}")
            st.sidebar.success(f"Loaded {len(df_up)} records!")
        else:
            st.sidebar.error("CSV missing required columns.")
    except Exception as e:
        st.sidebar.error(f"Error: {e}")

st.sidebar.markdown("---")

st.sidebar.markdown("### 2. Inject New Transaction")
with st.sidebar.form("new_entry_form", clear_on_submit=True):
    entry_id = st.text_input("Entry ID", value=f"JE-{111 + len(st.session_state.transactions)}")
    entry_date = st.date_input("Date")
    vendor = st.text_input("Vendor / Client", value="Vendor Z")
    debit_acc = st.selectbox("Debit Account", list(chart_of_accounts.keys()), index=8)
    credit_acc = st.selectbox("Credit Account", list(chart_of_accounts.keys()), index=0)
    amount = st.number_input("Amount ($)", min_value=1.0, value=2000.0, step=100.0)
    preparer = st.text_input("Preparer", value="Omar")
    approver = st.text_input("Approver", value="Omar")
    hour = st.slider("Posting Hour (0-23)", 0, 23, 21)
    is_manual = st.checkbox("Manual Adjustment Entry", value=True)
    if st.form_submit_button("Post & Screen Transaction"):
        new_tx = {
            "Entry_ID": entry_id.strip(),
            "Date": str(entry_date),
            "Vendor": vendor.strip(),
            "Debit_Account": debit_acc,
            "Credit_Account": credit_acc,
            "Amount": float(amount),
            "Preparer": preparer.strip(),
            "Approver": approver.strip(),
            "Hour": int(hour),
            "Is_Manual": is_manual,
        }
        st.session_state.transactions.append(new_tx)
        append_audit_event("POSTED", f"{new_tx['Entry_ID']} | ${new_tx['Amount']:,.2f} | {new_tx['Preparer']}")
        st.sidebar.success(f"Entry {entry_id} posted!")

st.sidebar.markdown("---")

st.sidebar.markdown("### 3. Reversal-Only Engine")
existing_ids = list({tx["Entry_ID"] for tx in st.session_state.transactions if not str(tx["Entry_ID"]).startswith("REV-")})
rev_target = st.sidebar.selectbox("Select Entry to Reverse", existing_ids)
if st.sidebar.button("Execute Offsetting Reversal"):
    for tx in st.session_state.transactions:
        if tx["Entry_ID"] == rev_target:
            rev_entry = create_reversal_entry(tx)
            st.session_state.transactions.append(rev_entry)
            append_audit_event("REVERSAL", f"{rev_entry['Entry_ID']} reversed {rev_target}")
            st.sidebar.warning(f"Reversal {rev_entry['Entry_ID']} posted!")
            break

# ==============================================================================
# 4. Data Cleaning & Forensic Screening Pipeline
# ==============================================================================
df_raw = pd.DataFrame(st.session_state.transactions)
df_clean = df_raw.copy()

duplicate_ids = set(df_raw[df_raw.duplicated(subset=["Entry_ID"], keep=False)]["Entry_ID"])

df_clean.drop_duplicates(inplace=True)
df_clean.dropna(subset=["Entry_ID", "Amount"], inplace=True)
df_clean["Date"] = pd.to_datetime(df_clean["Date"])
df_clean["Vendor"] = df_clean["Vendor"].astype(str).str.strip()
df_clean["Day_Name"] = df_clean["Date"].dt.day_name()
df_clean["Leading_Digit"] = df_clean["Amount"].apply(
    lambda x: int(re.search(r"[1-9]", f"{abs(float(x)):.2f}").group(0)) if re.search(r"[1-9]", f"{abs(float(x)):.2f}") else 1
)

vendor_day_stats = df_clean.groupby(["Vendor", "Date"]).agg(
    Tx_Count=("Amount", "count"),
    Day_Total=("Amount", "sum")
).reset_index()

split_pairs = set(
    zip(
        vendor_day_stats[(vendor_day_stats["Tx_Count"] > 1) & (vendor_day_stats["Day_Total"] > APPROVAL_LIMITS[0])]["Vendor"],
        vendor_day_stats[(vendor_day_stats["Tx_Count"] > 1) & (vendor_day_stats["Day_Total"] > APPROVAL_LIMITS[0])]["Date"]
    )
)

mean_amt = df_clean["Amount"].mean()
std_amt = df_clean["Amount"].std(ddof=1)
outlier_threshold = mean_amt + (1.5 * std_amt) if pd.notna(std_amt) else mean_amt

statuses, reasons_list, risk_scores = [], [], []
for _, row in df_clean.iterrows():
    is_valid, valid_msg = validate_double_entry(row["Debit_Account"], row["Credit_Account"], row["Amount"])
    ctrl_status, ctrl_msg = check_internal_control(row["Preparer"], row["Approver"], row["Amount"])

    entry_reasons = []
    score = 0

    if not is_valid:
        entry_reasons.append(valid_msg)
        score += 50
    if ctrl_status == "FLAGGED":
        entry_reasons.append(ctrl_msg)
        score += 35
    elif ctrl_status == "REVIEW":
        entry_reasons.append(ctrl_msg)
        score += 15
    if row["Entry_ID"] in duplicate_ids:
        entry_reasons.append("Duplicate transaction ID")
        score += 30
    if (row["Vendor"], row["Date"]) in split_pairs:
        entry_reasons.append("Split transaction (Structuring)")
        score += 35
    if row["Day_Name"] in ("Friday", "Saturday"):
        entry_reasons.append(f"Weekend posting ({row['Day_Name']})")
        score += 15
    if row["Hour"] < 8 or row["Hour"] > 18:
        entry_reasons.append("Off-hours posting")
        score += 20
    if row["Is_Manual"] and row["Amount"] % 1000 == 0:
        entry_reasons.append("Round-dollar manual entry")
        score += 15
    if row["Amount"] > outlier_threshold:
        entry_reasons.append(f"Amount outlier (>${outlier_threshold:,.0f})")
        score += 25

    risk_scores.append(min(score, 100))
    statuses.append("FLAGGED" if entry_reasons else "CLEAN")
    reasons_list.append(" | ".join(entry_reasons) if entry_reasons else "Clean")

df_clean["Risk_Score"] = risk_scores
df_clean["Risk_Status"] = statuses
df_clean["Audit_Alert_Reason"] = reasons_list
df_clean["Amount_Tier"] = pd.cut(df_clean["Amount"], bins=[0, 1000, 5000, 1000000], labels=["Low (<=1k)", "Medium (1k-5k)", "High (>5k)"])

max_date = df_clean["Date"].max()
df_clean["Age_Days"] = (max_date - df_clean["Date"]).dt.days
df_clean["Aging_Bucket"] = pd.cut(df_clean["Age_Days"], bins=[-1, 30, 60, 10000], labels=["0-30 Days", "31-60 Days", ">60 Days"])
flagged_df = df_clean[df_clean["Risk_Status"] == "FLAGGED"].copy()

# ==============================================================================
# 5. Trial Balance & KPIs
# ==============================================================================
debit_summary = df_clean.groupby("Debit_Account")["Amount"].sum().reset_index()
debit_summary.columns = ["Account", "Debit"]
credit_summary = df_clean.groupby("Credit_Account")["Amount"].sum().reset_index()
credit_summary.columns = ["Account", "Credit"]
trial_balance = pd.merge(debit_summary, credit_summary, on="Account", how="outer").fillna(0)
trial_balance["Type"] = trial_balance["Account"].map(chart_of_accounts)

total_debit = trial_balance["Debit"].sum()
total_credit = trial_balance["Credit"].sum()
total_revenue = trial_balance[trial_balance["Type"] == "Revenue"]["Credit"].sum()
total_cogs = trial_balance[trial_balance["Type"] == "COGS"]["Debit"].sum()
total_expenses = trial_balance[trial_balance["Type"] == "Expense"]["Debit"].sum()
net_income = total_revenue - total_cogs - total_expenses
total_ar = trial_balance[trial_balance["Account"] == "Accounts Receivable"]["Debit"].sum()

flagged_count = (df_clean["Risk_Status"] == "FLAGGED").sum()
flagged_ratio = (flagged_count / len(df_clean)) * 100 if len(df_clean) > 0 else 0

# ==============================================================================
# 6. War Room Header & Threat Gauge
# ==============================================================================
st.title("LedgerGuard v4.0 // Cyber-Forensic War Room")
st.caption("SHA-256 Hash-Chained Audit Ledger | Real-Time Red-Team Simulation | Benford & Pareto Analytics")

top_left, top_right = st.columns([2, 1])
with top_left:
    k1, k2, k3, k4 = st.columns(4)
    k1.metric("Total Debits", f"${total_debit:,.0f}")
    k2.metric("Total Credits", f"${total_credit:,.0f}")
    k3.metric("Net Income", f"${net_income:,.0f}")
    k4.metric("Flagged Alerts", f"{flagged_count} / {len(df_clean)}")

    if round(total_debit, 2) == round(total_credit, 2):
        st.success("INTEGRITY VERIFIED: Double-entry Trial Balance is in equilibrium.")
    else:
        st.error("CRITICAL BREACH: Trial Balance Imbalance Detected!")

with top_right:
    fig_gauge = go.Figure(
        go.Indicator(
            mode="gauge+number",
            value=round(flagged_ratio, 1),
            title={"text": "Threat Index (%)"},
            gauge={
                "axis": {"range": [0, 100]},
                "bar": {"color": "#00f5d4"},
                "steps": [
                    {"range": [0, 25], "color": "#065f46"},
                    {"range": [25, 50], "color": "#92400e"},
                    {"range": [50, 100], "color": "#7f1d1d"},
                ],
            },
        )
    )
    fig_gauge.update_layout(height=180, margin=dict(l=10, r=10, t=30, b=10), template="plotly_dark", paper_bgcolor="rgba(0,0,0,0)")
    st.plotly_chart(fig_gauge, use_container_width=True)

# ==============================================================================
# 7. War Room Tabs (Original 5 Tabs + Isolated Tab 6)
# ==============================================================================
tab1, tab2, tab3, tab4, tab5, tab6 = st.tabs([
    "Forensic Intel",
    "Fraud Heatmap & Pareto",
    "Screened Ledger & Exports",
    "Trial Balance & Multi-Period",
    "SHA-256 Audit Chain",
    "Intl. Document Audit & Reports"
])

# ------------------------------------------------------------------------------
# Tab 1: Forensic Intel
# ------------------------------------------------------------------------------
with tab1:
    c1, c2 = st.columns(2)
    with c1:
        st.markdown("### Benford's Law: Actual vs. Expected (%)")
        actual_pct = df_clean["Leading_Digit"].value_counts(normalize=True).mul(100).to_dict()
        digits = list(range(1, 10))
        benford_df = pd.DataFrame({
            "Digit": digits,
            "Actual_%": [round(actual_pct.get(d, 0), 2) for d in digits],
            "Expected_%": [BENFORD_EXPECTED[d] for d in digits]
        })
        fig_b = go.Figure()
        fig_b.add_bar(x=benford_df["Digit"], y=benford_df["Actual_%"], name="Actual %", marker_color="#00f5d4")
        fig_b.add_scatter(x=benford_df["Digit"], y=benford_df["Expected_%"], mode="lines+markers", name="Expected %", line=dict(color="#f72585"))
        fig_b.update_layout(template="plotly_dark", paper_bgcolor="rgba(0,0,0,0)")
        st.plotly_chart(fig_b, use_container_width=True)

    with c2:
        st.markdown("### Outlier & Risk Severity Radar")
        plot_df = df_clean.copy()
        plot_df["Bubble_Size"] = plot_df["Risk_Score"].clip(lower=10)
        fig_out = px.scatter(
            plot_df,
            x="Date",
            y="Amount",
            color="Risk_Status",
            size="Bubble_Size",
            hover_data=["Entry_ID", "Vendor", "Risk_Score", "Audit_Alert_Reason"],
            color_discrete_map={"FLAGGED": "#f72585", "CLEAN": "#00f5d4"},
            size_max=24
        )
        fig_out.add_hline(
            y=outlier_threshold,
            line_dash="dash",
            line_color="#f59e0b",
            annotation_text=f"Outlier Threshold (${outlier_threshold:,.0f})",
            annotation_position="top left"
        )
        fig_out.update_layout(template="plotly_dark", paper_bgcolor="rgba(0,0,0,0)")
        st.plotly_chart(fig_out, use_container_width=True)

    s1, s2, s3, s4 = st.columns(4)
    s1.metric("Mean Transaction", f"${mean_amt:,.2f}")
    s2.metric("Std Deviation", f"${(std_amt if pd.notna(std_amt) else 0):,.2f}")
    s3.metric("Outlier Threshold", f"${outlier_threshold:,.2f}")
    s4.metric("Flagged Exposure", f"${flagged_df['Amount'].sum():,.2f}")

# ------------------------------------------------------------------------------
# Tab 2: Fraud Heatmap & Pareto
# ------------------------------------------------------------------------------
with tab2:
    h_col1, h_col2 = st.columns(2)

    with h_col1:
        st.markdown("### Risk Heatmap (Day vs. Amount Tier)")
        heatmap_data = pd.pivot_table(
            df_clean,
            values="Risk_Score",
            index="Day_Name",
            columns="Amount_Tier",
            aggfunc="mean",
            fill_value=0,
            observed=False
        )
        day_order = ["Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday"]
        ordered_days = [d for d in day_order if d in heatmap_data.index]
        heatmap_data = heatmap_data.reindex(ordered_days)
        heatmap_data.columns = heatmap_data.columns.astype(str)

        if not heatmap_data.empty:
            fig_heat = px.imshow(
                heatmap_data,
                text_auto=".0f",
                color_continuous_scale=["#065f46", "#f59e0b", "#f72585"],
                aspect="auto",
                labels={"x": "Amount Tier", "y": "Day of Week", "color": "Avg Risk"}
            )
            fig_heat.update_layout(template="plotly_dark", paper_bgcolor="rgba(0,0,0,0)")
            st.plotly_chart(fig_heat, use_container_width=True)
        else:
            st.info("No data available for heatmap.")

    with h_col2:
        st.markdown("### Pareto Analysis: Flagged Vendor Exposure")
        if not flagged_df.empty and flagged_df["Amount"].sum() > 0:
            pareto = (
                flagged_df.groupby("Vendor", as_index=False)["Amount"]
                .sum()
                .sort_values("Amount", ascending=False)
                .reset_index(drop=True)
            )
            pareto["Cum_%"] = (pareto["Amount"].cumsum() / pareto["Amount"].sum()) * 100

            fig_p = go.Figure()
            fig_p.add_bar(
                x=pareto["Vendor"],
                y=pareto["Amount"],
                name="Flagged Amount ($)",
                marker_color="#f72585"
            )
            fig_p.add_scatter(
                x=pareto["Vendor"],
                y=pareto["Cum_%"],
                name="Cumulative %",
                yaxis="y2",
                mode="lines+markers",
                line=dict(color="#00f5d4", width=2)
            )
            fig_p.add_shape(
                type="line",
                x0=-0.5,
                x1=len(pareto) - 0.5,
                y0=80,
                y1=80,
                xref="x",
                yref="y2",
                line=dict(color="#f59e0b", dash="dash", width=1.5)
            )
            fig_p.update_layout(
                template="plotly_dark",
                paper_bgcolor="rgba(0,0,0,0)",
                yaxis=dict(title="Flagged Amount ($)"),
                yaxis2=dict(title="Cumulative %", overlaying="y", side="right", range=[0, 105]),
                legend=dict(orientation="h", yanchor="bottom", y=1.02, xanchor="right", x=1)
            )
            st.plotly_chart(fig_p, use_container_width=True)
        else:
            st.success("No flagged vendors detected for Pareto analysis.")

    st.markdown("### Alert Trigger Breakdown")
    if not flagged_df.empty:
        reason_series = flagged_df["Audit_Alert_Reason"].str.split(r"\s*\|\s*").explode().value_counts()
        reason_df = pd.DataFrame({"Reason": reason_series.index, "Count": reason_series.values})
        fig_r = px.bar(
            reason_df.sort_values("Count", ascending=True),
            x="Count",
            y="Reason",
            orientation="h",
            color="Count",
            color_continuous_scale=["#00f5d4", "#f72585"]
        )
        fig_r.update_layout(template="plotly_dark", paper_bgcolor="rgba(0,0,0,0)", showlegend=False)
        st.plotly_chart(fig_r, use_container_width=True)
    else:
        st.info("All entries are currently clean.")

# ------------------------------------------------------------------------------
# Tab 3: Screened Ledger & Exports
# ------------------------------------------------------------------------------
with tab3:
    st.markdown("### Screened Audit Ledger")
    f1, f2, f3 = st.columns(3)
    with f1:
        status_filter = st.selectbox("Filter by Risk Status", ["ALL", "FLAGGED", "CLEAN"])
    with f2:
        vendor_options = ["ALL"] + sorted(df_clean["Vendor"].unique().tolist())
        vendor_filter = st.selectbox("Filter by Vendor", vendor_options)
    with f3:
        min_risk = st.slider("Minimum Risk Score", 0, 100, 0)

    filtered_df = df_clean.copy()
    if status_filter != "ALL":
        filtered_df = filtered_df[filtered_df["Risk_Status"] == status_filter]
    if vendor_filter != "ALL":
        filtered_df = filtered_df[filtered_df["Vendor"] == vendor_filter]
    if min_risk > 0:
        filtered_df = filtered_df[filtered_df["Risk_Score"] >= min_risk]

    cols_to_show = [
        "Entry_ID", "Date", "Vendor", "Debit_Account", "Credit_Account",
        "Amount", "Preparer", "Approver", "Hour", "Is_Manual",
        "Risk_Score", "Risk_Status", "Audit_Alert_Reason", "Aging_Bucket"
    ]
    display_df = filtered_df[cols_to_show].copy()
    display_df["Date"] = display_df["Date"].dt.strftime("%Y-%m-%d")

    st.caption(f"Showing {len(display_df)} of {len(df_clean)} deduplicated transactions.")
    st.dataframe(display_df, use_container_width=True, hide_index=True)

    e1, e2 = st.columns(2)
    with e1:
        full_csv = display_df.to_csv(index=False).encode("utf-8-sig")
        st.download_button(
            label="Export Screened Ledger (CSV)",
            data=full_csv,
            file_name="ledgerguard_screened_ledger.csv",
            mime="text/csv",
            use_container_width=True
        )
    with e2:
        flagged_export = flagged_df[cols_to_show].copy()
        if not flagged_export.empty:
            flagged_export["Date"] = flagged_export["Date"].dt.strftime("%Y-%m-%d")
        flagged_csv = flagged_export.to_csv(index=False).encode("utf-8-sig")
        st.download_button(
            label="Export Flagged Alerts Report (CSV)",
            data=flagged_csv,
            file_name="ledgerguard_flagged_alerts.csv",
            mime="text/csv",
            disabled=flagged_export.empty,
            use_container_width=True
        )

# ------------------------------------------------------------------------------
# Tab 4: Trial Balance & Multi-Period
# ------------------------------------------------------------------------------
with tab4:
    st.markdown("### Double-Entry Trial Balance")
    tb_display = trial_balance.copy()
    tb_display["Net_Balance"] = tb_display["Debit"] - tb_display["Credit"]
    st.dataframe(tb_display, use_container_width=True, hide_index=True)

    p1, p2, p3, p4, p5 = st.columns(5)
    gross_profit = total_revenue - total_cogs
    p1.metric("Revenue", f"${total_revenue:,.0f}")
    p2.metric("COGS", f"${total_cogs:,.0f}")
    p3.metric("Gross Profit", f"${gross_profit:,.0f}")
    p4.metric("Expenses", f"${total_expenses:,.0f}")
    p5.metric("Accounts Receivable", f"${total_ar:,.0f}")

    t_col1, t_col2 = st.columns(2)
    with t_col1:
        st.markdown("### Account Debits vs. Credits")
        fig_tb = go.Figure()
        fig_tb.add_bar(x=tb_display["Account"], y=tb_display["Debit"], name="Debit", marker_color="#00f5d4")
        fig_tb.add_bar(x=tb_display["Account"], y=tb_display["Credit"], name="Credit", marker_color="#f72585")
        fig_tb.update_layout(
            barmode="group",
            template="plotly_dark",
            paper_bgcolor="rgba(0,0,0,0)",
            xaxis_tickangle=-35
        )
        st.plotly_chart(fig_tb, use_container_width=True)

    with t_col2:
        st.markdown("### Transaction Trend by Date & Status")
        trend_df = df_clean.groupby(["Date", "Risk_Status"], as_index=False)["Amount"].sum().sort_values("Date")
        fig_trend = px.bar(
            trend_df,
            x="Date",
            y="Amount",
            color="Risk_Status",
            barmode="stack",
            color_discrete_map={"FLAGGED": "#f72585", "CLEAN": "#00f5d4"}
        )
        fig_trend.update_layout(template="plotly_dark", paper_bgcolor="rgba(0,0,0,0)")
        st.plotly_chart(fig_trend, use_container_width=True)

    st.markdown("### Accounts Receivable Aging Schedule")
    ar_df = df_clean[df_clean["Debit_Account"] == "Accounts Receivable"]
    if not ar_df.empty:
        aging_df = ar_df.groupby("Aging_Bucket", as_index=False, observed=False)["Amount"].sum()
        aging_df["Aging_Bucket"] = aging_df["Aging_Bucket"].astype(str)
        fig_age = px.bar(
            aging_df,
            x="Aging_Bucket",
            y="Amount",
            color="Aging_Bucket",
            color_discrete_sequence=["#00f5d4", "#f59e0b", "#f72585"]
        )
        fig_age.update_layout(template="plotly_dark", paper_bgcolor="rgba(0,0,0,0)", showlegend=False)
        st.plotly_chart(fig_age, use_container_width=True)
    else:
        st.info("No Accounts Receivable entries recorded.")

# ------------------------------------------------------------------------------
# Tab 5: SHA-256 Audit Chain
# ------------------------------------------------------------------------------
with tab5:
    st.markdown("### Cryptographic SHA-256 Audit Chain")
    chain_list = st.session_state.audit_chain

    expected_prev = "GENESIS_00000000"
    chain_valid = True
    broken_block = None

    for block in chain_list:
        payload = f"{block['Action']}: {block['Details']}"
        recomputed = compute_hash(expected_prev, payload)
        if block["Prev_Hash"] != expected_prev or block["Hash"] != recomputed:
            chain_valid = False
            broken_block = block["Block"]
            break
        expected_prev = block["Hash"]

    c_m1, c_m2, c_m3 = st.columns(3)
    c_m1.metric("Total Chained Blocks", len(chain_list))
    c_m2.metric("Integrity Status", "VALID" if chain_valid else "TAMPERED")
    c_m3.metric("Latest Block Hash", chain_list[-1]["Hash"] if chain_list else "N/A")

    if st.button("Verify SHA-256 Chain Integrity"):
        if chain_valid:
            st.success(f"HASH CHAIN VERIFIED: All {len(chain_list)} blocks are intact and unmodified.")
        else:
            st.error(f"TAMPERING DETECTED at Block #{broken_block}!")

    if chain_list:
        chain_df = pd.DataFrame(chain_list)
        st.dataframe(chain_df, use_container_width=True, hide_index=True)

        chain_csv = chain_df.to_csv(index=False).encode("utf-8-sig")
        st.download_button(
            label="Export Audit Chain Log (CSV)",
            data=chain_csv,
            file_name="ledgerguard_sha256_audit_chain.csv",
            mime="text/csv"
        )

# ------------------------------------------------------------------------------
# Tab 6: Isolated International Document Audit & All-Format Export Studio
# ------------------------------------------------------------------------------
with tab6:
    st.markdown("### International Multi-Sector Document Audit & Reporting Studio")
    st.caption("Upload PDF, Word (.docx), or CSV records — or audit the active War Room ledger — under international compliance standards (ISA 700 / INTOSAI / Basel III / COSO) and export formatted reports.")

    cfg_c1, cfg_c2, cfg_c3 = st.columns([2, 1, 1])
    with cfg_c1:
        selected_sector = st.selectbox(
            "Select Sector / Entity Audit Profile (نوع الجهة المدققة)",
            list(SECTOR_PROFILES.keys())
        )
    with cfg_c2:
        entity_name = st.text_input("Audited Entity Name", value="Baghdad Financial Operations")
    with cfg_c3:
        auditor_name = st.text_input("Lead Auditor", value="LedgerGuard Forensic Unit")

    st.info(f"**Active International Standards:** {SECTOR_PROFILES[selected_sector]['standards']}")

    data_mode = st.radio(
        "Choose Data Source for Audit Report:",
        ["Upload External Document (PDF / Word .docx / CSV)", "Use Current War Room Analyzed Ledger"],
        horizontal=True
    )

    target_df = pd.DataFrame()
    source_desc = ""

    if data_mode == "Upload External Document (PDF / Word .docx / CSV)":
        ext_doc = st.file_uploader(
            "Upload Financial Document (PDF, Word DOCX, or CSV)",
            type=["pdf", "docx", "csv"],
            key="intl_audit_uploader"
        )
        if ext_doc is not None:
            parsed_df, parse_msg = parse_uploaded_document(ext_doc)
            if not parsed_df.empty:
                st.success(parse_msg)
                target_df = parsed_df
                source_desc = f"Uploaded File: {ext_doc.name}"
            else:
                st.error(parse_msg)
    else:
        target_df = df_clean[["Entry_ID", "Date", "Vendor", "Amount", "Preparer", "Approver", "Hour", "Is_Manual"]].copy()
        target_df["Date"] = target_df["Date"].dt.strftime("%Y-%m-%d")
        source_desc = f"Active War Room Ledger ({len(target_df)} screened transactions)"

    if not target_df.empty:
        audited_df, findings_df, audit_summary = run_international_audit(target_df, selected_sector)

        audit_run_key = f"{source_desc}|{selected_sector}|{audit_summary['report_seal']}"
        if st.session_state.get("last_intl_audit_key") != audit_run_key:
            append_audit_event(
                "INTL_AUDIT",
                f"{audit_summary['sector_code']} Audit | {source_desc} | Flagged: {audit_summary['flagged_count']}/{audit_summary['total_records']} | Seal: {audit_summary['report_seal'][:10]}"
            )
            st.session_state["last_intl_audit_key"] = audit_run_key

        if "UNQUALIFIED" in audit_summary["opinion"]:
            st.success(f"**Independent Audit Opinion:** {audit_summary['opinion']}")
        elif "QUALIFIED" in audit_summary["opinion"]:
            st.warning(f"**Independent Audit Opinion:** {audit_summary['opinion']}")
        else:
            st.error(f"**Independent Audit Opinion:** {audit_summary['opinion']}")

        ak1, ak2, ak3, ak4, ak5 = st.columns(5)
        ak1.metric("Records Audited", audit_summary["total_records"])
        ak2.metric("Total Volume", f"${audit_summary['total_volume']:,.0f}")
        ak3.metric("Exceptions Found", f"{audit_summary['flagged_count']} ({audit_summary['flag_rate']}%)")
        ak4.metric("Flagged Exposure", f"${audit_summary['flagged_volume']:,.0f}")
        ak5.metric("Benford MAD", f"{audit_summary['benford_mad']}")

        st.caption(f"Benford Conformity (Nigrini Standard): **{audit_summary['benford_rating']}** | SHA-256 Report Seal: `{audit_summary['report_seal']}`")

        st.markdown("#### Structured International Audit Findings")
        st.dataframe(findings_df, use_container_width=True, hide_index=True)

        with st.expander("Preview Extracted & Screened Records", expanded=False):
            preview_cols = [c for c in ["Entry_ID", "Date", "Vendor", "Amount", "Audit_Risk_Score", "Severity", "Audit_Status", "Findings_Detail"] if c in audited_df.columns]
            st.dataframe(audited_df[preview_cols], use_container_width=True, hide_index=True)

        st.markdown("---")
        st.markdown("#### Export Official International Audit Report (مركز التصدير الشامل)")
        ex_c1, ex_c2 = st.columns([1, 2])
        with ex_c1:
            export_format = st.selectbox(
                "Select Output Report Format (اختر نوع الملف المطلوب):",
                [
                    "Complete Audit Bundle - All Formats (.zip)",
                    "PDF Report (.pdf)",
                    "Word Document (.docx)",
                    "Excel Audit Workbook (.xlsx)",
                    "CSV Screened Data (.csv)",
                    "Interactive Web Report (.html)",
                    "Forensic Data Payload (.json)"
                ]
            )

        safe_slug = re.sub(r"[^A-Za-z0-9_-]+", "_", entity_name).strip("_") or "Entity"
        date_stamp = datetime.now().strftime("%Y%m%d_%H%M")
        base_name = f"Audit_Report_{audit_summary['sector_code']}_{safe_slug}_{date_stamp}"

        with ex_c2:
            st.markdown("<div style='height: 28px;'></div>", unsafe_allow_html=True)
            if export_format == "Complete Audit Bundle - All Formats (.zip)":
                zip_bytes = export_audit_zip(entity_name, auditor_name, source_desc, audit_summary, findings_df, audited_df, safe_slug, date_stamp)
                st.download_button(
                    label="📦 Download Complete Audit Package (ZIP: PDF + Word + Excel + CSV + HTML + JSON)",
                    data=zip_bytes,
                    file_name=f"{base_name}_ALL_FORMATS.zip",
                    mime="application/zip",
                    use_container_width=True
                )

            elif export_format == "PDF Report (.pdf)":
                if HAS_FPDF:
                    pdf_bytes = export_audit_pdf(entity_name, auditor_name, source_desc, audit_summary, findings_df, audited_df)
                    st.download_button(
                        label="📄 Download International Audit Report (PDF)",
                        data=pdf_bytes,
                        file_name=f"{base_name}.pdf",
                        mime="application/pdf",
                        use_container_width=True
                    )
                else:
                    st.error("Please add 'fpdf2' to requirements.txt to export PDF reports.")

            elif export_format == "Word Document (.docx)":
                if HAS_DOCX:
                    docx_bytes = export_audit_docx(entity_name, auditor_name, source_desc, audit_summary, findings_df, audited_df)
                    st.download_button(
                        label="📝 Download International Audit Report (Word .docx)",
                        data=docx_bytes,
                        file_name=f"{base_name}.docx",
                        mime="application/vnd.openxmlformats-officedocument.wordprocessingml.document",
                        use_container_width=True
                    )
                else:
                    st.error("Please add 'python-docx' to requirements.txt to export Word reports.")

            elif export_format == "Excel Audit Workbook (.xlsx)":
                if HAS_OPENPYXL:
                    xlsx_bytes = export_audit_excel(entity_name, auditor_name, source_desc, audit_summary, findings_df, audited_df)
                    st.download_button(
                        label="📊 Download Multi-Sheet Audit Workbook (Excel .xlsx)",
                        data=xlsx_bytes,
                        file_name=f"{base_name}.xlsx",
                        mime="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                        use_container_width=True
                    )
                else:
                    st.error("Please add 'openpyxl' to requirements.txt to export Excel workbooks.")

            elif export_format == "Interactive Web Report (.html)":
                html_bytes = export_audit_html(entity_name, auditor_name, source_desc, audit_summary, findings_df, audited_df)
                st.download_button(
                    label="🌐 Download Styled Web Report (HTML)",
                    data=html_bytes,
                    file_name=f"{base_name}.html",
                    mime="text/html",
                    use_container_width=True
                )

            elif export_format == "Forensic Data Payload (.json)":
                json_bytes = export_audit_json(entity_name, auditor_name, source_desc, audit_summary, findings_df, audited_df)
                st.download_button(
                    label="🧩 Download Forensic Audit Payload (JSON)",
                    data=json_bytes,
                    file_name=f"{base_name}.json",
                    mime="application/json",
                    use_container_width=True
                )

            else:
                export_cols = [c for c in ["Entry_ID", "Date", "Vendor", "Amount", "Preparer", "Approver", "Hour", "Audit_Risk_Score", "Severity", "Audit_Status", "Findings_Detail"] if c in audited_df.columns]
                csv_bytes = audited_df[export_cols].to_csv(index=False).encode("utf-8-sig")
                st.download_button(
                    label="📋 Download Screened Audit Dataset (CSV)",
                    data=csv_bytes,
                    file_name=f"{base_name}.csv",
                    mime="text/csv",
                    use_container_width=True
                )
