import base64
import hashlib
import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st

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

bg_img = get_base64("Ae037b7fb1c761521e51955f1c1d129a.jpg")
logo_img = get_base64("1797628808107.png")

st.markdown(
    f"""
    <style>
    .stApp {{
        background-image: linear-gradient(rgba(9, 13, 22, 0.72), rgba(9, 13, 22, 0.80)),
                          url("data:image/jpeg;base64,{bg_img}");
        background-size: cover;
        background-position: center;
        background-attachment: fixed;
        color: #e2e8f0;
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

# =
