import hashlib
import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st

# ==============================================================================
# Page Config & Cyber-Forensic War Room Theme
# ==============================================================================
st.set_page_config(
    page_title="LedgerGuard v4.0 | Cyber-Forensic War Room",
    layout="wide"
)

st.markdown(
    """
    <style>
    .stApp {
        background-color: #090d16;
        color: #e2e8f0;
    }
    div[data-testid="stMetricValue"] {
        color: #00f5d4;
        font-family: monospace;
    }
    h1, h2, h3 {
        color: #00f5d4;
    }
    </style>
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
df_clean["Leading_Digit"] = df_clean["Amount"].astype(str).str[0].astype(int)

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
        entry_reasons.append(valid_msg); score += 50
    if ctrl_status == "FLAGGED":
        entry_reasons.append(ctrl_msg); score += 35
    elif ctrl_status == "REVIEW":
        entry_reasons.append(ctrl_msg); score += 15
    if row["Entry_ID"] in duplicate_ids:
        entry_reasons.append("Duplicate transaction ID"); score += 30
    if (row["Vendor"], row["Date"]) in split_pairs:
        entry_reasons.append("Split transaction (Structuring)"); score += 35
    if row["Day_Name"] in ("Friday", "Saturday"):
        entry_reasons.append(f"Weekend posting ({row['Day_Name']})"); score += 15
    if row["Hour"] < 8 or row["Hour"] > 18:
        entry_reasons.append("Off-hours posting"); score += 20
    if row["Is_Manual"] and row["Amount"] % 1000 == 0:
        entry_reasons.append("Round-dollar manual entry"); score += 15
    if row["Amount"] > outlier_threshold:
        entry_reasons.append(f"Amount outlier (>${outlier_threshold:,.0f})"); score += 25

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

    if total_debit == total_credit:
        st.success("INTEGRITY VERIFIED: Double-entry Trial Balance is in equilibrium.")
    else:
        st.error("CRITICAL BREACH: Trial Balance Imbalance Detected!")

with top_right:
    fig_gauge = go.Figure(go.Indicator(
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
        }
    ))
    fig_gauge.update_layout(height=180, margin=dict(l=10, r=10, t=30, b=10), template="plotly_dark", paper_bgcolor="#090d16")
    st.plotly_chart(fig_gauge, use_container_width=True)

# ==============================================================================
# 7. War Room Tabs
# ==============================================================================
tab1, tab2, tab3, tab4, tab5 = st.tabs([
    "Forensic Intel",
    "Fraud Heatmap & Pareto",
    "Screened Ledger & Exports",
    "Trial Balance & Multi-Period",
    "SHA-256 Audit Chain"
])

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
        fig_b.update_layout(template="plotly_dark", paper_bgcolor="#090d16")
        st.plotly_chart(fig_b, use_container_width=True)

    with c2:
        st.markdown("### Outlier & Risk Severity Radar")
        fig_out = px.scatter(
            df_clean, x="Date", y="Amount", color="Risk_Status", size="Risk_Score",
            hover_data=["Entry_ID", "Vendor", "Risk_Score", "Audit_Alert_Reason"],
            color_discrete_map={"FLAGGED": "#f72585", "CLEAN": "#00f5d4"},
            template="plotly_dark"
        )
        fig_out.update_layout(paper_bgcolor="#090d16")
        st.plotly_chart(fig_out, use_container_width=True)

with tab2:
    h1, h2 = st.columns(2)
    with h1:
        st.markdown("### Anomaly Heatmap (Day vs. Posting Hour)")
        hm_data = df_clean.pivot_table(index="Day_Name", columns="Hour", values="Risk_Score", aggfunc="mean").fillna(0)
        fig_hm = px.imshow(hm_data, color_continuous_scale="Magma", template="plotly_dark")
        fig_hm.update_layout(paper_bgcolor="#090d16")
        st.plotly_chart(fig_hm, use_container_width=True)

    with h2:
        st.markdown("### Vendor Concentration (Shell Company Risk)")
        v_sum = df_clean.groupby("Vendor")["Amount"].sum().sort_values(ascending=False).reset_index()
        v_sum["Share_%"] = (v_sum["Amount"] / v_sum["Amount"].sum() * 100).round(2)
        fig_v = px.bar(v_sum, x="Vendor", y="Share_%", color="Share_%", color_continuous_scale="Turbo", template="plotly_dark")
        fig_v.update_layout(paper_bgcolor="#090d16")
        st.plotly_chart(fig_v, use_container_width=True)

with tab3:
    status_filter = st.selectbox("Filter Transactions", ["All", "FLAGGED", "CLEAN"])
        filtered_df = df_clean if status_filter == "All" else df_clean[df_clean["Risk_Status"] == status_filter]

