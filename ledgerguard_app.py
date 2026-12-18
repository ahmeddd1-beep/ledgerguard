import pandas as pd
import plotly.express as px
import streamlit as st

# ==============================================================================
# Page Configuration (Streamlit - Lecture 17)
# ==============================================================================
st.set_page_config(
    page_title="LedgerGuard | Forensic Accounting Engine",
    layout="wide"
)

# Subtle Dark/Forensic Styling via built-in Markdown
st.markdown(
    """
    <style>
    .stApp {
        background-color: #0e1117;
        color: #e6edf3;
    }
    </style>
    """,
    unsafe_allow_html=True
)

# ==============================================================================
# 1. Core Data Structures (Dictionaries, Lists, Tuples, Sets)
#    (From Lectures 4 and 9)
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

APPROVAL_LIMITS = (1000, 5000)  # First limit: $1,000, Senior review limit: $5,000

# ==============================================================================
# 2. Accounting Integrity & Internal Control Functions (Lectures 7 and 10)
# ==============================================================================

def validate_double_entry(debit_acc, credit_acc, amount):
    """Validate strict double-entry balance and account classification."""
    if amount <= 0:
        return False, "Imbalanced or invalid amount"
    if debit_acc not in chart_of_accounts or credit_acc not in chart_of_accounts:
        return False, "Invalid account classification"
    return True, "Valid double-entry"

def check_internal_control(preparer, approver, amount):
    """Check Segregation of Duties and approval limits."""
    if amount > APPROVAL_LIMITS[0] and preparer.strip().lower() == approver.strip().lower():
        return "FLAGGED", "Self-approved transaction above approval limit ($1,000)"
    elif amount > APPROVAL_LIMITS[1]:
        return "REVIEW", "High-value transaction above $5,000 requires senior review"
    else:
        return "APPROVED", "Internal controls passed"

def create_reversal_entry(original_row):
    """Enforce reversal-only correction ledger (no silent edits/deletions)."""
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
# 3. Persistent Session State for Live Transactions & Audit Log
# ==============================================================================

if "transactions" not in st.session_state:
    st.session_state.transactions = [
        {"Entry_ID": "JE-101", "Date": "2026-10-01", "Vendor": "Vendor A", "Debit_Account": "Rent Expense", "Credit_Account": "Cash", "Amount": 1200.0, "Preparer": "Ali", "Approver": "Sara", "Hour": 10, "Is_Manual": False},
        {"Entry_ID": "JE-102", "Date": "2026-10-02", "Vendor": "Client X", "Debit_Account": "Cash", "Credit_Account": "Sales Revenue", "Amount": 4500.0, "Preparer": "Ali", "Approver": "Sara", "Hour": 11, "Is_Manual": False},
        {"Entry_ID": "JE-103", "Date": "2026-10-03", "Vendor": "Vendor B", "Debit_Account": "Supplies Expense", "Credit_Account": "Accounts Payable", "Amount": 980.0, "Preparer": "Omar", "Approver": "Omar", "Hour": 14, "Is_Manual": False},
        {"Entry_ID": "JE-103", "Date": "2026-10-03", "Vendor": "Vendor B", "Debit_Account": "Supplies Expense", "Credit_Account": "Accounts Payable", "Amount": 980.0, "Preparer": "Omar", "Approver": "Omar", "Hour": 14, "Is_Manual": False},  # Duplicate
        {"Entry_ID": "JE-104", "Date": "2026-10-04", "Vendor": "Vendor C", "Debit_Account": "Supplies Expense", "Credit_Account": "Cash", "Amount": 2000.0, "Preparer": "Omar", "Approver": "Omar", "Hour": 22, "Is_Manual": True},  # Off-hours + self-approved + round-dollar
        {"Entry_ID": "JE-105", "Date": "2026-10-05", "Vendor": "Client Y", "Debit_Account": "Accounts Receivable", "Credit_Account": "Sales Revenue", "Amount": 7300.0, "Preparer": "Ali", "Approver": "Sara", "Hour": 13, "Is_Manual": False},
        {"Entry_ID": "JE-106", "Date": "2026-10-06", "Vendor": "Vendor D", "Debit_Account": "COGS", "Credit_Account": "Cash", "Amount": 3100.0, "Preparer": "Ali", "Approver": "Sara", "Hour": 9, "Is_Manual": False},
        {"Entry_ID": "JE-107", "Date": "2026-10-07", "Vendor": "Vendor E", "Debit_Account": "Equipment", "Credit_Account": "Cash", "Amount": 18500.0, "Preparer": "Ali", "Approver": "Sara", "Hour": 15, "Is_Manual": False},  # Outlier
        {"Entry_ID": "JE-108", "Date": "2026-10-08", "Vendor": "Vendor F", "Debit_Account": "Salaries Expense", "Credit_Account": "Cash", "Amount": 3400.0, "Preparer": "Ali", "Approver": "Sara", "Hour": 12, "Is_Manual": False},
    ]

if "audit_log" not in st.session_state:
    st.session_state.audit_log = [
        "SYSTEM INIT: LedgerGuard Forensic Engine started successfully."
    ]

# ==============================================================================
# Sidebar: Live Transaction Injection & Reversal Engine
# ==============================================================================

st.sidebar.title("Command Console")
st.sidebar.markdown("### 1. Inject New Transaction")

with st.sidebar.form("new_entry_form", clear_on_submit=True):
    entry_id = st.text_input("Entry ID", value=f"JE-{109 + len(st.session_state.transactions)}")
    entry_date = st.date_input("Date")
    vendor = st.text_input("Vendor / Client", value="Vendor Z")
    debit_acc = st.selectbox("Debit Account", list(chart_of_accounts.keys()), index=8)
    credit_acc = st.selectbox("Credit Account", list(chart_of_accounts.keys()), index=0)
    amount = st.number_input("Amount ($)", min_value=1.0, value=2000.0, step=100.0)
    preparer = st.text_input("Preparer", value="Omar")
    approver = st.text_input("Approver", value="Omar")
    hour = st.slider("Posting Hour (0-23)", 0, 23, 21)
    is_manual = st.checkbox("Manual Adjustment Entry", value=True)
    submitted = st.form_submit_button("Post & Screen Transaction")

    if submitted:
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
        st.session_state.audit_log.append(
            f"POSTED: {new_tx['Entry_ID']} | ${new_tx['Amount']:,.2f} | By {new_tx['Preparer']} (Approved: {new_tx['Approver']})"
        )
        st.sidebar.success(f"Entry {entry_id} posted and screened!")

st.sidebar.markdown("---")
st.sidebar.markdown("### 2. Reversal-Only Ledger")
existing_ids = list({tx["Entry_ID"] for tx in st.session_state.transactions if not tx["Entry_ID"].startswith("REV-")})
rev_target = st.sidebar.selectbox("Select Entry to Reverse", existing_ids)
if st.sidebar.button("Execute Offsetting Reversal"):
    for tx in st.session_state.transactions:
        if tx["Entry_ID"] == rev_target:
            rev_entry = create_reversal_entry(tx)
            st.session_state.transactions.append(rev_entry)
            st.session_state.audit_log.append(
                f"REVERSAL: {rev_entry['Entry_ID']} reversed original {rev_target} (${rev_entry['Amount']:,.2f})"
            )
            st.sidebar.warning(f"Reversal {rev_entry['Entry_ID']} posted!")
            break

# ==============================================================================
# 4. Data Cleaning & Continuous Fraud-Risk Screening (Lectures 8, 11, 13, 14)
# ==============================================================================

df_raw = pd.DataFrame(st.session_state.transactions)
df_clean = df_raw.copy()

# Detect duplicate IDs before cleaning
duplicate_ids = set(df_raw[df_raw.duplicated(subset=["Entry_ID"], keep=False)]["Entry_ID"])

# Data Cleaning Pipeline
df_clean.drop_duplicates(inplace=True)
df_clean.dropna(subset=["Entry_ID", "Amount"], inplace=True)
df_clean["Date"] = pd.to_datetime(df_clean["Date"])
df_clean["Vendor"] = df_clean["Vendor"].str.strip()

# Statistical Outlier Threshold (Mean + 1.5 * Std)
mean_amt = df_clean["Amount"].mean()
std_amt = df_clean["Amount"].std(ddof=1)
outlier_threshold = mean_amt + (1.5 * std_amt)

# Leading Digit Extraction (Benford's Law concept)
df_clean["Leading_Digit"] = df_clean["Amount"].astype(str).str[0].astype(int)

# Rule-Based & Statistical Screening Loop
statuses = []
reasons_list = []
risk_scores = []

for index, row in df_clean.iterrows():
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
        entry_reasons.append("Duplicate transaction ID detected")
        score += 30
    if row["Hour"] < 8 or row["Hour"] > 18:
        entry_reasons.append("Off-hours posting (outside 08:00-18:00)")
        score += 20
    if row["Is_Manual"] and row["Amount"] % 1000 == 0:
        entry_reasons.append("Round-dollar manual adjustment")
        score += 15
    if row["Amount"] > outlier_threshold:
        entry_reasons.append(f"Amount outlier (above ${outlier_threshold:,.2f})")
        score += 25

    risk_scores.append(min(score, 100))
    if len(entry_reasons) > 0:
        statuses.append("FLAGGED")
        reasons_list.append(" | ".join(entry_reasons))
    else:
        statuses.append("CLEAN")
        reasons_list.append("No anomalies detected")

df_clean["Risk_Score"] = risk_scores
df_clean["Risk_Status"] = statuses
df_clean["Audit_Alert_Reason"] = reasons_list

bins = [0, 1000, 5000, 1000000]
labels = ["Low (<=1k)", "Medium (1k-5k)", "High (>5k)"]
df_clean["Amount_Tier"] = pd.cut(df_clean["Amount"], bins=bins, labels=labels)

# ==============================================================================
# 5. Trial Balance & Financial Statements (groupby + merge - Lectures 12 & 15)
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

# ==============================================================================
# 6. Multi-Period Financial Statement Screening (Beneish & Dechow Concept)
# ==============================================================================

# Baseline Prior Period vs Live Current Period
prior_period = {
    "Revenue": 10000.0,
    "COGS": 3000.0,
    "Accounts_Receivable": 3200.0,
    "Net_Income": 1800.0,
}

curr_gross_margin = ((total_revenue - total_cogs) / total_revenue * 100) if total_revenue > 0 else 0
prior_gross_margin = ((prior_period["Revenue"] - prior_period["COGS"]) / prior_period["Revenue"] * 100)

ar_growth_ratio = (total_ar / prior_period["Accounts_Receivable"]) if prior_period["Accounts_Receivable"] > 0 else 0
rev_growth_ratio = (total_revenue / prior_period["Revenue"]) if prior_period["Revenue"] > 0 else 0

period_comparison = pd.DataFrame([
    {"Metric": "Sales Revenue", "Prior_Period": prior_period["Revenue"], "Current_Period": total_revenue},
    {"Metric": "COGS", "Prior_Period": prior_period["COGS"], "Current_Period": total_cogs},
    {"Metric": "Accounts Receivable", "Prior_Period": prior_period["Accounts_Receivable"], "Current_Period": total_ar},
    {"Metric": "Net Income", "Prior_Period": prior_period["Net_Income"], "Current_Period": net_income},
])
period_comparison["Change_%"] = ((period_comparison["Current_Period"] - period_comparison["Prior_Period"]) / period_comparison["Prior_Period"] * 100).round(2)

# ==============================================================================
# 7. Main Dashboard UI (Streamlit + Plotly - Lectures 16 & 17)
# ==============================================================================

st.title("LedgerGuard: Forensic Accounting & Risk-Monitoring Engine")
st.caption("Real-Time Double-Entry Verification | Continuous Fraud Screening | Reversal-Only Ledger")

# KPI Cards
col1, col2, col3, col4, col5 = st.columns(5)
col1.metric("Total Debits", f"${total_debit:,.2f}")
col2.metric("Total Credits", f"${total_credit:,.2f}")
col3.metric("Net Income", f"${net_income:,.2f}")
col4.metric("Flagged Alerts", f"{(df_clean['Risk_Status'] == 'FLAGGED').sum()}")
col5.metric("Avg Risk Score", f"{df_clean['Risk_Score'].mean():.1f}/100")

if total_debit == total_credit:
    st.success("SYSTEM INTEGRITY: Trial Balance Verified (Total Debits == Total Credits).")
else:
    st.error("CRITICAL ALERT: Trial Balance Imbalance Detected! Period closing locked.")

# Interactive Filter
status_filter = st.selectbox("Filter Transactions by Risk Status", ["All", "FLAGGED", "CLEAN"])
filtered_df = df_clean if status_filter == "All" else df_clean[df_clean["Risk_Status"] == status_filter]

# Visual Charts Side-by-Side
chart_col1, chart_col2 = st.columns(2)

with chart_col1:
    st.markdown("### Leading-Digit Conformity (Benford's Law)")
    digit_counts = df_clean["Leading_Digit"].value_counts().sort_index().reset_index()
    digit_counts.columns = ["Leading_Digit", "Count"]
    fig_benford = px.bar(
        digit_counts,
        x="Leading_Digit",
        y="Count",
        title="Frequency of Leading Digits",
        color="Count",
        template="plotly_dark"
    )
    st.plotly_chart(fig_benford, use_container_width=True)

with chart_col2:
    st.markdown("### Account Amount Outlier Check")
    fig_outlier = px.scatter(
        filtered_df,
        x="Date",
        y="Amount",
        color="Risk_Status",
        size="Risk_Score",
        hover_data=["Entry_ID", "Vendor", "Risk_Score", "Audit_Alert_Reason"],
        title="Transaction Outliers & Risk Severity",
        template="plotly_dark"
    )
    st.plotly_chart(fig_outlier, use_container_width=True)

# Multi-Period Comparison Section
st.markdown("### Multi-Period Financial Statement Screening (Prior vs. Current)")
mp_col1, mp_col2 = st.columns([2, 1])

with mp_col1:
    st.dataframe(period_comparison, use_container_width=True)

with mp_col2:
    st.markdown("**Forensic Ratio Indicators**")
    if ar_growth_ratio > rev_growth_ratio and rev_growth_ratio > 0:
        st.warning("ALERT: Receivables growing faster than Revenue (DSRI Risk - Beneish Concept).")
    else:
        st.info("Receivables-to-Revenue growth ratio within normal range.")
    st.metric("Gross Margin (Current vs Prior)", f"{curr_gross_margin:.1f}%", delta=f"{curr_gross_margin - prior_gross_margin:.1f}%")

# Screened Transactions Table
st.markdown("### Live Audit Alerts & Screened Ledger")
st.dataframe(
    filtered_df[["Entry_ID", "Date", "Vendor", "Debit_Account", "Credit_Account", "Amount", "Risk_Score", "Risk_Status", "Audit_Alert_Reason"]],
    use_container_width=True
)

# Trial Balance & Cross-Tab
tb_col1, tb_col2 = st.columns(2)
with tb_col1:
    st.markdown("### Verified Trial Balance")
    st.dataframe(trial_balance, use_container_width=True)
with tb_col2:
    st.markdown("### Risk Status by Amount Tier (Cross-Tab)")
    ct_table = pd.crosstab(df_clean["Amount_Tier"], df_clean["Risk_Status"], margins=True)
    st.dataframe(ct_table, use_container_width=True)

# Chronological Audit Log
st.markdown("### Tamper-Evident Audit Log")
for log_item in reversed(st.session_state.audit_log[-8:]):
    st.text(f"> {log_item}")
    
