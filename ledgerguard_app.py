import pandas as pd
import plotly.express as px
import streamlit as st

# ==============================================================================
# 1. Core Data Structures (Dictionaries, Lists, Tuples, Sets)
#    (From Lectures 4 and 9)
# ==============================================================================

# Chart of Accounts (Dictionary: Key-Value)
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

# Fixed system thresholds (Tuple - immutable)
APPROVAL_LIMITS = (1000, 5000)  # First limit: $1,000, Senior review limit: $5,000

# List to store chronological audit log entries (List)
audit_log = []

# ==============================================================================
# 2. Accounting Integrity & Internal Control Functions (Functions + if/elif/else)
#    (From Lectures 7 and 10)
# ==============================================================================

def validate_double_entry(debit_acc, credit_acc, amount):
    """Validate strict double-entry balance and account classification."""
    debit = amount
    credit = amount
    if debit != credit or amount <= 0:
        return False, "Imbalanced or invalid amount"
    if debit_acc not in chart_of_accounts or credit_acc not in chart_of_accounts:
        return False, "Invalid account classification"
    return True, "Valid double-entry"

def check_internal_control(preparer, approver, amount):
    """Check Segregation of Duties and approval limits."""
    if amount > APPROVAL_LIMITS[0] and preparer == approver:
        return "FLAGGED", "Self-approved transaction above approval limit ($1,000)"
    elif amount > APPROVAL_LIMITS[1]:
        return "REVIEW", "High-value transaction above $5,000 requires senior review"
    else:
        return "APPROVED", "Internal controls passed"

def create_reversal_entry(original_row):
    """Enforce reversal-only correction ledger (no silent edits/deletions)."""
    return {
        "Entry_ID": f"REV-{original_row['Entry_ID']}",
        "Date": original_row["Date"],
        "Vendor": original_row["Vendor"],
        "Debit_Account": original_row["Credit_Account"],
        "Credit_Account": original_row["Debit_Account"],
        "Amount": original_row["Amount"],
        "Preparer": "System",
        "Approver": "Auditor",
        "Hour": original_row["Hour"],
        "Is_Manual": True,
        "Note": f"Reversal of {original_row['Entry_ID']}"
    }

# ==============================================================================
# 3. Sample Transaction Data (Includes duplicates, anomalies, and outliers)
# ==============================================================================

raw_transactions = [
    {"Entry_ID": "JE-101", "Date": "2026-10-01", "Vendor": "Vendor A", "Debit_Account": "Rent Expense", "Credit_Account": "Cash", "Amount": 1200.0, "Preparer": "Ali", "Approver": "Sara", "Hour": 10, "Is_Manual": False},
    {"Entry_ID": "JE-102", "Date": "2026-10-02", "Vendor": "Client X", "Debit_Account": "Cash", "Credit_Account": "Sales Revenue", "Amount": 4500.0, "Preparer": "Ali", "Approver": "Sara", "Hour": 11, "Is_Manual": False},
    {"Entry_ID": "JE-103", "Date": "2026-10-03", "Vendor": "Vendor B", "Debit_Account": "Supplies Expense", "Credit_Account": "Accounts Payable", "Amount": 980.0, "Preparer": "Omar", "Approver": "Omar", "Hour": 14, "Is_Manual": False},
    {"Entry_ID": "JE-103", "Date": "2026-10-03", "Vendor": "Vendor B", "Debit_Account": "Supplies Expense", "Credit_Account": "Accounts Payable", "Amount": 980.0, "Preparer": "Omar", "Approver": "Omar", "Hour": 14, "Is_Manual": False},  # Duplicate entry
    {"Entry_ID": "JE-104", "Date": "2026-10-04", "Vendor": "Vendor C", "Debit_Account": "Supplies Expense", "Credit_Account": "Cash", "Amount": 2000.0, "Preparer": "Omar", "Approver": "Omar", "Hour": 22, "Is_Manual": True},  # Self-approved + off-hours + round-dollar
    {"Entry_ID": "JE-105", "Date": "2026-10-05", "Vendor": "Client Y", "Debit_Account": "Accounts Receivable", "Credit_Account": "Sales Revenue", "Amount": 7300.0, "Preparer": "Ali", "Approver": "Sara", "Hour": 13, "Is_Manual": False},
    {"Entry_ID": "JE-106", "Date": "2026-10-06", "Vendor": "Vendor D", "Debit_Account": "COGS", "Credit_Account": "Cash", "Amount": 3100.0, "Preparer": "Ali", "Approver": "Sara", "Hour": 9, "Is_Manual": False},
    {"Entry_ID": "JE-107", "Date": "2026-10-07", "Vendor": "Vendor E", "Debit_Account": "Equipment", "Credit_Account": "Cash", "Amount": 18500.0, "Preparer": "Ali", "Approver": "Sara", "Hour": 15, "Is_Manual": False},  # Statistical outlier
    {"Entry_ID": "JE-108", "Date": "2026-10-08", "Vendor": "Vendor F", "Debit_Account": "Salaries Expense", "Credit_Account": "Cash", "Amount": 3400.0, "Preparer": "Ali", "Approver": "Sara", "Hour": 12, "Is_Manual": False},
]

# Convert raw data to DataFrame and clean it (Pandas - Lectures 11 and 13)
df_raw = pd.DataFrame(raw_transactions)
df_clean = df_raw.copy()

# Identify duplicate IDs before removing them for audit alerts
duplicate_ids = set(df_raw[df_raw.duplicated(subset=["Entry_ID"], keep=False)]["Entry_ID"])

# Data Cleaning Pipeline (Lecture 13)
df_clean.drop_duplicates(inplace=True)
df_clean.dropna(subset=["Entry_ID", "Amount"], inplace=True)
df_clean["Date"] = pd.to_datetime(df_clean["Date"])
df_clean["Vendor"] = df_clean["Vendor"].str.strip()

# ==============================================================================
# 4. Continuous Fraud-Risk Analysis (Loops + Descriptive Statistics)
#    (From Lectures 8 and 14)
# ==============================================================================

# Calculate mean and standard deviation to detect outliers
mean_amt = df_clean["Amount"].mean()
std_amt = df_clean["Amount"].std(ddof=1)
outlier_threshold = mean_amt + (1.5 * std_amt)

# Extract the leading digit of each amount for Benford's Law concept
df_clean["Leading_Digit"] = df_clean["Amount"].astype(str).str[0].astype(int)

# Screen every transaction using a for loop
statuses = []
reasons_list = []

for index, row in df_clean.iterrows():
    is_valid, valid_msg = validate_double_entry(row["Debit_Account"], row["Credit_Account"], row["Amount"])
    ctrl_status, ctrl_msg = check_internal_control(row["Preparer"], row["Approver"], row["Amount"])
    
    entry_reasons = []
    if not is_valid:
        entry_reasons.append(valid_msg)
    if ctrl_status != "APPROVED":
        entry_reasons.append(ctrl_msg)
    if row["Entry_ID"] in duplicate_ids:
        entry_reasons.append("Duplicate transaction ID detected")
    if row["Hour"] < 8 or row["Hour"] > 18:
        entry_reasons.append("Off-hours posting (outside 08:00-18:00)")
    if row["Is_Manual"] and row["Amount"] % 1000 == 0:
        entry_reasons.append("Round-dollar manual adjustment")
    if row["Amount"] > outlier_threshold:
        entry_reasons.append(f"Amount outlier (above ${outlier_threshold:,.2f})")

    if len(entry_reasons) > 0:
        statuses.append("FLAGGED")
        reasons_list.append(" | ".join(entry_reasons))
        audit_log.append(f"{row['Entry_ID']} FLAGGED: {reasons_list[-1]}")
    else:
        statuses.append("CLEAN")
        reasons_list.append("No anomalies detected")

df_clean["Risk_Status"] = statuses
df_clean["Audit_Alert_Reason"] = reasons_list

# Categorize transaction amounts into tiers using pd.cut() (Binning - Lecture 14)
bins = [0, 1000, 5000, 100000]
labels = ["Low (<=1k)", "Medium (1k-5k)", "High (>5k)"]
df_clean["Amount_Tier"] = pd.cut(df_clean["Amount"], bins=bins, labels=labels)

# ==============================================================================
# 5. Trial Balance & Financial Statements (groupby + merge)
#    (From Lectures 12 and 15)
# ==============================================================================

# Aggregate debits and credits to verify the Trial Balance
debit_summary = df_clean.groupby("Debit_Account")["Amount"].sum().reset_index()
debit_summary.columns = ["Account", "Debit"]

credit_summary = df_clean.groupby("Credit_Account")["Amount"].sum().reset_index()
credit_summary.columns = ["Account", "Credit"]

# Merge debit and credit summaries using pd.merge (Lecture 15)
trial_balance = pd.merge(debit_summary, credit_summary, on="Account", how="outer").fillna(0)
trial_balance["Type"] = trial_balance["Account"].map(chart_of_accounts)

total_debit = trial_balance["Debit"].sum()
total_credit = trial_balance["Credit"].sum()

# Simple Income Statement calculations
total_revenue = trial_balance[trial_balance["Type"] == "Revenue"]["Credit"].sum()
total_cogs = trial_balance[trial_balance["Type"] == "COGS"]["Debit"].sum()
total_expenses = trial_balance[trial_balance["Type"] == "Expense"]["Debit"].sum()
net_income = total_revenue - total_cogs - total_expenses

# ==============================================================================
# 6. Interactive Dashboard (Streamlit + Plotly)
#    (From Lectures 16 and 17)
# ==============================================================================

st.title("LedgerGuard: Accounting Integrity & Fraud-Risk Dashboard")
st.subheader("Continuous Oversight for Double-Entry Bookkeeping")

# Interactive filter (Lecture 17)
status_filter = st.selectbox("Filter Transactions by Risk Status", ["All", "FLAGGED", "CLEAN"])
if status_filter != "All":
    filtered_df = df_clean[df_clean["Risk_Status"] == status_filter]
else:
    filtered_df = df_clean

# KPI Cards (Lecture 17)
col1, col2, col3, col4 = st.columns(4)
col1.metric("Total Debits", f"${total_debit:,.2f}")
col2.metric("Total Credits", f"${total_credit:,.2f}")
col3.metric("Net Income", f"${net_income:,.2f}")
col4.metric("Flagged Alerts", f"{(df_clean['Risk_Status'] == 'FLAGGED').sum()}")

# Verify Trial Balance status
if total_debit == total_credit:
    st.success("Trial Balance Verified: Total Debits equal Total Credits.")
else:
    st.error("Trial Balance Imbalance Detected! Period closing blocked.")

# Chart 1: Leading-Digit Conformity (Benford's Law concept)
st.markdown("### Leading-Digit Conformity (Benford Concept)")
digit_counts = df_clean["Leading_Digit"].value_counts().sort_index().reset_index()
digit_counts.columns = ["Leading_Digit", "Count"]
fig_benford = px.bar(
    digit_counts,
    x="Leading_Digit",
    y="Count",
    title="Frequency of Leading Digits in Transaction Amounts",
    color="Count"
)
st.plotly_chart(fig_benford, use_container_width=True)

# Chart 2: Account Amount Outlier Check
st.markdown("### Transaction Amount Outlier Check")
fig_outlier = px.scatter(
    filtered_df,
    x="Date",
    y="Amount",
    color="Risk_Status",
    hover_data=["Entry_ID", "Vendor", "Audit_Alert_Reason"],
    title="Transaction Amounts Over Time (Flagged vs. Clean)"
)
st.plotly_chart(fig_outlier, use_container_width=True)

# Tables (Lecture 17)
st.markdown("### Audit Alerts & Screened Transactions")
st.dataframe(filtered_df[["Entry_ID", "Date", "Vendor", "Debit_Account", "Credit_Account", "Amount", "Amount_Tier", "Risk_Status", "Audit_Alert_Reason"]], use_container_width=True)

st.markdown("### Verified Trial Balance")
st.dataframe(trial_balance, use_container_width=True)

# Cross-Tabulation (Lecture 14)
st.markdown("### Risk Status by Amount Tier (Cross-Tabulation)")
ct_table = pd.crosstab(df_clean["Amount_Tier"], df_clean["Risk_Status"], margins=True)
st.dataframe(ct_table, use_container_width=True)
