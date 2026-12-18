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
    1: 30.1, 2:
