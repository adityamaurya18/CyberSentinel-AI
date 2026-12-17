
import streamlit as st


def apply_theme():
    from cloud_runtime import prepare_cloud
    prepare_cloud()


    st.markdown("""
    <style>

    .block-container {
        max-width: 1450px;
        padding-top: 2rem;
        padding-bottom: 3rem;
    }

    h1 {
        font-weight: 750 !important;
        letter-spacing: -0.025em;
    }

    h2, h3 {
        font-weight: 600 !important;
    }

    [data-testid="stMetric"] {
        background: #111C2F;
        border: 1px solid #263449;
        border-radius: 14px;
        padding: 18px;
        box-shadow: 0 4px 12px rgba(0, 0, 0, 0.12);
    }

    [data-testid="stMetricValue"] {
        font-weight: 700;
    }

    [data-testid="stMetricLabel"] {
        color: #AAB9CD;
    }

    [data-testid="stSidebar"] {
        background-color: #101827;
        border-right: 1px solid #263449;
    }

    .stButton > button {
        border-radius: 9px;
        font-weight: 600;
        min-height: 42px;
        transition: all 0.2s ease;
    }

    .stButton > button:hover {
        border-color: #14B8A6;
        color: #5EEAD4;
    }

    .stDownloadButton > button {
        border-radius: 9px;
    }

    .stTextArea textarea {
        background-color: #070D19;
        border-radius: 10px;
    }

    [data-testid="stChatMessage"] {
        background: #111C2F;
        border: 1px solid #263449;
        border-radius: 12px;
        padding: 12px;
        margin-bottom: 10px;
    }

    [data-testid="stChatInput"] {
        border-radius: 12px;
    }

    [data-testid="stExpander"] {
        border-radius: 10px;
    }

    [data-testid="stDataFrame"] {
        border: 1px solid #263449;
        border-radius: 10px;
    }

    .stTabs [data-baseweb="tab-list"] {
        gap: 12px;
    }

    .stTabs [data-baseweb="tab"] {
        border-radius: 7px;
        padding: 10px 14px;
        font-weight: 500;
    }

    hr {
        border-color: #263449;
    }

    .cs-brand {
        font-size: 21px;
        font-weight: 750;
        color: #5EEAD4;
        letter-spacing: -0.5px;
        margin-bottom: 3px;
    }

    .cs-subtitle {
        font-size: 12px;
        color: #94A3B8;
        margin-bottom: 20px;
    }

    </style>
    """, unsafe_allow_html=True)

    st.sidebar.markdown("""
    <div class="cs-brand">
        CyberSentinel AI
    </div>
    <div class="cs-subtitle">
        Security Intelligence Platform
    </div>
    """, unsafe_allow_html=True)
