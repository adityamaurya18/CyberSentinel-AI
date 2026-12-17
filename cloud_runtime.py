
import os
import sys
import time
import hmac
import subprocess
from pathlib import Path

import requests
import streamlit as st

ROOT = Path(__file__).resolve().parent


def get_setting(name, default=""):
    try:
        return str(st.secrets.get(
            name,
            os.environ.get(name, default)
        ))
    except FileNotFoundError:
        return os.environ.get(name, default)


@st.cache_resource
def start_cloud_backend():

    marker = ROOT / "chroma_db" / ".cloud_index_ready"

    if not marker.exists():

        subprocess.run(
            [sys.executable, "ingest_kb.py"],
            cwd=ROOT,
            check=True,
            timeout=240
        )

        marker.parent.mkdir(
            parents=True,
            exist_ok=True
        )
        marker.touch()

    process = subprocess.Popen(
        [
            sys.executable,
            "-m",
            "uvicorn",
            "api:app",
            "--host",
            "127.0.0.1",
            "--port",
            "8000"
        ],
        cwd=ROOT
    )

    for attempt in range(90):

        if process.poll() is not None:
            raise RuntimeError(
                "Backend process stopped unexpectedly."
            )

        try:
            response = requests.get(
                "http://127.0.0.1:8000/health",
                timeout=1
            )

            if response.status_code == 200:
                return process

        except requests.RequestException:
            pass

        time.sleep(1)

    process.terminate()
    raise RuntimeError("Backend startup timed out.")


def prepare_cloud():

    if get_setting("CYBERSENTINEL_CLOUD") != "1":
        return

    password = get_setting("CLOUD_DEMO_PASSWORD")
    api_key = get_setting("GOOGLE_API_KEY")

    if not password or not api_key:
        st.error("Cloud configuration is incomplete.")
        st.stop()

    if not st.session_state.get("_demo_authorized", False):

        st.title("CyberSentinel AI")

        st.caption(
            "Agentic AI-Powered Security Intelligence Platform"
        )

        st.info(
            "This portfolio demonstration uses "
            "synthetic security data only."
        )

        with st.form("demo_access_form"):

            entered = st.text_input(
                "Demo access password",
                type="password"
            )

            submitted = st.form_submit_button(
                "Launch Demo"
            )

        if submitted:

            if hmac.compare_digest(
                entered.encode("utf-8"),
                password.encode("utf-8")
            ):
                st.session_state["_demo_authorized"] = True
                st.rerun()

            else:
                st.error("Incorrect demo password.")

        st.stop()

    os.environ["GOOGLE_API_KEY"] = api_key

    os.environ["GOOGLE_CHAT_MODEL"] = get_setting(
        "GOOGLE_CHAT_MODEL",
        "gemini-3.5-flash-lite"
    )

    os.environ["GOOGLE_EMBEDDING_MODEL"] = get_setting(
        "GOOGLE_EMBEDDING_MODEL",
        "gemini-embedding-001"
    )

    try:

        with st.spinner("Initializing cloud services..."):

            process = start_cloud_backend()

            if process.poll() is not None:
                start_cloud_backend.clear()
                process = start_cloud_backend()

    except Exception:
        st.error(
            "Cloud initialization failed. "
            "Please check the hosting logs."
        )
        st.stop()

    if st.sidebar.button(
        "Lock Demo",
        key="_lock_cloud_demo"
    ):
        st.session_state["_demo_authorized"] = False
        st.rerun()
