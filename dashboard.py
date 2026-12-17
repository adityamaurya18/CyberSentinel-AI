
import streamlit as st
import requests
import uuid
import json
from datetime import datetime

API_URL = "http://127.0.0.1:8000"

st.set_page_config(
    page_title="CyberSentinel AI",
    page_icon="🛡️",
    layout="wide"
)

from ui_theme import apply_theme
apply_theme()


st.title("🛡️ CyberSentinel AI")
st.caption("Agentic Security Intelligence & Incident Investigation")

if "result" not in st.session_state:
    st.session_state.result = None

if "decision" not in st.session_state:
    st.session_state.decision = None

# Sidebar
with st.sidebar:
    st.header("System Status")

    try:
        health = requests.get(
            f"{API_URL}/health", timeout=5
        )
        health.raise_for_status()
        st.success("Backend Connected")
    except requests.RequestException:
        st.error("Backend Offline")

    st.divider()
    st.subheader("Technology Stack")

    st.write("• Google Gemini")
    st.write("• LangChain")
    st.write("• LangGraph")
    st.write("• ChromaDB")
    st.write("• FastAPI")
    st.write("• Streamlit")

    st.divider()
    st.info("Use only public or synthetic security data.")

# Sample alert
sample_alert = """[EDR ALERT]
Host: DEMO-WORKSTATION-01
Event: Suspicious PowerShell execution
Parent Process: winword.exe
Additional Activity: Unusual outbound connection
Destination IP: 192.0.2.25
Destination Port: 443
Status: Investigation required
"""

st.subheader("Security Alert Investigation")

alert_text = st.text_area(
    "Enter security alert or raw log",
    value=st.session_state.get("ml_alert", sample_alert),
    key=st.session_state.get(
        "alert_input_key", "alert_input_default"
    ),
    height=300
)

if st.button(
    "🔍 Investigate Alert",
    type="primary",
    use_container_width=True
):
    if not alert_text.strip():
        st.warning("Please enter a security alert.")
    else:
        st.session_state.result = None
        st.session_state.decision = None

        payload = {
            "alert_raw": alert_text,
            "alert_id": str(uuid.uuid4())
        }

        with st.spinner(
            "AI agents are investigating the alert..."
        ):
            try:
                response = requests.post(
                    f"{API_URL}/triage",
                    json=payload,
                    timeout=180
                )

                response.raise_for_status()

                st.session_state.result = response.json()
                st.session_state.investigated_at = (
                    datetime.now().strftime(
                        "%d %b %Y, %H:%M:%S"
                    )
                )

                st.success("Investigation generated successfully.")

            except requests.RequestException as exc:
                st.error(f"Investigation failed: {exc}")
                if exc.response is not None:
                    st.code(exc.response.text)

# Investigation results
result = st.session_state.result

if result:
    st.divider()
    st.header("Investigation Results")

    col1, col2, col3 = st.columns(3)

    col1.metric(
        "Severity",
        str(result.get("severity") or "Unknown").upper()
    )

    col2.metric(
        "Workflow Status",
        result.get("status", "Unknown").replace(
            "_", " "
        ).title()
    )

    col3.metric(
        "Human Decision",
        (st.session_state.decision or "Not recorded").title()
    )

    st.caption(
        "Investigation time: "
        + st.session_state.get("investigated_at", "")
    )

    st.warning(
        "AI-generated findings require analyst verification. "
        "Threat intelligence may use mock data."
    )

    report_tab, intel_tab, rag_tab, raw_tab = st.tabs(
        [
            "Incident Report",
            "Threat Intelligence",
            "RAG Research",
            "Raw Response"
        ]
    )

    with report_tab:
        st.markdown(result.get("report", ""))

    with intel_tab:
        st.markdown(result.get("enrichment", ""))

    with rag_tab:
        st.markdown(result.get("research", ""))

    with raw_tab:
        st.json(result)

    # Human-in-the-loop approval
    if result.get("status") == "pending_approval":

        st.divider()
        st.subheader("Human Approval Required")

        st.warning(
            "Review the investigation before approving "
            "or rejecting this report."
        )

        approve_col, reject_col = st.columns(2)

        decision = None

        if approve_col.button(
            "✅ Approve Report",
            use_container_width=True
        ):
            decision = "approved"

        if reject_col.button(
            "❌ Reject Report",
            use_container_width=True
        ):
            decision = "rejected"

        if decision:
            thread_id = result["thread_id"]

            try:
                approval_response = requests.post(
                    f"{API_URL}/triage/{thread_id}/approve",
                    json={"decision": decision},
                    timeout=60
                )

                approval_response.raise_for_status()

                st.session_state.result = (
                    approval_response.json()
                )

                st.session_state.decision = decision

                st.rerun()

            except requests.RequestException as exc:
                st.error(f"Approval failed: {exc}")

    if st.session_state.decision:
        st.info(
            "Report review decision: "
            + st.session_state.decision.title()
        )

    # Download investigation
    st.divider()

    st.download_button(
        label="📥 Download Investigation Report",
        data=result.get("report", ""),
        file_name="cybersentinel_report.md",
        mime="text/markdown"
    )

    st.download_button(
        label="📥 Download JSON Response",
        data=json.dumps(result, indent=4),
        file_name="cybersentinel_investigation.json",
        mime="application/json"
    )



# --- CyberSentinel AI Copilot ---

st.divider()
st.header("🤖 CyberSentinel AI Copilot")

if not result:

    st.info(
        "Investigate a security alert first "
        "to activate the chatbot."
    )

else:

    current_thread = result["thread_id"]

    # Separate conversation for each investigation
    if st.session_state.get("chat_thread") != current_thread:

        st.session_state.chat_thread = current_thread
        st.session_state.chat_messages = []

    st.caption(
        "Ask follow-up questions about the current alert, "
        "threat intelligence or incident report."
    )

    if st.button("Clear Conversation"):
        st.session_state.chat_messages = []
        st.rerun()

    # Display existing conversation
    for message in st.session_state.chat_messages:

        with st.chat_message(message["role"]):

            st.markdown(message["content"])

            if message.get("sources"):

                with st.expander("Retrieved knowledge"):

                    for source in message["sources"]:

                        st.markdown(
                            "**" + source["reference"] + "**"
                        )

                        st.write(source["content"])

    question = st.chat_input(
        "Ask a question about this security alert..."
    )

    if question:

        with st.chat_message("user"):
            st.markdown(question)

        history = [
            {
                "role": msg["role"],
                "content": msg["content"][:10000]
            }
            for msg in
            st.session_state.chat_messages[-12:]
        ]

        with st.chat_message("assistant"):

            with st.spinner("Analyzing your question..."):

                try:

                    response = requests.post(
                        f"{API_URL}/chat",
                        json={
                            "thread_id": current_thread,
                            "question": question,
                            "history": history
                        },
                        timeout=120
                    )

                    response.raise_for_status()

                    chat_result = response.json()

                    answer = chat_result["answer"]

                    st.session_state.chat_messages.extend([
                        {
                            "role": "user",
                            "content": question
                        },
                        {
                            "role": "assistant",
                            "content": answer,
                            "sources": chat_result.get(
                                "sources", []
                            )
                        }
                    ])

                    st.rerun()

                except requests.RequestException as exc:

                    st.error(
                        f"Chatbot request failed: {exc}"
                    )
