
import streamlit as st
import pandas as pd

from incident_store import get_incidents

st.set_page_config(
    page_title="Incident History",
    page_icon="📋",
    layout="wide"
)

from ui_theme import apply_theme
apply_theme()


st.title("Incident History & Analytics")

st.caption(
    "Automatically stored security investigations"
)

if st.button("Refresh Incidents"):
    st.rerun()

incidents = get_incidents()

if not incidents:
    st.info(
        "No incidents recorded yet. "
        "Investigate an alert from the main dashboard."
    )
    st.stop()

df = pd.DataFrame(incidents)

df["severity"] = df["severity"].str.title()

# KPI Metrics

col1, col2, col3, col4, col5 = st.columns(5)

col1.metric("Total Incidents", len(df))

col2.metric(
    "Critical",
    int((df["severity"] == "Critical").sum())
)

col3.metric(
    "High",
    int((df["severity"] == "High").sum())
)

col4.metric(
    "Pending Approval",
    int((df["status"] == "pending_approval").sum())
)

col5.metric(
    "Approved",
    int((df["decision"] == "Approved").sum())
)

st.divider()

# Incident Analytics

st.subheader("Incident Analytics")

left, right = st.columns(2)

with left:
    st.markdown("#### Severity Distribution")
    st.bar_chart(df["severity"].value_counts())

with right:
    st.markdown("#### Approval Distribution")
    st.bar_chart(df["decision"].value_counts())

st.divider()

# Filters

st.subheader("Search & Filter Incidents")

col1, col2 = st.columns(2)

with col1:
    severity_filter = st.multiselect(
        "Severity",
        sorted(df["severity"].dropna().unique()),
        default=sorted(
            df["severity"].dropna().unique()
        )
    )

with col2:
    decision_filter = st.multiselect(
        "Approval Status",
        sorted(df["decision"].dropna().unique()),
        default=sorted(
            df["decision"].dropna().unique()
        )
    )

search = st.text_input(
    "Search by alert ID, indicator, hostname or keyword"
)

filtered = df[
    df["severity"].isin(severity_filter)
    & df["decision"].isin(decision_filter)
]

if search:
    mask = (
        filtered["alert_raw"].str.contains(
            search,
            case=False,
            regex=False,
            na=False
        )
        | filtered["alert_id"].str.contains(
            search,
            case=False,
            regex=False,
            na=False
        )
    )

    filtered = filtered[mask]

st.dataframe(
    filtered[[
        "alert_id",
        "severity",
        "status",
        "decision",
        "created_at"
    ]],
    use_container_width=True,
    hide_index=True
)

st.divider()

# Historical Report Viewer

st.subheader("Historical Investigation Reports")

if not filtered.empty:

    selected_id = st.selectbox(
        "Select Incident",
        filtered["thread_id"].tolist(),
        format_func=lambda thread_id: (
            str(
                filtered.loc[
                    filtered["thread_id"] == thread_id,
                    "alert_id"
                ].iloc[0]
            )
            + " | "
            + str(
                filtered.loc[
                    filtered["thread_id"] == thread_id,
                    "severity"
                ].iloc[0]
            )
        )
    )

    selected = filtered[
        filtered["thread_id"] == selected_id
    ].iloc[0]

    col1, col2, col3 = st.columns(3)

    col1.metric("Severity", selected["severity"])
    col2.metric("Decision", selected["decision"])
    col3.metric("Status", selected["status"])

    with st.expander("Original Security Alert"):
        st.code(selected["alert_raw"], language="text")

    st.markdown("### Investigation Report")

    st.markdown(
        selected["report"]
        or "No report available."
    )

    st.download_button(
        "Download Investigation Report",
        data=selected["report"] or "",
        file_name="incident_report.md",
        mime="text/markdown"
    )

st.download_button(
    "Export Incident History",
    data=filtered.to_csv(index=False),
    file_name="incident_history.csv",
    mime="text/csv"
)
