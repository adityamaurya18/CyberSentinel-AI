
import streamlit as st
import pandas as pd
import numpy as np

from sklearn.ensemble import IsolationForest
from sklearn.metrics import (
    precision_score,
    recall_score,
    f1_score,
    confusion_matrix
)

st.set_page_config(
    page_title="Anomaly Detection",
    page_icon="📊",
    layout="wide"
)

from ui_theme import apply_theme
apply_theme()


st.title("📊 Security Anomaly Detection")
st.caption("Unsupervised Machine Learning | Isolation Forest")

FEATURES = [
    "failed_logins",
    "successful_logins",
    "unique_users",
    "unique_source_ips",
    "distinct_destinations"
]


def generate_events(count, anomalous, rng):

    rates = (
        [15, 4, 8, 7, 12]
        if anomalous
        else [2, 12, 3, 2, 4]
    )

    return pd.DataFrame({
        feature: rng.poisson(rate, count)
        for feature, rate in zip(FEATURES, rates)
    })


@st.cache_resource
def train_model():

    rng = np.random.default_rng(42)

    # Training data: normal behavior only
    train_data = generate_events(
        1000, False, rng
    )

    model = IsolationForest(
        n_estimators=150,
        contamination=0.05,
        random_state=42
    )

    model.fit(train_data[FEATURES])

    # Independent synthetic evaluation dataset
    normal_test = generate_events(
        400, False, rng
    )

    anomaly_test = generate_events(
        100, True, rng
    )

    test_data = pd.concat(
        [normal_test, anomaly_test],
        ignore_index=True
    )

    actual = np.array(
        [0] * len(normal_test)
        + [1] * len(anomaly_test)
    )

    predicted = (
        model.predict(test_data[FEATURES]) == -1
    ).astype(int)

    metrics = {
        "precision": precision_score(
            actual, predicted, zero_division=0
        ),
        "recall": recall_score(
            actual, predicted, zero_division=0
        ),
        "f1": f1_score(
            actual, predicted, zero_division=0
        )
    }

    matrix = confusion_matrix(
        actual, predicted, labels=[0, 1]
    )

    return model, metrics, matrix, test_data


model, metrics, matrix, demo_data = train_model()

st.subheader("Model Evaluation")

st.warning(
    "Evaluation uses synthetic security event data. "
    "These scores do not represent production performance."
)

c1, c2, c3 = st.columns(3)

c1.metric("Precision", f"{metrics['precision']:.2%}")
c2.metric("Recall", f"{metrics['recall']:.2%}")
c3.metric("F1 Score", f"{metrics['f1']:.2%}")

with st.expander("View Confusion Matrix"):

    st.dataframe(
        pd.DataFrame(
            matrix,
            index=["Actual Normal", "Actual Anomaly"],
            columns=[
                "Predicted Normal",
                "Predicted Anomaly"
            ]
        )
    )

st.divider()

st.subheader("Analyze Security Events")

uploaded_file = st.file_uploader(
    "Upload aggregated security event data (CSV)",
    type=["csv"]
)

if uploaded_file is not None:

    try:
        data = pd.read_csv(uploaded_file)
    except Exception as exc:
        st.error(f"Unable to read CSV: {exc}")
        st.stop()

else:
    data = demo_data.copy()

    st.info(
        "Using synthetic demonstration data."
    )

missing = [
    feature for feature in FEATURES
    if feature not in data.columns
]

if missing:
    st.error(
        "Missing required features: "
        + ", ".join(missing)
    )
    st.stop()

if data.empty:
    st.error("The dataset is empty.")
    st.stop()

numeric_data = data[FEATURES].apply(
    pd.to_numeric,
    errors="coerce"
)

if (
    not np.isfinite(numeric_data.to_numpy()).all()
    or (numeric_data < 0).any().any()
):
    st.error(
        "Features must contain valid, "
        "non-negative numeric values."
    )
    st.stop()

result = data.copy()

predictions = model.predict(numeric_data)

result["classification"] = np.where(
    predictions == -1,
    "Anomaly",
    "Normal"
)

result["anomaly_score"] = (
    -model.decision_function(numeric_data)
)

total = len(result)

anomalous = int(
    (result["classification"] == "Anomaly").sum()
)

normal = total - anomalous

col1, col2, col3 = st.columns(3)

col1.metric("Event Windows", total)
col2.metric("Normal", normal)
col3.metric("Anomalous", anomalous)

st.bar_chart(
    result["classification"].value_counts()
)

st.subheader("Investigation Candidates")

selected = result[
    result["classification"] == "Anomaly"
].sort_values(
    "anomaly_score",
    ascending=False
)

st.dataframe(selected)

st.download_button(
    "Download Anomaly Detection Results",
    data=result.to_csv(index=False),
    file_name="anomaly_detection_results.csv",
    mime="text/csv"
)

st.download_button(
    "Download Sample Input Dataset",
    data=demo_data.to_csv(index=False),
    file_name="sample_security_events.csv",
    mime="text/csv"
)

st.caption(
    "Anomalies indicate unusual behavior, "
    "not confirmed malicious activity."
)



# --- Integration with Agentic Investigation ---

import uuid

st.divider()
st.subheader("Investigate Detected Anomalies")

if selected.empty:

    st.success("No anomalies detected in this dataset.")

else:

    anomaly_records = selected.reset_index(drop=True)

    selected_index = st.selectbox(
        "Select an anomaly for AI investigation",
        options=list(range(len(anomaly_records))),
        format_func=lambda i: (
            f"Anomaly {i + 1} | Score: "
            f"{anomaly_records.iloc[i]['anomaly_score']:.4f}"
        )
    )

    event = anomaly_records.iloc[selected_index]

    alert_details = f"""[ML ANOMALY DETECTION ALERT]

Detection Model: Isolation Forest
Classification: Anomalous behavior
Anomaly Score: {event['anomaly_score']:.4f}

Observed Event Features:
Failed Logins: {event['failed_logins']}
Successful Logins: {event['successful_logins']}
Unique Users: {event['unique_users']}
Unique Source IPs: {event['unique_source_ips']}
Distinct Destinations: {event['distinct_destinations']}

Data Source: {
    "Uploaded aggregated CSV"
    if uploaded_file is not None
    else "Synthetic security dataset"
}

The event window has been flagged as statistically
unusual. Malicious activity is not confirmed.

Assess the observed behavior, identify potential
security risks and explain what additional
evidence is required for investigation.
"""

    st.text_area(
        "Generated Security Alert",
        value=alert_details,
        height=300,
        disabled=True
    )

    if st.button(
        "Send to AI Investigation",
        type="primary",
        use_container_width=True
    ):

        st.session_state["ml_alert"] = alert_details
        st.session_state["alert_input_key"] = str(uuid.uuid4())

        st.session_state["result"] = None
        st.session_state["decision"] = None

        st.switch_page("dashboard.py")
