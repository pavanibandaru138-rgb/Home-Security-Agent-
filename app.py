"""Home Security Agent - Streamlit Application.

An open-source AI & Data Science smart-home security monitoring agent that
combines Isolation Forest anomaly detection, zone-aware risk scoring,
interactive simulation, and autonomous response playbooks.
"""

from __future__ import annotations

import json
from pathlib import Path

import pandas as pd
import streamlit as st

from src.agent import build_agent_decisions, score_events

BASE_DIR = Path(__file__).resolve().parent
DATA_PATH = BASE_DIR / "data" / "security_events.csv"
POLICY_PATH = BASE_DIR / "data" / "zone_policy.json"

st.set_page_config(
    page_title="Home Security Agent",
    page_icon="🛡️",
    layout="wide",
)


@st.cache_data
def load_policy() -> dict:
    with POLICY_PATH.open("r", encoding="utf-8") as f:
        return json.load(f)


@st.cache_data
def load_default_events() -> pd.DataFrame:
    return pd.read_csv(DATA_PATH)


def main() -> None:
    st.title("🛡️ Home Security Agent")
    st.caption(
        "Local AI & Data Science perimeter monitor: Isolation Forest anomalies, "
        "risk fusion, live event injection, and autonomous response playbooks."
    )

    policy = load_policy()

    if "events_df" not in st.session_state:
        st.session_state.events_df = load_default_events().copy()

    # Sidebar controls
    st.sidebar.header("Agent Controls")
    home_mode = st.sidebar.selectbox(
        "Home Mode",
        options=list(policy.get("home_mode_rules", {}).keys()),
        index=3,
    )
    contamination = st.sidebar.slider(
        "Expected Anomaly Rate (Contamination)",
        min_value=0.01,
        max_value=0.20,
        value=0.05,
        step=0.01,
    )
    sensitivity = st.sidebar.slider(
        "Risk Sensitivity Multiplier",
        min_value=0.6,
        max_value=1.6,
        value=1.0,
        step=0.1,
    )

    uploaded = st.sidebar.file_uploader("Upload Telemetry CSV", type=["csv"])
    if uploaded is not None:
        try:
            df_up = pd.read_csv(uploaded)
            required_cols = {
                "timestamp",
                "zone",
                "event_type",
                "door_state",
                "motion_score",
                "sound_db",
                "dwell_sec",
                "auth_known",
            }
            if required_cols.issubset(df_up.columns):
                st.session_state.events_df = df_up
                st.sidebar.success("Loaded custom telemetry CSV.")
            else:
                st.sidebar.error("CSV missing required sensor columns.")
        except Exception as exc:
            st.sidebar.error(f"Failed to read CSV: {exc}")

    if st.sidebar.button("Reset to Sample Data"):
        st.session_state.events_df = load_default_events().copy()
        st.sidebar.info("Restored default telemetry.")

    # Score events
    scored = score_events(
        st.session_state.events_df,
        policy=policy,
        mode=home_mode,
        contamination=contamination,
        sensitivity=sensitivity,
    )
    decisions = build_agent_decisions(scored, policy=policy, mode=home_mode)

    # Top KPIs
    critical_cnt = int((scored["severity"] == "CRITICAL").sum())
    high_cnt = int((scored["severity"] == "HIGH").sum())
    avg_risk = float(scored["risk_score"].mean())
    unknown_cnt = int((scored["auth_known"] == 0).sum())

    c1, c2, c3, c4 = st.columns(4)
    c1.metric("Total Events", len(scored))
    c2.metric("Critical Alerts", critical_cnt)
    c3.metric("High Alerts", high_cnt)
    c4.metric("Avg Risk Score", f"{avg_risk:.1f} / 100", delta=f"{unknown_cnt} unknown auth")

    tab_overview, tab_playbook, tab_sim, tab_data = st.tabs(
        ["Risk Timeline & Zones", "Agent Playbook", "Simulate Event", "Telemetry Log"]
    )

    with tab_overview:
        col_left, col_right = st.columns([2, 1])
        with col_left:
            st.subheader("Risk Score Over Time")
            chart_df = scored[["ts", "risk_score"]].set_index("ts")
            st.line_chart(chart_df)

        with col_right:
            st.subheader("Max Risk by Zone")
            zone_summary = (
                scored.groupby("zone", as_index=True)["risk_score"]
                .agg(max_risk="max", alerts=lambda s: int((s >= 50).sum()))
                .sort_values("max_risk", ascending=False)
            )
            st.dataframe(zone_summary, use_container_width=True)

    with tab_playbook:
        st.subheader(f"Autonomous Response Recommendations ({home_mode} Mode)")
        if not decisions:
            st.success("No HIGH or CRITICAL alerts detected under current settings.")
        else:
            for d in decisions[:15]:
                badge = "🔴" if d.severity == "CRITICAL" else "🟠"
                with st.expander(
                    f"{badge} [{d.severity}] {d.zone} — {d.event_type} (Risk: {d.risk_score:.1f}) @ {d.timestamp}"
                ):
                    st.write("**Detection Signals:**", ", ".join(d.reasons))
                    st.write("**Recommended Agent Actions:**")
                    for act in d.recommended_actions:
                        st.markdown(f"- {act}")

    with tab_sim:
        st.subheader("Inject a Simulated Sensor Event")
        with st.form("sim_event_form"):
            sc1, sc2, sc3 = st.columns(3)
            ts_in = sc1.text_input("Timestamp", value="2026-12-30 02:15:00")
            zone_in = sc2.selectbox("Zone", options=list(policy["zones"].keys()))
            ev_in = sc3.selectbox(
                "Event Type",
                options=["motion", "door_open", "door_close", "glass_break", "smart_lock", "window_open"],
                index=1,
            )

            sc4, sc5, sc6, sc7 = st.columns(4)
            door_in = sc4.selectbox("Door/Window State", options=["open", "closed"])
            motion_in = sc5.slider("Motion Score", 0.0, 1.0, 0.92, 0.01)
            sound_in = sc6.slider("Sound (dB)", 25.0, 110.0, 82.0, 0.5)
            dwell_in = sc7.number_input("Dwell Time (sec)", min_value=0, max_value=1200, value=210)

            auth_in = st.selectbox("Known Credential?", options=[0, 1], format_func=lambda x: "Yes" if x == 1 else "No")
            submitted = st.form_submit_button("Append & Evaluate Event")

        if submitted:
            new_row = pd.DataFrame(
                [
                    {
                        "timestamp": ts_in,
                        "zone": zone_in,
                        "event_type": ev_in,
                        "door_state": door_in,
                        "motion_score": motion_in,
                        "sound_db": sound_in,
                        "dwell_sec": int(dwell_in),
                        "auth_known": int(auth_in),
                    }
                ]
            )
            st.session_state.events_df = pd.concat(
                [st.session_state.events_df, new_row], ignore_index=True
            )
            st.rerun()

    with tab_data:
        sev_filter = st.multiselect(
            "Filter Severity",
            options=["CRITICAL", "HIGH", "MEDIUM", "LOW"],
            default=["CRITICAL", "HIGH", "MEDIUM", "LOW"],
        )
        filtered = scored[scored["severity"].isin(sev_filter)].sort_values("timestamp", ascending=False)
        display_cols = [
            "timestamp",
            "zone",
            "event_type",
            "door_state",
            "motion_score",
            "sound_db",
            "dwell_sec",
            "auth_known",
            "risk_score",
            "severity",
            "reasons",
        ]
        st.dataframe(filtered[display_cols], use_container_width=True, hide_index=True)
        st.download_button(
            "Download Scored Telemetry CSV",
            data=filtered[display_cols].to_csv(index=False).encode("utf-8"),
            file_name="scored_security_events.csv",
            mime="text/csv",
        )


if __name__ == "__main__":
    main()
