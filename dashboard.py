import os
import sqlite3
from contextlib import closing
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pandas as pd

import analyzer
import llm_advisor
import simulator
from collector import DB_PATH, SCHEMA_SQL

METRIC_COLS = ["collected_at", "host", "cpu_pct", "ram_pct", "disk_pct", "critical_services_down"]
EVENT_COLS = ["event_record_id", "occurred_at", "host", "log_name", "provider", "event_id", "level", "message_summary", "is_synthetic"]
ALERT_COLS = ["id", "created_at", "host", "rule_key", "fingerprint", "severity", "summary", "remediation_hint", "notified"]
FLEET_COLS = ["host", "durum", "cpu_pct", "ram_pct", "disk_pct", "down_servis", "son_olcum"]


def _build_fleet_df(metrics_df: pd.DataFrame, alerts_df: pd.DataFrame) -> pd.DataFrame:
    if metrics_df.empty:
        return pd.DataFrame(columns=FLEET_COLS)

    latest_rows = metrics_df.sort_values("collected_at").groupby("host", as_index=False).tail(1)
    sev_by_host: dict[str, set[str]] = {}
    if not alerts_df.empty:
        for host, group in alerts_df.groupby("host"):
            sev_by_host[str(host)] = set(group["severity"].astype(str).str.lower())

    records = []
    for _, row in latest_rows.sort_values("host").iterrows():
        host = str(row["host"])
        sevs = sev_by_host.get(host, set())
        down_svc = str(row["critical_services_down"] or "").strip()
        if "critical" in sevs or down_svc:
            status = "CRITICAL"
        elif "warning" in sevs or float(row["disk_pct"]) >= 85.0 or float(row["ram_pct"]) >= 85.0:
            status = "WARNING"
        else:
            status = "OK"
        records.append({
            "host": host,
            "durum": status,
            "cpu_pct": round(float(row["cpu_pct"]), 1),
            "ram_pct": round(float(row["ram_pct"]), 1),
            "disk_pct": round(float(row["disk_pct"]), 1),
            "down_servis": down_svc if down_svc else "-",
            "son_olcum": str(row["collected_at"]),
        })
    return pd.DataFrame(records, columns=FLEET_COLS)


def _build_hourly_errors_df(events_df: pd.DataFrame) -> pd.DataFrame:
    if events_df.empty:
        return pd.DataFrame(columns=["Critical", "Error", "Warning"])
    df = events_df.copy()
    df["saat"] = df["occurred_at"].astype(str).str.slice(0, 13) + ":00"
    pivot = df.pivot_table(index="saat", columns="level", values="event_record_id", aggfunc="count", fill_value=0)
    for col in ("Critical", "Error", "Warning"):
        if col not in pivot.columns:
            pivot[col] = 0
    return pivot[["Critical", "Error", "Warning"]].sort_index()


def load_dashboard_data(db_path: Path = DB_PATH, window_hours: int = 24) -> dict[str, pd.DataFrame]:
    """Load metrics, events, alerts, fleet summary, and hourly trend frames from SQLite."""
    db_path = Path(db_path)
    db_path.parent.mkdir(parents=True, exist_ok=True)
    cutoff = (datetime.now(timezone.utc) - timedelta(hours=window_hours)).strftime("%Y-%m-%dT%H:%M:%SZ")

    with closing(sqlite3.connect(db_path)) as conn:
        conn.executescript(SCHEMA_SQL)
        m_rows = conn.execute(
            "SELECT collected_at, host, cpu_pct, ram_pct, disk_pct, critical_services_down "
            "FROM system_metrics WHERE collected_at >= ? ORDER BY collected_at ASC, id ASC",
            (cutoff,),
        ).fetchall()
        e_rows = conn.execute(
            "SELECT event_record_id, occurred_at, host, log_name, provider, event_id, level, message_summary, is_synthetic "
            "FROM event_logs WHERE occurred_at >= ? ORDER BY occurred_at DESC",
            (cutoff,),
        ).fetchall()
        a_rows = conn.execute(
            "SELECT id, created_at, host, rule_key, fingerprint, severity, summary, remediation_hint, notified "
            "FROM alerts WHERE created_at >= ? ORDER BY id DESC",
            (cutoff,),
        ).fetchall()

    metrics_df = pd.DataFrame(m_rows, columns=METRIC_COLS)
    events_df = pd.DataFrame(e_rows, columns=EVENT_COLS)
    alerts_df = pd.DataFrame(a_rows, columns=ALERT_COLS)
    fleet_df = _build_fleet_df(metrics_df, alerts_df)
    hourly_errors_df = _build_hourly_errors_df(events_df)
    return {
        "metrics_df": metrics_df,
        "events_df": events_df,
        "alerts_df": alerts_df,
        "fleet_df": fleet_df,
        "hourly_errors_df": hourly_errors_df,
    }


def render_app() -> None:
    """Render the single-page default Streamlit monitoring dashboard."""
    import streamlit as st

    st.set_page_config(page_title="SysPulse | Sistem Sağlığı ve Log Analizi", layout="wide")
    st.title("SysPulse - Sistem Sağlığı ve Log Anomali Paneli")
    st.caption("Windows Event Viewer kritik olayları, kaynak kullanımı ve deterministik kök neden uyarıları.")

    active_db = Path(os.environ.get("SYSPULSE_DB_PATH", str(DB_PATH)))

    with st.sidebar:
        st.header("Kontroller")
        window_hours = st.selectbox("Zaman Penceresi (Saat)", options=[6, 24, 72], index=1)
        data = load_dashboard_data(active_db, window_hours=int(window_hours))
        hosts = sorted(set(data["fleet_df"]["host"].tolist()) | set(data["alerts_df"]["host"].tolist()))
        selected_host = st.selectbox("Sunucu / Makine", options=["Tümü"] + hosts)

        if st.button("Analizi Çalıştır"):
            res = analyzer.run_analysis(active_db, window_hours=int(window_hours))
            st.success(f"Yeni alarm: {res['created']} | Susturulan: {res['suppressed']}")
            st.rerun()

        if st.button("Sentetik Arıza Yükle"):
            with closing(sqlite3.connect(active_db)) as conn:
                with conn:
                    conn.executescript(SCHEMA_SQL)
                    simulator.seed_scenarios(conn)
            analyzer.run_analysis(active_db, window_hours=int(window_hours))
            st.rerun()

        if st.button("Sentetik Veriyi Temizle"):
            with closing(sqlite3.connect(active_db)) as conn:
                with conn:
                    conn.executescript(SCHEMA_SQL)
                    simulator.reset_synthetic(conn)
            st.rerun()

    metrics_df = data["metrics_df"]
    events_df = data["events_df"]
    alerts_df = data["alerts_df"]
    fleet_df = data["fleet_df"]

    if selected_host != "Tümü":
        metrics_view = metrics_df[metrics_df["host"] == selected_host]
        events_view = events_df[events_df["host"] == selected_host]
        alerts_view = alerts_df[alerts_df["host"] == selected_host]
        fleet_view = fleet_df[fleet_df["host"] == selected_host]
    else:
        metrics_view, events_view, alerts_view, fleet_view = metrics_df, events_df, alerts_df, fleet_df

    crit_count = int((alerts_view["severity"] == "critical").sum()) if not alerts_view.empty else 0
    warn_count = int((alerts_view["severity"] == "warning").sum()) if not alerts_view.empty else 0
    err_events = int(events_view["level"].isin(["Critical", "Error"]).sum()) if not events_view.empty else 0

    c1, c2, c3, c4 = st.columns(4)
    c1.metric("İzlenen Makine", len(fleet_view))
    c2.metric("Kritik Alarm", crit_count)
    c3.metric("Uyarı Alarmı", warn_count)
    c4.metric(f"Son {window_hours}s Critical/Error", err_events)

    st.subheader("Filo Sağlığı")
    st.dataframe(fleet_view, hide_index=True)

    col_left, col_right = st.columns(2)
    with col_left:
        st.subheader("Saatlik Hata Trendi")
        hourly_view = _build_hourly_errors_df(events_view)
        if hourly_view.empty:
            st.info("Seçilen pencerede olay kaydı yok.")
        else:
            st.bar_chart(hourly_view)

    with col_right:
        st.subheader("Kaynak Kullanımı Trendi (%)")
        if metrics_view.empty:
            st.info("Seçilen pencerede metrik kaydı yok.")
        else:
            chart_df = metrics_view.groupby("collected_at")[["cpu_pct", "ram_pct", "disk_pct"]].mean()
            st.line_chart(chart_df)

    st.subheader("Aktif Uyarılar ve İlk Müdahale Adımları")
    sev_filter = st.radio("Seviye Filtresi", options=["Tümü", "critical", "warning"], horizontal=True)
    filtered_alerts = alerts_view if sev_filter == "Tümü" else alerts_view[alerts_view["severity"] == sev_filter]
    if filtered_alerts.empty:
        st.info("Seçilen filtrede aktif uyarı bulunmuyor.")
    else:
        st.dataframe(
            filtered_alerts[["created_at", "host", "severity", "rule_key", "summary", "remediation_hint", "notified"]],
            hide_index=True,
        )

    with st.expander("Son Olay Günlüğü Kayıtları"):
        if events_view.empty:
            st.info("Olay kaydı yok.")
        else:
            st.dataframe(
                events_view[["occurred_at", "host", "log_name", "level", "event_id", "provider", "message_summary"]].head(50),
                hide_index=True,
            )

    with st.expander("İsteğe Bağlı Maskeli AI Kök Neden Özeti (PII Temizli)"):
        if alerts_view.empty:
            st.info("Özetlenecek aktif uyarı bulunmuyor.")
        else:
            options = {
                f"#{int(r['id'])} | {r['host']} | {r['rule_key']}": r.to_dict()
                for _, r in alerts_view.iterrows()
            }
            chosen_label = st.selectbox("İncelenecek Uyarı", options=list(options.keys()))
            chosen_alert = options[chosen_label]
            host_events = events_df[events_df["host"] == chosen_alert["host"]].head(5).to_dict(orient="records")
            known_hosts = fleet_df["host"].tolist()
            masked_payload = llm_advisor.build_masked_incident_payload(chosen_alert, host_events, known_hosts)

            st.caption("Dış modele gönderilecek maskelenmiş metin (sunucu adı, IP, kullanıcı adı ve e-posta temizlenir):")
            st.code(masked_payload, language="text")

            if st.button("Maskeli Özet İste"):
                ok, result = llm_advisor.summarize_incident(masked_payload)
                if ok:
                    st.success("Maskeli kök neden özeti:")
                    st.write(result)
                else:
                    st.warning(result)


if __name__ == "__main__":
    render_app()
