import html
import os
import sqlite3
from contextlib import closing
from datetime import datetime, timedelta, timezone
from pathlib import Path

import altair as alt
import pandas as pd

import analyzer
import llm_advisor
import simulator
from collector import DB_PATH, SCHEMA_SQL

METRIC_COLS = ["collected_at", "host", "cpu_pct", "ram_pct", "disk_pct", "critical_services_down"]
EVENT_COLS = ["event_record_id", "occurred_at", "host", "log_name", "provider", "event_id", "level", "message_summary", "is_synthetic"]
ALERT_COLS = ["id", "created_at", "host", "rule_key", "fingerprint", "severity", "summary", "remediation_hint", "notified"]
FLEET_COLS = ["host", "durum", "cpu_pct", "ram_pct", "disk_pct", "down_servis", "son_olcum"]

STATUS_RANK = {"CRITICAL": 0, "WARNING": 1, "HEALTHY": 2}

TEXTS = {
    "en": {
        "page_title": "SysPulse | System Health & Log Anomaly Monitor",
        "title": "SysPulse — System Health & Log Monitor",
        "subtitle": "Windows Event Viewer critical telemetry, fleet resource trends, and deterministic root-cause triage.",
        "controls": "Controls",
        "window": "Time Window (Hours)",
        "host_filter": "Server / Host",
        "all": "All",
        "run_analysis": "Run Analysis",
        "seed_demo": "Load 14-Host Demo Fleet",
        "reset_demo": "Reset Demo Data",
        "kpi_hosts": "Monitored Hosts",
        "kpi_healthy": "Healthy",
        "kpi_warning": "Warning Alerts",
        "kpi_critical": "Critical Alerts",
        "fleet_header": "Fleet Health",
        "trend_events": "24h Hourly Event Trend",
        "trend_resources": "Fleet Resource Usage (%)",
        "alerts_header": "Active Alerts & First Remediation",
        "sev_filter": "Severity Filter",
        "no_events": "No event logs in the selected window.",
        "no_metrics": "No metric records in the selected window.",
        "no_alerts": "No active alerts match the selected filter.",
        "logs_expander": "Recent Event Viewer Logs",
        "ai_expander": "Optional PII-Masked AI Root-Cause Summary",
        "ai_no_alerts": "No active alerts to summarize.",
        "ai_select": "Select Alert to Inspect",
        "ai_caption": "Scrubbed payload preview (hostnames, IPs, usernames, emails, and MACs are masked before any external call):",
        "ai_button": "Request Masked Summary",
        "ai_success": "Masked AI Root-Cause Summary:",
        "status_map": {"CRITICAL": "CRITICAL", "WARNING": "WARNING", "HEALTHY": "HEALTHY"},
        "fleet_cols": {
            "host": "Host",
            "durum": "Status",
            "cpu_pct": "CPU %",
            "ram_pct": "RAM %",
            "disk_pct": "Disk %",
            "down_servis": "Stopped Services",
            "son_olcum": "Last Check (UTC)",
        },
        "remediation_lbl": "First Action",
        "notified_yes": "Dispatched",
        "notified_no": "Pending",
    },
    "tr": {
        "page_title": "SysPulse | Sistem Sağlığı ve Log Analizi",
        "title": "SysPulse — Sistem Sağlığı ve Log Anomali Paneli",
        "subtitle": "Windows Event Viewer kritik olayları, filo kaynak trendi ve deterministik kök neden uyarıları.",
        "controls": "Kontroller",
        "window": "Zaman Penceresi (Saat)",
        "host_filter": "Sunucu / Makine",
        "all": "Tümü",
        "run_analysis": "Analizi Çalıştır",
        "seed_demo": "14 Makineli Demo Yükle",
        "reset_demo": "Demo Verisini Temizle",
        "kpi_hosts": "İzlenen Makine",
        "kpi_healthy": "Sağlıklı",
        "kpi_warning": "Uyarı Alarmı",
        "kpi_critical": "Kritik Alarm",
        "fleet_header": "Filo Sağlığı",
        "trend_events": "24s Saatlik Olay Trendi",
        "trend_resources": "Kaynak Kullanımı Trendi (%)",
        "alerts_header": "Aktif Uyarılar ve İlk Müdahale Adımları",
        "sev_filter": "Seviye Filtresi",
        "no_events": "Seçilen pencerede olay kaydı yok.",
        "no_metrics": "Seçilen pencerede metrik kaydı yok.",
        "no_alerts": "Seçilen filtrede aktif uyarı bulunmuyor.",
        "logs_expander": "Son Olay Günlüğü Kayıtları",
        "ai_expander": "İsteğe Bağlı Maskeli AI Kök Neden Özeti (PII Temizli)",
        "ai_no_alerts": "Özetlenecek aktif uyarı bulunmuyor.",
        "ai_select": "İncelenecek Uyarı",
        "ai_caption": "Dış modele gönderilecek maskelenmiş metin (sunucu adı, IP, kullanıcı adı ve e-posta temizlenir):",
        "ai_button": "Maskeli Özet İste",
        "ai_success": "Maskeli AI Kök Neden Özeti:",
        "status_map": {"CRITICAL": "KRİTİK", "WARNING": "UYARI", "HEALTHY": "SAĞLIKLI"},
        "fleet_cols": {
            "host": "Makine",
            "durum": "Durum",
            "cpu_pct": "CPU %",
            "ram_pct": "RAM %",
            "disk_pct": "Disk %",
            "down_servis": "Duran Servisler",
            "son_olcum": "Son Ölçüm (UTC)",
        },
        "remediation_lbl": "İlk Müdahale",
        "notified_yes": "İletildi",
        "notified_no": "Bekliyor",
    },
}

def _build_css() -> str:
    return """
<style>
.stApp {
    background-color: light-dark(#DCE3EC, #111214);
    background-image:
        linear-gradient(
            180deg,
            light-dark(rgba(248, 250, 252, 0.55), rgba(255, 255, 255, 0.025)) 0%,
            light-dark(rgba(203, 213, 225, 0.25), rgba(0, 0, 0, 0.14)) 100%
        ),
        linear-gradient(light-dark(rgba(15, 23, 42, 0.068), rgba(255, 255, 255, 0.055)) 1px, transparent 1px),
        linear-gradient(90deg, light-dark(rgba(15, 23, 42, 0.068), rgba(255, 255, 255, 0.055)) 1px, transparent 1px);
    background-size: 100% 100%, 28px 28px, 28px 28px;
    background-attachment: fixed;
}
header[data-testid="stHeader"] {
    background: transparent !important;
}
section[data-testid="stSidebar"] {
    background: light-dark(rgba(248, 250, 252, 0.66), rgba(22, 23, 26, 0.78));
    backdrop-filter: blur(16px);
    -webkit-backdrop-filter: blur(16px);
    border-right: 1px solid light-dark(rgba(255, 255, 255, 0.82), rgba(255, 255, 255, 0.11));
}
section[data-testid="stSidebar"] button {
    background: light-dark(rgba(255, 255, 255, 0.78), rgba(38, 40, 46, 0.85)) !important;
    border: 1px solid light-dark(rgba(148, 163, 184, 0.45), rgba(255, 255, 255, 0.18)) !important;
    color: light-dark(#0F172A, #F4F4F5) !important;
}
[data-testid="stExpander"],
[data-testid="stVegaLiteChart"],
.sp-kpi,
.sp-alert-card {
    background: light-dark(rgba(255, 255, 255, 0.62), rgba(28, 29, 33, 0.72));
    backdrop-filter: blur(14px) saturate(130%);
    -webkit-backdrop-filter: blur(14px) saturate(130%);
    border: 1px solid light-dark(rgba(255, 255, 255, 0.82), rgba(255, 255, 255, 0.13));
    border-radius: 12px;
    box-shadow:
        0 8px 24px light-dark(rgba(15, 23, 42, 0.06), rgba(0, 0, 0, 0.45)),
        inset 0 1px 0 light-dark(rgba(255, 255, 255, 0.92), rgba(255, 255, 255, 0.07));
}
[data-testid="stDataFrame"] {
    border-radius: 12px;
    overflow: hidden;
    border: 1px solid light-dark(rgba(255, 255, 255, 0.82), rgba(255, 255, 255, 0.12));
}
[data-testid="stVegaLiteChart"] {
    padding: 12px 12px 6px 12px;
    box-sizing: border-box;
    width: 100%;
    overflow: hidden;
}
[data-testid="stVegaLiteChart"] .vega-embed,
[data-testid="stVegaLiteChart"] canvas,
[data-testid="stVegaLiteChart"] svg {
    background: transparent !important;
    max-width: 100% !important;
}
.sp-kpi { padding: 14px 16px; }
.sp-kpi-label {
    font-size: 0.78rem;
    font-weight: 600;
    color: light-dark(#334155, #D4D4D8);
    margin-bottom: 4px;
    text-transform: uppercase;
    letter-spacing: 0.04em;
}
.sp-kpi-val {
    font-size: 1.9rem;
    font-weight: 700;
    color: light-dark(#0F172A, #F4F4F5);
    line-height: 1.1;
}
.sp-alert-card {
    padding: 12px 14px;
    margin-bottom: 8px;
}
.sp-alert-critical { border-left: 4px solid #DC2626 !important; }
.sp-alert-warning { border-left: 4px solid #D97706 !important; }
.sp-alert-top {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 8px;
    margin-bottom: 5px;
    font-size: 0.84rem;
}
.sp-badge {
    display: inline-block;
    padding: 2px 8px;
    border-radius: 999px;
    font-size: 0.72rem;
    font-weight: 700;
    letter-spacing: 0.04em;
    color: #FFFFFF;
}
.sp-badge-critical { background: #DC2626; }
.sp-badge-warning { background: #D97706; }
.sp-badge-healthy { background: #16A34A; }
.sp-host { font-weight: 700; color: light-dark(#0F172A, #F4F4F5); }
.sp-rule { color: light-dark(#334155, #D4D4D8); font-family: monospace; font-size: 0.78rem; }
.sp-time { color: light-dark(#64748B, #A1A1AA); margin-left: auto; font-size: 0.76rem; }
.sp-summary { color: light-dark(#0F172A, #F4F4F5); font-size: 0.88rem; margin-bottom: 3px; }
.sp-hint { color: light-dark(#334155, #D4D4D8); font-size: 0.82rem; }
</style>
"""


def _build_fleet_df(metrics_df: pd.DataFrame, alerts_df: pd.DataFrame) -> pd.DataFrame:
    if metrics_df.empty:
        return pd.DataFrame(columns=FLEET_COLS)

    latest_rows = metrics_df.sort_values("collected_at").groupby("host", as_index=False).tail(1)
    sev_by_host: dict[str, set[str]] = {}
    if not alerts_df.empty:
        for host, group in alerts_df.groupby("host"):
            sev_by_host[str(host)] = set(group["severity"].astype(str).str.lower())

    records = []
    for _, row in latest_rows.iterrows():
        host = str(row["host"])
        sevs = sev_by_host.get(host, set())
        down_svc = str(row["critical_services_down"] or "").strip()
        if "critical" in sevs or down_svc:
            status = "CRITICAL"
        elif "warning" in sevs or float(row["disk_pct"]) >= 85.0 or float(row["ram_pct"]) >= 85.0:
            status = "WARNING"
        else:
            status = "HEALTHY"
        records.append({
            "host": host,
            "durum": status,
            "cpu_pct": round(float(row["cpu_pct"]), 1),
            "ram_pct": round(float(row["ram_pct"]), 1),
            "disk_pct": round(float(row["disk_pct"]), 1),
            "down_servis": down_svc if down_svc else "-",
            "son_olcum": str(row["collected_at"]),
            "_rank": STATUS_RANK[status],
        })
    df = pd.DataFrame(records).sort_values(["_rank", "host"], ascending=[True, True]).drop(columns=["_rank"])
    return df.reset_index(drop=True)[FLEET_COLS]


def _build_hourly_errors_df(events_df: pd.DataFrame) -> pd.DataFrame:
    if events_df.empty:
        return pd.DataFrame(columns=["Critical", "Error", "Warning"])
    df = events_df.copy()
    df["hour"] = df["occurred_at"].astype(str).str.slice(0, 13) + ":00"
    pivot = df.pivot_table(index="hour", columns="level", values="event_record_id", aggfunc="count", fill_value=0)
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


def _style_transparent_chart(chart: alt.Chart) -> alt.Chart:
    label_color = "#737D8E"
    title_color = "#737D8E"
    grid_color = "rgba(148, 163, 184, 0.22)"
    domain_color = "rgba(148, 163, 184, 0.36)"
    legend_color = "#737D8E"
    return (
        chart.configure(background="transparent")
        .configure_view(fill="transparent", stroke=None)
        .configure_axis(
            gridColor=grid_color,
            domainColor=domain_color,
            tickColor=domain_color,
            labelColor=label_color,
            titleColor=title_color,
            labelFontSize=11,
        )
        .configure_legend(orient="bottom", labelColor=legend_color, title=None, labelFontSize=11, labelFontWeight=600)
    )


def _make_events_chart(hourly_df: pd.DataFrame) -> alt.Chart:
    df = hourly_df.reset_index()
    df["ts"] = pd.to_datetime(df["hour"], utc=True)
    melted = df.melt(id_vars=["hour", "ts"], value_vars=["Critical", "Error", "Warning"], var_name="Level", value_name="Count")
    melted = melted[melted["Count"] > 0].copy()
    order_map = {"Critical": 0, "Error": 1, "Warning": 2}
    melted["level_order"] = melted["Level"].map(order_map)
    chart = (
        alt.Chart(melted)
        .mark_bar(size=14)
        .encode(
            x=alt.X("ts:T", title=None, scale=alt.Scale(padding=14), axis=alt.Axis(format="%H:%M", labelAngle=0)),
            y=alt.Y("Count:Q", stack="zero", title=None, axis=alt.Axis(tickMinStep=1)),
            color=alt.Color(
                "Level:N",
                scale=alt.Scale(domain=["Critical", "Error", "Warning"], range=["#C81E1E", "#F58216", "#FACC15"]),
            ),
            order=alt.Order("level_order:Q"),
            tooltip=["hour:N", "Level:N", "Count:Q"],
        )
        .properties(height=205)
        .interactive()
    )
    return _style_transparent_chart(chart)


def _make_resources_chart(metrics_df: pd.DataFrame) -> alt.Chart:
    grouped = metrics_df.groupby("collected_at", as_index=False)[["cpu_pct", "ram_pct", "disk_pct"]].mean()
    grouped["ts"] = pd.to_datetime(grouped["collected_at"], utc=True)
    renamed = grouped.rename(columns={"cpu_pct": "CPU %", "ram_pct": "RAM %", "disk_pct": "Disk %"})
    melted = renamed.melt(id_vars=["collected_at", "ts"], value_vars=["CPU %", "RAM %", "Disk %"], var_name="Metric", value_name="Value")
    chart = (
        alt.Chart(melted)
        .mark_line(strokeWidth=2.4, point=True)
        .encode(
            x=alt.X("ts:T", title=None, axis=alt.Axis(format="%H:%M", labelAngle=0)),
            y=alt.Y("Value:Q", scale=alt.Scale(domain=[0, 100]), title=None),
            color=alt.Color(
                "Metric:N",
                scale=alt.Scale(domain=["CPU %", "RAM %", "Disk %"], range=["#3B82F6", "#EF4444", "#14B8A6"]),
            ),
            tooltip=["collected_at:N", "Metric:N", alt.Tooltip("Value:Q", format=".1f")],
        )
        .properties(height=205)
        .interactive()
    )
    return _style_transparent_chart(chart)


def _style_status_cell(val: str) -> str:
    upper = str(val).upper()
    if upper in ("CRITICAL", "KRİTİK"):
        return "background-color: rgba(220, 38, 38, 0.18); color: #EF4444; font-weight: 700;"
    if upper in ("WARNING", "UYARI"):
        return "background-color: rgba(217, 119, 6, 0.18); color: #D97706; font-weight: 700;"
    return "background-color: rgba(22, 163, 74, 0.18); color: #16A34A; font-weight: 700;"


def _render_kpi_card(col, label: str, value: int, accent: str) -> None:
    col.markdown(
        f"<div class='sp-kpi' style='border-top: 3px solid {accent};'>"
        f"<div class='sp-kpi-label'>{html.escape(label)}</div>"
        f"<div class='sp-kpi-val'>{value}</div>"
        f"</div>",
        unsafe_allow_html=True,
    )


def _render_alert_card(row: dict, t: dict) -> str:
    sev = str(row["severity"]).lower()
    is_crit = sev == "critical"
    card_cls = "sp-alert-critical" if is_crit else "sp-alert-warning"
    badge_cls = "sp-badge-critical" if is_crit else "sp-badge-warning"
    badge_lbl = t["status_map"]["CRITICAL"] if is_crit else t["status_map"]["WARNING"]
    notif_lbl = t["notified_yes"] if int(row["notified"]) == 1 else t["notified_no"]

    return (
        f"<div class='sp-alert-card {card_cls}'>"
        f"<div class='sp-alert-top'>"
        f"<span class='sp-badge {badge_cls}'>{html.escape(badge_lbl)}</span>"
        f"<span class='sp-host'>{html.escape(str(row['host']))}</span>"
        f"<span class='sp-rule'>{html.escape(str(row['rule_key']))}</span>"
        f"<span class='sp-time'>{html.escape(str(row['created_at']))} · {html.escape(notif_lbl)}</span>"
        f"</div>"
        f"<div class='sp-summary'>{html.escape(str(row['summary']))}</div>"
        f"<div class='sp-hint'><strong>{html.escape(t['remediation_lbl'])}:</strong> {html.escape(str(row['remediation_hint']))}</div>"
        f"</div>"
    )


def render_app() -> None:
    """Render the single-page frosted-glass Streamlit monitoring dashboard."""
    import streamlit as st

    default_lang = "tr" if os.environ.get("SYSPULSE_LANG", "en").lower() == "tr" else "en"
    if "lang" not in st.session_state:
        st.session_state["lang"] = default_lang
    lang = st.session_state["lang"]
    t = TEXTS[lang]

    st.set_page_config(page_title=t["page_title"], layout="wide")
    st.markdown(_build_css(), unsafe_allow_html=True)

    active_db = Path(os.environ.get("SYSPULSE_DB_PATH", str(DB_PATH)))

    with st.sidebar:
        st.header("SysPulse")
        st.subheader(t["controls"])
        window_hours = st.selectbox(t["window"], options=[6, 24, 72], index=1)
        data = load_dashboard_data(active_db, window_hours=int(window_hours))
        hosts = sorted(set(data["fleet_df"]["host"].tolist()) | set(data["alerts_df"]["host"].tolist()))
        selected_host = st.selectbox(t["host_filter"], options=[t["all"]] + hosts)

        if st.button(t["run_analysis"]):
            res = analyzer.run_analysis(active_db, window_hours=int(window_hours), lang=lang)
            st.success(f"+{res['created']} / cooldown: {res['suppressed']}")
            st.rerun()

        if st.button(t["seed_demo"]):
            with closing(sqlite3.connect(active_db)) as conn:
                with conn:
                    conn.executescript(SCHEMA_SQL)
                    simulator.seed_scenarios(conn)
            analyzer.run_analysis(active_db, window_hours=int(window_hours), lang=lang)
            st.rerun()

        if st.button(t["reset_demo"]):
            with closing(sqlite3.connect(active_db)) as conn:
                with conn:
                    conn.executescript(SCHEMA_SQL)
                    simulator.reset_synthetic(conn)
            st.rerun()

        st.markdown("<div style='height: 16px;'></div>", unsafe_allow_html=True)
        settings_lbl = "Settings" if lang == "en" else "Ayarlar"
        with st.expander(settings_lbl, expanded=False):
            choice = st.selectbox(
                "Language / Dil",
                options=["English", "Türkçe"],
                index=1 if lang == "tr" else 0,
            )
            new_lang = "tr" if choice == "Türkçe" else "en"
            if new_lang != lang:
                st.session_state["lang"] = new_lang
                st.rerun()

    st.title(t["title"])
    st.caption(t["subtitle"])

    metrics_df = data["metrics_df"]
    events_df = data["events_df"]
    alerts_df = data["alerts_df"]
    fleet_df = data["fleet_df"]

    if selected_host != t["all"]:
        metrics_view = metrics_df[metrics_df["host"] == selected_host]
        events_view = events_df[events_df["host"] == selected_host]
        alerts_view = alerts_df[alerts_df["host"] == selected_host]
        fleet_view = fleet_df[fleet_df["host"] == selected_host]
    else:
        metrics_view, events_view, alerts_view, fleet_view = metrics_df, events_df, alerts_df, fleet_df

    healthy_count = int((fleet_view["durum"] == "HEALTHY").sum()) if not fleet_view.empty else 0
    crit_count = int((alerts_view["severity"] == "critical").sum()) if not alerts_view.empty else 0
    warn_count = int((alerts_view["severity"] == "warning").sum()) if not alerts_view.empty else 0

    c1, c2, c3, c4 = st.columns(4)
    _render_kpi_card(c1, t["kpi_hosts"], len(fleet_view), "#3B82F6")
    _render_kpi_card(c2, t["kpi_healthy"], healthy_count, "#16A34A")
    _render_kpi_card(c3, t["kpi_warning"], warn_count, "#D97706")
    _render_kpi_card(c4, t["kpi_critical"], crit_count, "#DC2626")

    st.markdown("<div style='height: 10px;'></div>", unsafe_allow_html=True)
    st.subheader(t["fleet_header"])
    fleet_display = fleet_view.copy()
    fleet_display["durum"] = fleet_display["durum"].map(t["status_map"]).fillna(fleet_display["durum"])
    fleet_display = fleet_display.rename(columns=t["fleet_cols"])
    status_col_name = t["fleet_cols"]["durum"]
    num_fmt = {
        t["fleet_cols"]["cpu_pct"]: "{:.1f}",
        t["fleet_cols"]["ram_pct"]: "{:.1f}",
        t["fleet_cols"]["disk_pct"]: "{:.1f}",
    }
    st.dataframe(
        fleet_display.style.format(num_fmt).map(_style_status_cell, subset=[status_col_name]),
        hide_index=True,
        height=225,
    )

    col_left, col_right = st.columns(2)
    with col_left:
        st.subheader(t["trend_events"])
        hourly_view = _build_hourly_errors_df(events_view)
        if hourly_view.empty:
            st.info(t["no_events"])
        else:
            st.altair_chart(_make_events_chart(hourly_view), theme=None, width="stretch")

    with col_right:
        st.subheader(t["trend_resources"])
        if metrics_view.empty:
            st.info(t["no_metrics"])
        else:
            st.altair_chart(_make_resources_chart(metrics_view), theme=None, width="stretch")

    st.subheader(t["alerts_header"])
    sev_filter = st.radio(t["sev_filter"], options=[t["all"], "critical", "warning"], horizontal=True)
    filtered_alerts = alerts_view if sev_filter == t["all"] else alerts_view[alerts_view["severity"] == sev_filter]
    if filtered_alerts.empty:
        st.info(t["no_alerts"])
    else:
        cards_html = "".join(_render_alert_card(r.to_dict(), t) for _, r in filtered_alerts.head(8).iterrows())
        st.markdown(cards_html, unsafe_allow_html=True)

    with st.expander(t["logs_expander"]):
        if events_view.empty:
            st.info(t["no_events"])
        else:
            st.dataframe(
                events_view[["occurred_at", "host", "log_name", "level", "event_id", "provider", "message_summary"]].head(50),
                hide_index=True,
            )

    with st.expander(t["ai_expander"]):
        if alerts_view.empty:
            st.info(t["ai_no_alerts"])
        else:
            options = {
                f"#{int(r['id'])} | {r['host']} | {r['rule_key']}": r.to_dict()
                for _, r in alerts_view.iterrows()
            }
            chosen_label = st.selectbox(t["ai_select"], options=list(options.keys()))
            chosen_alert = options[chosen_label]
            host_events = events_df[events_df["host"] == chosen_alert["host"]].head(5).to_dict(orient="records")
            known_hosts = fleet_df["host"].tolist()
            masked_payload = llm_advisor.build_masked_incident_payload(chosen_alert, host_events, known_hosts, lang=lang)

            st.caption(t["ai_caption"])
            st.code(masked_payload, language="text")

            if st.button(t["ai_button"]):
                ok, result = llm_advisor.summarize_incident(masked_payload, lang=lang)
                if ok:
                    st.success(t["ai_success"])
                    st.write(result)
                else:
                    st.warning(result)


if __name__ == "__main__":
    render_app()
