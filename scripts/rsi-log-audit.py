#!/usr/bin/env python3
"""Read-only RSI audit for a live or snapshotted Wrath data directory.

Checks recorder.db integrity, duplicate/churn rates, adaptive_lighting override
bounds, integration freshness, and errors.jsonl spam. Exits non-zero under
--strict when any invariant fails.
"""

import argparse
import collections
import datetime
import json
import os
import sqlite3
import sys
import urllib.request

NS = 1_000_000_000


def fmt_ts(ns):
    if not ns:
        return "never"
    return datetime.datetime.fromtimestamp(ns / NS, datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def audit(data_dir, window_hours, url, token, strict):
    now_s = datetime.datetime.now(datetime.timezone.utc).timestamp()
    since_ns = int((now_s - window_hours * 3600) * NS)
    since_iso = datetime.datetime.fromtimestamp(now_s - window_hours * 3600, datetime.timezone.utc).isoformat()
    failures = []
    report = {"window_hours": window_hours, "checked_at": fmt_ts(int(now_s * NS)), "failures": failures}

    rec_path = os.path.join(data_dir, "recorder.db")
    if os.path.exists(rec_path):
        r = sqlite3.connect(f"file:{rec_path}?mode=ro", uri=True)
        tot = r.execute("SELECT count(*) FROM recorded_events").fetchone()[0]
        win = r.execute("SELECT count(*) FROM recorded_events WHERE timestamp_ns >= ?", (since_ns,)).fetchone()[0]
        wrapped = r.execute(
            "SELECT count(*) FROM recorded_events WHERE json_type(event_json,'$.event')='object' AND json_type(event_json,'$.schema') IS NULL"
        ).fetchone()[0]
        bad_tid = r.execute(
            "SELECT count(*) FROM recorded_events WHERE thing_id != '' AND instr(thing_id,'#')=0"
        ).fetchone()[0]
        top = r.execute(
            "SELECT schema_name, count(*) FROM recorded_events WHERE timestamp_ns >= ? GROUP BY schema_name ORDER BY count(*) DESC LIMIT 8",
            (since_ns,),
        ).fetchall()
        dups = r.execute(
            "SELECT schema_name, path, count(*)-count(distinct timestamp_ns) AS d FROM recorded_events WHERE timestamp_ns >= ? GROUP BY schema_name, path HAVING d > 0 ORDER BY d DESC LIMIT 8",
            (since_ns,),
        ).fetchall()
        pc = r.execute("PRAGMA page_count").fetchone()[0]
        ps = r.execute("PRAGMA page_size").fetchone()[0]
        size_mib = round((pc * ps) / 1048576, 1)
        report["recorder"] = {
            "total": tot,
            "window_events": win,
            "events_per_hour": round(win / max(window_hours, 0.01), 1),
            "size_mib": size_mib,
            "wrapped_events": wrapped,
            "bad_thing_ids": bad_tid,
            "top_schemas": top,
            "same_ns_dups": dups,
        }
        if wrapped > 0:
            failures.append(f"recorder.db has {wrapped} SSE-wrapped event_json rows")
        if bad_tid > 0:
            failures.append(f"recorder.db has {bad_tid} thing_id rows missing #<gen>")
        for sc, path, d in dups:
            if sc in ("sun@1", "adaptive_lighting.zone@1") and d > 5:
                failures.append(f"{sc} on {path} has {d} same-ns duplicates in {window_hours}h")

        # Freshness of schemas that have ever emitted in this DB (skipping integrations not configured)
        fresh = {}
        for sc, max_age_s in (("cover@1", 900), ("thermostat@1", 1800), ("sun@1", 300), ("weather@1", 7200)):
            last_ns = r.execute("SELECT max(timestamp_ns) FROM recorded_events WHERE schema_name=?", (sc,)).fetchone()[0]
            if last_ns:
                age_s = int(now_s - last_ns / NS)
                fresh[sc] = {"last": fmt_ts(last_ns), "age_s": age_s}
                if age_s > max_age_s:
                    failures.append(f"{sc} stale ({age_s}s old > {max_age_s}s, last={fmt_ts(last_ns)})")
        report["freshness"] = fresh
        r.close()

    # errors.jsonl check
    err_path = os.path.join(data_dir, "logs", "errors.jsonl")
    if os.path.exists(err_path):
        ctr = collections.Counter()
        for line in open(err_path, errors="replace"):
            line = line.strip()
            if not line:
                continue
            try:
                o = json.loads(line)
            except Exception:
                continue
            if o.get("timestamp", "") >= since_iso:
                ctr[(o.get("level", ""), o.get("target", ""), o.get("message", ""))] += 1
        top_errs = [{"count": n, "level": k[0], "target": k[1], "message": k[2]} for k, n in ctr.most_common(10)]
        total_errs = sum(ctr.values())
        report["errors_jsonl"] = {"window_total": total_errs, "top": top_errs}
        for item in top_errs:
            if item["count"] >= 5:
                failures.append(f"repeated log ({item['count']}x) [{item['level']}] {item['target']}: {item['message'][:80]}")

    # Optional live HTTP check (adaptive_lighting override bounds + integration states)
    if url:
        if not token:
            tp = os.path.join(data_dir, "access-token")
            if os.path.exists(tp):
                token = open(tp).read().strip()
        if token:
            def get_json(path):
                req = urllib.request.Request(url.rstrip("/") + path, headers={"Authorization": f"Bearer {token}"})
                with urllib.request.urlopen(req, timeout=5) as resp:
                    return json.loads(resp.read())

            ints = get_json("/v1/integrations").get("integrations", [])
            bad_ints = [x for x in ints if x.get("state") != "running"]
            report["integrations"] = {"running": len(ints) - len(bad_ints), "total": len(ints), "non_running": bad_ints}
            if bad_ints:
                failures.append(f"non-running integrations: {[(x['id'], x.get('state')) for x in bad_ints]}")
            devs = get_json("/v1/devices").get("devices", [])
            for d in devs:
                if d.get("integration") == "adaptive_lighting":
                    st = d.get("state") or {}
                    lc = st.get("light_count", 0)
                    ov = st.get("overridden_lights", 0)
                    if lc > 0 and ov > lc:
                        failures.append(f"adaptive_lighting {d.get('name')} overridden_lights={ov} > light_count={lc}")

    print(json.dumps(report, indent=2))
    print(f"METRIC window_events={report.get('recorder',{}).get('window_events',-1)}")
    print(f"METRIC events_per_hour={report.get('recorder',{}).get('events_per_hour',-1)}")
    print(f"METRIC window_errors={report.get('errors_jsonl',{}).get('window_total',-1)}")
    print(f"METRIC failures={len(failures)}")
    return 1 if (strict and failures) else 0


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--data-dir", default="/var/lib/wrath")
    ap.add_argument("--window-hours", type=float, default=6.0)
    ap.add_argument("--url", default="")
    ap.add_argument("--token", default="")
    ap.add_argument("--strict", action="store_true")
    args = ap.parse_args()
    sys.exit(audit(args.data_dir, args.window_hours, args.url, args.token, args.strict))


if __name__ == "__main__":
    main()