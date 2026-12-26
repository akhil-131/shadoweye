import { useCallback, useEffect, useState } from "react";

import { apiFetch } from "../api/client";
import type {
  SecurityEventItem,
  SecurityEventsPage,
  ThreatDetectionItem,
} from "../types";

type SeverityFilter = "all" | "critical" | "high" | "medium" | "low";

function severityBadge(severity: string): string {
  switch (severity) {
    case "critical":
      return "border-rose-500/50 bg-rose-500/20 text-rose-200";
    case "high":
      return "border-orange-500/40 bg-orange-500/15 text-orange-300";
    case "medium":
      return "border-amber-500/40 bg-amber-500/15 text-amber-300";
    default:
      return "border-sky-500/30 bg-sky-500/15 text-sky-300";
  }
}

export default function SecurityEventsPanel({
  refreshSignal,
}: {
  refreshSignal: number;
}) {
  const [severity, setSeverity] = useState<SeverityFilter>("all");
  const [events, setEvents] = useState<SecurityEventItem[]>([]);
  const [eventsTotal, setEventsTotal] = useState(0);
  const [threats, setThreats] = useState<ThreatDetectionItem[]>([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const loadData = useCallback(
    async (sevOverride?: SeverityFilter) => {
      const active = sevOverride ?? severity;
      setLoading(true);
      setError(null);
      try {
        const params = new URLSearchParams({ limit: "50" });
        if (active !== "all") params.set("severity", active);

        const [evRes, thRes] = await Promise.all([
          apiFetch(`/api/v1/security/events?${params.toString()}`),
          apiFetch("/api/v1/gateway/threats?limit=50"),
        ]);
        if (!evRes.ok) {
          throw new Error(`HTTP ${evRes.status} loading security events`);
        }
        const evData = (await evRes.json()) as SecurityEventsPage;
        setEvents(evData.items);
        setEventsTotal(evData.total);

        if (thRes.ok) {
          setThreats((await thRes.json()) as ThreatDetectionItem[]);
        }
      } catch (err) {
        setError(
          err instanceof Error ? err.message : "Failed to load security data."
        );
      } finally {
        setLoading(false);
      }
    },
    [severity]
  );

  useEffect(() => {
    void loadData();
  }, [loadData, refreshSignal]);

  return (
    <div className="space-y-6">
      {/* Security Events Feed */}
      <section className="rounded-xl border border-slate-800 bg-slate-900/70 p-4">
        <div className="mb-3 flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2">
            <h3 className="text-sm font-semibold text-slate-100">
              Security Events Feed
            </h3>
            <span className="rounded-full border border-slate-700 bg-slate-800 px-2 py-0.5 text-[10px] font-semibold text-slate-300">
              {eventsTotal}
            </span>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <div className="inline-flex overflow-hidden rounded-lg border border-slate-700 text-[11px]">
              {(["all", "critical", "high", "medium", "low"] as const).map(
                (opt) => (
                  <button
                    key={opt}
                    type="button"
                    onClick={() => {
                      setSeverity(opt);
                      void loadData(opt);
                    }}
                    className={`px-2.5 py-1 capitalize transition ${
                      severity === opt
                        ? "bg-sky-600 font-semibold text-white"
                        : "bg-slate-800 text-slate-300 hover:bg-slate-700"
                    }`}
                  >
                    {opt}
                  </button>
                )
              )}
            </div>
            <button
              type="button"
              onClick={() => void loadData()}
              disabled={loading}
              className="rounded border border-slate-700 bg-slate-800 px-2.5 py-1 text-[11px] text-slate-200 hover:bg-slate-700 disabled:opacity-50"
            >
              {loading ? "Loading..." : "Refresh"}
            </button>
          </div>
        </div>

        {error && (
          <div className="mb-3 rounded-lg border border-rose-500/30 bg-rose-500/10 p-2.5 text-xs text-rose-200">
            {error}
          </div>
        )}

        {events.length === 0 ? (
          <p className="rounded-lg border border-dashed border-slate-800 p-4 text-center text-xs text-slate-500">
            No security events matching filter <strong>{severity}</strong>.
          </p>
        ) : (
          <ul className="space-y-2.5">
            {events.map((ev) => (
              <li
                key={ev.id}
                className="rounded-lg border border-slate-800 bg-slate-950/70 p-3 text-xs"
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex flex-wrap items-center gap-2">
                    <span
                      className={`rounded-full border px-2 py-0.5 text-[10px] font-bold uppercase ${severityBadge(
                        ev.severity
                      )}`}
                    >
                      {ev.severity}
                    </span>
                    <code className="text-[11px] font-semibold text-sky-300">
                      {ev.event_type}
                    </code>
                    {ev.tool_name && (
                      <span className="font-mono text-[10px] text-slate-400">
                        tool: {ev.tool_name}
                      </span>
                    )}
                  </div>
                  <span className="font-mono text-[10px] text-slate-400">
                    risk {ev.risk_score.toFixed(2)} &middot;{" "}
                    {new Date(ev.created_at).toLocaleString()}
                  </span>
                </div>
                <p className="mt-1.5 text-xs text-slate-200">{ev.message}</p>
              </li>
            ))}
          </ul>
        )}
      </section>

      {/* ML Threat Detections Table */}
      <section className="rounded-xl border border-slate-800 bg-slate-900/70 p-4">
        <div className="mb-3 flex items-center justify-between">
          <h3 className="text-sm font-semibold text-slate-100">
            ML Threat Detections ({threats.length})
          </h3>
        </div>
        {threats.length === 0 ? (
          <p className="rounded-lg border border-dashed border-slate-800 p-4 text-center text-xs text-slate-500">
            No ML threat detection rows yet.
          </p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full border-collapse text-left text-xs">
              <thead>
                <tr className="border-b border-slate-800 text-[10px] uppercase tracking-wider text-slate-400">
                  <th className="py-2 pr-3">Time</th>
                  <th className="py-2 pr-3">Stage</th>
                  <th className="py-2 pr-3">Detector</th>
                  <th className="py-2 pr-3">Flagged</th>
                  <th className="py-2 pr-3">ML Prob</th>
                  <th className="py-2 pr-3">Risk</th>
                  <th className="py-2 pr-3">Latency</th>
                  <th className="py-2 pr-3">Indicators</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {threats.map((t) => (
                  <tr key={t.id} className="hover:bg-slate-800/30">
                    <td className="whitespace-nowrap py-2 pr-3 text-[11px] text-slate-400">
                      {new Date(t.created_at).toLocaleString()}
                    </td>
                    <td className="whitespace-nowrap py-2 pr-3 font-mono text-[11px] text-slate-300">
                      {t.scan_stage}
                    </td>
                    <td className="whitespace-nowrap py-2 pr-3 font-mono text-[10px] text-slate-400">
                      {t.detector_type}
                    </td>
                    <td className="whitespace-nowrap py-2 pr-3">
                      <span
                        className={`rounded-full border px-2 py-0.5 text-[10px] font-bold uppercase ${
                          t.is_flagged
                            ? "border-rose-500/40 bg-rose-500/15 text-rose-300"
                            : "border-emerald-500/30 bg-emerald-500/15 text-emerald-300"
                        }`}
                      >
                        {t.is_flagged ? "FLAGGED" : "CLEAN"}
                      </span>
                    </td>
                    <td className="whitespace-nowrap py-2 pr-3 font-mono text-[11px] text-slate-200">
                      {(t.ml_probability * 100).toFixed(1)}%
                    </td>
                    <td className="whitespace-nowrap py-2 pr-3 font-mono text-[11px] text-slate-200">
                      {t.combined_risk_score.toFixed(2)}
                    </td>
                    <td className="whitespace-nowrap py-2 pr-3 font-mono text-[11px] text-slate-400">
                      {t.inference_latency_ms.toFixed(2)} ms
                    </td>
                    <td className="py-2 pr-3">
                      <div className="flex flex-wrap gap-1">
                        {t.matched_indicators.length === 0 ? (
                          <span className="text-[10px] text-slate-500">—</span>
                        ) : (
                          t.matched_indicators.map((ind) => (
                            <span
                              key={ind}
                              className="rounded border border-rose-500/25 bg-rose-500/10 px-1.5 py-0.5 font-mono text-[10px] text-rose-200"
                            >
                              {ind}
                            </span>
                          ))
                        )}
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  );
}
