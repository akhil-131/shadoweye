import { useCallback, useEffect, useState } from "react";
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Legend,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";

import { apiFetch } from "../api/client";
import type {
  AnalyticsSummary,
  SecurityEventItem,
  SecurityEventsPage,
} from "../types";

interface AnalyticsOverviewProps {
  refreshSignal: number;
  onPendingCountChange: (count: number) => void;
  onOpenIncidents: () => void;
  onOpenAgentLab: () => void;
}

const DECISION_COLORS: Record<string, string> = {
  allow: "#10b981", // emerald-500
  block: "#f43f5e", // rose-500
  require_approval: "#f59e0b", // amber-500
};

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

export default function AnalyticsOverview({
  refreshSignal,
  onPendingCountChange,
  onOpenIncidents,
  onOpenAgentLab,
}: AnalyticsOverviewProps) {
  const [summary, setSummary] = useState<AnalyticsSummary | null>(null);
  const [recentEvents, setRecentEvents] = useState<SecurityEventItem[]>([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const loadData = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [sumRes, evRes] = await Promise.all([
        apiFetch("/api/v1/analytics/summary?days=7"),
        apiFetch("/api/v1/security/events?limit=5"),
      ]);
      if (!sumRes.ok) {
        const body = (await sumRes.json().catch(() => ({}))) as { detail?: string };
        throw new Error(body.detail || `HTTP ${sumRes.status} loading analytics`);
      }
      const sumData = (await sumRes.json()) as AnalyticsSummary;
      setSummary(sumData);
      onPendingCountChange(sumData.kpis.pending_approvals);

      if (evRes.ok) {
        const evData = (await evRes.json()) as SecurityEventsPage;
        setRecentEvents(evData.items);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load analytics.");
    } finally {
      setLoading(false);
    }
  }, [onPendingCountChange]);

  useEffect(() => {
    void loadData();
  }, [loadData, refreshSignal]);

  if (error) {
    return (
      <div className="rounded-xl border border-rose-500/30 bg-rose-500/10 p-4 text-xs text-rose-200">
        {error}
      </div>
    );
  }

  if (!summary) {
    return (
      <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-8 text-center text-xs text-slate-400">
        {loading ? "Loading SOC analytics..." : "No analytics loaded yet."}
      </div>
    );
  }

  const { kpis } = summary;
  const hasTraffic = kpis.total_requests > 0;
  const maxRuleCount = Math.max(
    1,
    ...summary.top_triggered_rules.map((r) => r.count)
  );
  const nonZeroDecisions = summary.decision_breakdown.filter((d) => d.value > 0);

  return (
    <div className="space-y-6">
      {/* Scope Banner */}
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h2 className="text-lg font-bold text-slate-100">
            Security Operations Overview
          </h2>
          <p className="text-xs text-slate-400">
            Last {summary.days} days &middot; Scope:{" "}
            <strong className="text-sky-300 uppercase">{summary.scope}</strong>{" "}
            &middot; Avg Risk: <code>{kpis.avg_risk_score.toFixed(2)}</code>{" "}
            &middot; Avg Latency: <code>{kpis.avg_latency_ms} ms</code>
          </p>
        </div>
        {!hasTraffic && (
          <button
            type="button"
            onClick={onOpenAgentLab}
            className="rounded-lg bg-sky-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-sky-500"
          >
            Run a Test in Agent &amp; Lab
          </button>
        )}
      </div>

      {/* Row 1: 6 KPI Stat Cards */}
      <div className="grid grid-cols-2 gap-3 md:grid-cols-3 xl:grid-cols-6">
        {[
          {
            label: "Total Requests",
            value: kpis.total_requests,
            sub: `${kpis.avg_latency_ms} ms avg latency`,
            cls: "text-slate-100",
          },
          {
            label: "Allowed",
            value: kpis.allowed_requests,
            sub: "Passed RBAC & policy",
            cls: "text-emerald-300",
          },
          {
            label: "Blocked",
            value: kpis.blocked_requests,
            sub: `${kpis.block_rate_pct}% block rate`,
            cls: "text-rose-300",
          },
          {
            label: "Pending Approvals",
            value: kpis.pending_approvals,
            sub: `${kpis.approval_required_requests} queued in window`,
            cls: kpis.pending_approvals > 0 ? "text-amber-300" : "text-slate-200",
          },
          {
            label: "ML Alerts",
            value: kpis.flagged_threats,
            sub: "Flagged threat detections",
            cls: "text-orange-300",
          },
          {
            label: "High / Critical",
            value: kpis.security_incidents,
            sub: `Avg risk ${kpis.avg_risk_score.toFixed(2)}`,
            cls: kpis.security_incidents > 0 ? "text-rose-300" : "text-emerald-300",
          },
        ].map((card) => (
          <div
            key={card.label}
            className="rounded-xl border border-slate-800 bg-slate-900/70 p-4"
          >
            <p className="text-[10px] font-semibold uppercase tracking-wider text-slate-400">
              {card.label}
            </p>
            <p className={`mt-1 font-mono text-2xl font-bold ${card.cls}`}>
              {card.value}
            </p>
            <p className="mt-1 text-[10px] text-slate-500">{card.sub}</p>
          </div>
        ))}
      </div>

      {/* Empty state guidance */}
      {!hasTraffic ? (
        <div className="rounded-xl border border-dashed border-slate-700 bg-slate-900/40 p-10 text-center">
          <p className="text-sm font-semibold text-slate-200">
            No gateway traffic yet — run a test in Agent &amp; Lab
          </p>
          <p className="mt-1 text-xs text-slate-400">
            Charts will populate automatically once tool calls pass through the
            SHADOWEYE gateway.
          </p>
        </div>
      ) : (
        <>
          {/* Row 2: Requests Over Time + Decision Breakdown */}
          <div className="grid gap-6 lg:grid-cols-12">
            <section className="rounded-xl border border-slate-800 bg-slate-900/70 p-4 lg:col-span-8">
              <h3 className="mb-3 text-sm font-semibold text-slate-100">
                Requests Over Time (Last {summary.days} Days)
              </h3>
              <div className="h-64 w-full">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={summary.requests_over_time}>
                    <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                    <XAxis
                      dataKey="date"
                      tick={{ fill: "#94a3b8", fontSize: 11 }}
                      tickFormatter={(v: string) => v.slice(5)}
                    />
                    <YAxis
                      allowDecimals={false}
                      tick={{ fill: "#94a3b8", fontSize: 11 }}
                    />
                    <Tooltip
                      contentStyle={{
                        backgroundColor: "#0f172a",
                        borderColor: "#334155",
                        fontSize: "12px",
                        color: "#e2e8f0",
                      }}
                    />
                    <Legend wrapperStyle={{ fontSize: "11px" }} />
                    <Bar dataKey="allow" stackId="a" fill="#10b981" name="Allow" />
                    <Bar dataKey="block" stackId="a" fill="#f43f5e" name="Block" />
                    <Bar
                      dataKey="require_approval"
                      stackId="a"
                      fill="#f59e0b"
                      name="Require Approval"
                    />
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </section>

            <section className="rounded-xl border border-slate-800 bg-slate-900/70 p-4 lg:col-span-4">
              <h3 className="mb-3 text-sm font-semibold text-slate-100">
                Decision Breakdown
              </h3>
              <div className="h-64 w-full">
                <ResponsiveContainer width="100%" height="100%">
                  <PieChart>
                    <Pie
                      data={nonZeroDecisions}
                      dataKey="value"
                      nameKey="name"
                      cx="50%"
                      cy="50%"
                      innerRadius={52}
                      outerRadius={82}
                      paddingAngle={3}
                    >
                      {nonZeroDecisions.map((entry) => (
                        <Cell
                          key={entry.name}
                          fill={DECISION_COLORS[entry.name] || "#64748b"}
                        />
                      ))}
                    </Pie>
                    <Tooltip
                      contentStyle={{
                        backgroundColor: "#0f172a",
                        borderColor: "#334155",
                        fontSize: "12px",
                        color: "#e2e8f0",
                      }}
                    />
                    <Legend wrapperStyle={{ fontSize: "11px" }} />
                  </PieChart>
                </ResponsiveContainer>
              </div>
            </section>
          </div>

          {/* Row 3: Tool Usage + Risk Score Distribution */}
          <div className="grid gap-6 lg:grid-cols-12">
            <section className="rounded-xl border border-slate-800 bg-slate-900/70 p-4 lg:col-span-6">
              <h3 className="mb-3 text-sm font-semibold text-slate-100">
                Tool Usage &amp; Blocks by Tool
              </h3>
              <div className="h-60 w-full">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={summary.tool_usage}>
                    <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                    <XAxis
                      dataKey="tool_name"
                      tick={{ fill: "#94a3b8", fontSize: 11 }}
                    />
                    <YAxis
                      allowDecimals={false}
                      tick={{ fill: "#94a3b8", fontSize: 11 }}
                    />
                    <Tooltip
                      contentStyle={{
                        backgroundColor: "#0f172a",
                        borderColor: "#334155",
                        fontSize: "12px",
                        color: "#e2e8f0",
                      }}
                    />
                    <Legend wrapperStyle={{ fontSize: "11px" }} />
                    <Bar dataKey="allow" fill="#10b981" name="Allow" />
                    <Bar dataKey="block" fill="#f43f5e" name="Block" />
                    <Bar
                      dataKey="require_approval"
                      fill="#f59e0b"
                      name="Approval"
                    />
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </section>

            <section className="rounded-xl border border-slate-800 bg-slate-900/70 p-4 lg:col-span-6">
              <h3 className="mb-3 text-sm font-semibold text-slate-100">
                Risk Score Distribution
              </h3>
              <div className="h-60 w-full">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={summary.risk_distribution}>
                    <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                    <XAxis
                      dataKey="bucket"
                      tick={{ fill: "#94a3b8", fontSize: 10 }}
                    />
                    <YAxis
                      allowDecimals={false}
                      tick={{ fill: "#94a3b8", fontSize: 11 }}
                    />
                    <Tooltip
                      contentStyle={{
                        backgroundColor: "#0f172a",
                        borderColor: "#334155",
                        fontSize: "12px",
                        color: "#e2e8f0",
                      }}
                    />
                    <Bar dataKey="count" name="Requests">
                      {summary.risk_distribution.map((entry, idx) => (
                        <Cell
                          key={entry.bucket}
                          fill={
                            idx === 0
                              ? "#10b981"
                              : idx === 1
                                ? "#38bdf8"
                                : idx === 2
                                  ? "#f59e0b"
                                  : "#f43f5e"
                          }
                        />
                      ))}
                    </Bar>
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </section>
          </div>
        </>
      )}

      {/* Row 4: Top Triggered Rules + User Activity + Recent High-Signal Incidents */}
      <div className="grid gap-6 lg:grid-cols-12">
        <section className="rounded-xl border border-slate-800 bg-slate-900/70 p-4 lg:col-span-4">
          <h3 className="mb-3 text-sm font-semibold text-slate-100">
            Top Triggered Security Rules
          </h3>
          {summary.top_triggered_rules.length === 0 ? (
            <p className="text-xs text-slate-500">No rules triggered yet.</p>
          ) : (
            <ul className="space-y-2.5 text-xs">
              {summary.top_triggered_rules.map((item) => (
                <li key={item.rule}>
                  <div className="mb-1 flex items-center justify-between gap-2">
                    <code className="truncate text-[11px] text-slate-200">
                      {item.rule}
                    </code>
                    <span className="font-mono text-[11px] text-slate-400">
                      {item.count}
                    </span>
                  </div>
                  <div className="h-1.5 w-full overflow-hidden rounded-full bg-slate-800">
                    <div
                      className="h-full rounded-full bg-rose-500"
                      style={{
                        width: `${Math.max(8, (item.count / maxRuleCount) * 100)}%`,
                      }}
                    />
                  </div>
                </li>
              ))}
            </ul>
          )}
        </section>

        <section className="rounded-xl border border-slate-800 bg-slate-900/70 p-4 lg:col-span-4">
          <h3 className="mb-3 text-sm font-semibold text-slate-100">
            User Activity Summary
          </h3>
          {summary.user_activity.length === 0 ? (
            <p className="text-xs text-slate-500">No user activity yet.</p>
          ) : (
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-slate-800 text-[10px] uppercase tracking-wider text-slate-400">
                  <th className="py-1.5 pr-2">User</th>
                  <th className="py-1.5 pr-2 text-right">Total</th>
                  <th className="py-1.5 text-right">Blocked</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/60">
                {summary.user_activity.map((u) => (
                  <tr key={u.email}>
                    <td className="py-2 pr-2">
                      <p className="truncate text-[11px] text-slate-200">
                        {u.email}
                      </p>
                      <p className="text-[10px] uppercase text-slate-500">
                        {u.role}
                      </p>
                    </td>
                    <td className="py-2 pr-2 text-right font-mono text-[11px] text-slate-200">
                      {u.total_requests}
                    </td>
                    <td className="py-2 text-right font-mono text-[11px] text-rose-300">
                      {u.blocked_requests}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </section>

        <section className="rounded-xl border border-slate-800 bg-slate-900/70 p-4 lg:col-span-4">
          <div className="mb-3 flex items-center justify-between">
            <h3 className="text-sm font-semibold text-slate-100">
              Recent Security Incidents
            </h3>
            <button
              type="button"
              onClick={onOpenIncidents}
              className="text-[11px] font-medium text-sky-400 hover:text-sky-300"
            >
              View All
            </button>
          </div>
          {recentEvents.length === 0 ? (
            <p className="text-xs text-slate-500">No security events recorded.</p>
          ) : (
            <ul className="space-y-2.5 text-xs">
              {recentEvents.map((ev) => (
                <li
                  key={ev.id}
                  className="rounded-lg border border-slate-800 bg-slate-950/70 p-2.5"
                >
                  <div className="flex items-center justify-between gap-2">
                    <span
                      className={`rounded-full border px-2 py-0.5 text-[10px] font-bold uppercase ${severityBadge(
                        ev.severity
                      )}`}
                    >
                      {ev.severity}
                    </span>
                    <span className="font-mono text-[10px] text-slate-400">
                      risk {ev.risk_score.toFixed(2)}
                    </span>
                  </div>
                  <p className="mt-1 font-mono text-[11px] text-sky-300">
                    {ev.event_type}
                  </p>
                  <p className="mt-0.5 text-[11px] text-slate-300">
                    {ev.message}
                  </p>
                </li>
              ))}
            </ul>
          )}
        </section>
      </div>
    </div>
  );
}
