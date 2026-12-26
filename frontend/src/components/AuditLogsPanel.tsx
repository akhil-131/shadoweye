import { useCallback, useEffect, useState } from "react";

import { apiFetch } from "../api/client";
import type { AuditLogItem, AuditLogsPage, UserProfile } from "../types";

export default function AuditLogsPanel({
  currentUser,
  refreshSignal,
}: {
  currentUser: UserProfile;
  refreshSignal: number;
}) {
  const [statusFilter, setStatusFilter] = useState<"all" | "success" | "denied" | "error">("all");
  const [actionFilter, setActionFilter] = useState("");
  const [items, setItems] = useState<AuditLogItem[]>([]);
  const [total, setTotal] = useState(0);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const isAdmin = currentUser.role === "admin";

  const loadLogs = useCallback(async () => {
    if (!isAdmin) return;
    setLoading(true);
    setError(null);
    try {
      const params = new URLSearchParams({ limit: "50" });
      if (statusFilter !== "all") params.set("status", statusFilter);
      if (actionFilter.trim()) params.set("action", actionFilter.trim());

      const res = await apiFetch(`/api/v1/audit-logs?${params.toString()}`);
      if (!res.ok) {
        const body = (await res.json().catch(() => ({}))) as { detail?: string };
        throw new Error(body.detail || `HTTP ${res.status} loading audit logs`);
      }
      const data = (await res.json()) as AuditLogsPage;
      setItems(data.items);
      setTotal(data.total);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load audit logs.");
    } finally {
      setLoading(false);
    }
  }, [isAdmin, statusFilter, actionFilter]);

  useEffect(() => {
    void loadLogs();
  }, [loadLogs, refreshSignal]);

  if (!isAdmin) {
    return (
      <section className="rounded-xl border border-slate-800 bg-slate-900/70 p-6 text-center">
        <h3 className="text-sm font-semibold text-slate-100">
          Append-Only Audit Logs
        </h3>
        <p className="mt-2 text-xs text-amber-300">
          Admin access required — role <strong>{currentUser.role}</strong> receives{" "}
          <code>403 Forbidden</code> on <code>GET /api/v1/audit-logs</code>.
        </p>
      </section>
    );
  }

  return (
    <section className="rounded-xl border border-slate-800 bg-slate-900/70 p-4">
      <div className="mb-3 flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-2">
          <div>
            <h3 className="text-sm font-semibold text-slate-100">
              Append-Only Audit Logs ({total})
            </h3>
            <p className="text-[11px] text-slate-400">
              Immutable GET-only trail of auth, agent, RBAC, HITL, and gateway actions.
            </p>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <input
            type="text"
            value={actionFilter}
            onChange={(e) => setActionFilter(e.target.value)}
            placeholder="Filter action (e.g. gateway.block)"
            className="rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1 text-[11px] text-slate-100 focus:border-sky-500 focus:outline-none"
          />
          <select
            value={statusFilter}
            onChange={(e) =>
              setStatusFilter(e.target.value as "all" | "success" | "denied" | "error")
            }
            className="rounded-lg border border-slate-700 bg-slate-950 px-2 py-1 text-[11px] text-slate-100"
          >
            <option value="all">All statuses</option>
            <option value="success">success</option>
            <option value="denied">denied</option>
            <option value="error">error</option>
          </select>
          <button
            type="button"
            onClick={() => void loadLogs()}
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

      {items.length === 0 ? (
        <p className="rounded-lg border border-dashed border-slate-800 p-4 text-center text-xs text-slate-500">
          No audit log entries match the current filter.
        </p>
      ) : (
        <div className="overflow-x-auto">
          <table className="w-full border-collapse text-left text-xs">
            <thead>
              <tr className="border-b border-slate-800 text-[10px] uppercase tracking-wider text-slate-400">
                <th className="py-2 pr-3">Time</th>
                <th className="py-2 pr-3">Actor</th>
                <th className="py-2 pr-3">Action</th>
                <th className="py-2 pr-3">Status</th>
                <th className="py-2 pr-3">Summary</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {items.map((log) => (
                <tr key={log.id} className="align-top hover:bg-slate-800/30">
                  <td className="whitespace-nowrap py-2 pr-3 text-[11px] text-slate-400">
                    {new Date(log.created_at).toLocaleString()}
                  </td>
                  <td className="whitespace-nowrap py-2 pr-3 text-[11px] text-slate-200">
                    {log.actor_email || "anonymous"}
                    {log.actor_role && (
                      <span className="ml-1 text-[10px] uppercase text-slate-500">
                        ({log.actor_role})
                      </span>
                    )}
                  </td>
                  <td className="whitespace-nowrap py-2 pr-3 font-mono text-[11px] text-sky-300">
                    {log.action}
                  </td>
                  <td className="whitespace-nowrap py-2 pr-3">
                    <span
                      className={`rounded-full border px-2 py-0.5 text-[10px] font-bold uppercase ${
                        log.status === "success"
                          ? "border-emerald-500/30 bg-emerald-500/15 text-emerald-300"
                          : "border-rose-500/30 bg-rose-500/15 text-rose-300"
                      }`}
                    >
                      {log.status}
                    </span>
                  </td>
                  <td className="min-w-[260px] py-2 pr-3 text-[11px] text-slate-300">
                    {log.summary}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}
