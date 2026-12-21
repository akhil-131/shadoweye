import { FormEvent, useCallback, useEffect, useState } from "react";

import { apiFetch } from "../api/client";
import type {
  PermissionEffect,
  PermissionRule,
  ToolRecord,
  UserProfile,
  UserRole,
} from "../types";

interface PermissionsPanelProps {
  currentUser: UserProfile;
}

const ROLES: UserRole[] = ["viewer", "developer", "admin"];

function effectBadge(effect: string) {
  if (effect === "allow") {
    return "border-emerald-500/30 bg-emerald-500/15 text-emerald-300";
  }
  if (effect === "require_approval") {
    return "border-amber-500/30 bg-amber-500/15 text-amber-300";
  }
  return "border-rose-500/30 bg-rose-500/15 text-rose-300";
}

export default function PermissionsPanel({ currentUser }: PermissionsPanelProps) {
  const [tools, setTools] = useState<ToolRecord[]>([]);
  const [permissions, setPermissions] = useState<PermissionRule[]>([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const [role, setRole] = useState<UserRole>("developer");
  const [toolId, setToolId] = useState("");
  const [effect, setEffect] = useState<PermissionEffect>("deny");
  const [saving, setSaving] = useState(false);

  const isAdmin = currentUser.role === "admin";

  const loadData = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [toolsRes, permsRes] = await Promise.all([
        apiFetch("/api/v1/tools"),
        apiFetch("/api/v1/permissions"),
      ]);
      if (!toolsRes.ok || !permsRes.ok) {
        throw new Error("Failed to load tools or RBAC permissions.");
      }
      const toolRows = (await toolsRes.json()) as ToolRecord[];
      const permRows = (await permsRes.json()) as PermissionRule[];
      setTools(toolRows);
      setPermissions(permRows);
      if (toolRows.length > 0 && !toolId) {
        setToolId(toolRows[0].id);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load RBAC matrix.");
    } finally {
      setLoading(false);
    }
  }, [toolId]);

  useEffect(() => {
    void loadData();
  }, [loadData]);

  const handleUpsert = async (e: FormEvent) => {
    e.preventDefault();
    if (!toolId) return;
    setSaving(true);
    setError(null);
    try {
      const res = await apiFetch("/api/v1/permissions", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ role, tool_id: toolId, effect }),
      });
      if (!res.ok) {
        const body = (await res.json().catch(() => ({}))) as { detail?: string };
        throw new Error(body.detail || `HTTP ${res.status} updating permission`);
      }
      void loadData();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to save rule.");
    } finally {
      setSaving(false);
    }
  };

  const handleDelete = async (permId: string) => {
    setError(null);
    try {
      const res = await apiFetch(`/api/v1/permissions/${permId}`, {
        method: "DELETE",
      });
      if (!res.ok) {
        const body = (await res.json().catch(() => ({}))) as { detail?: string };
        throw new Error(body.detail || `HTTP ${res.status} deleting rule`);
      }
      void loadData();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to delete rule.");
    }
  };

  // Lookup global permission (`agent_id === null`) for each cell in the role x tool matrix.
  const findGlobalRule = (r: UserRole, tId: string) =>
    permissions.find((p) => p.role === r && p.tool_id === tId && p.agent_id === null);

  return (
    <div className="space-y-6">
      <section className="rounded-xl border border-slate-800 bg-slate-900/70 p-4">
        <div className="mb-3 flex items-center justify-between">
          <div>
            <h3 className="text-sm font-semibold text-slate-100">
              RBAC Permissions Matrix (Role &times; Tool)
            </h3>
            <p className="text-xs text-slate-400">
              Default-deny: missing rules block execution.{" "}
              <code>require_approval</code> stays blocked until Phase 6 HITL queues.
            </p>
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

        {error && (
          <div className="mb-3 rounded-lg border border-rose-500/30 bg-rose-500/10 p-2.5 text-xs text-rose-200">
            {error}
          </div>
        )}

        <div className="overflow-x-auto">
          <table className="w-full border-collapse text-left text-xs">
            <thead>
              <tr className="border-b border-slate-800 text-[10px] uppercase tracking-wider text-slate-400">
                <th className="py-2 pr-4">Tool</th>
                <th className="py-2 pr-4">Risk Tier</th>
                {ROLES.map((r) => (
                  <th key={r} className="py-2 pr-4 capitalize">
                    {r}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {tools.map((tool) => (
                <tr key={tool.id} className="hover:bg-slate-800/30">
                  <td className="py-2.5 pr-4 font-mono text-xs text-sky-300">
                    {tool.name}
                  </td>
                  <td className="py-2.5 pr-4 uppercase text-[10px] text-slate-400">
                    {tool.risk_tier}
                  </td>
                  {ROLES.map((r) => {
                    const rule = findGlobalRule(r, tool.id);
                    const eff = rule ? rule.effect : "deny (default)";
                    return (
                      <td key={r} className="py-2.5 pr-4">
                        <div className="flex items-center gap-2">
                          <span
                            className={`rounded-full border px-2 py-0.5 font-mono text-[10px] font-semibold ${effectBadge(
                              rule ? rule.effect : "deny"
                            )}`}
                          >
                            {eff}
                          </span>
                          {isAdmin && rule && (
                            <button
                              type="button"
                              onClick={() => void handleDelete(rule.id)}
                              title="Delete rule (reverts to default-deny)"
                              className="text-[10px] text-slate-500 hover:text-rose-300"
                            >
                              &times;
                            </button>
                          )}
                        </div>
                      </td>
                    );
                  })}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>

      {isAdmin ? (
        <section className="rounded-xl border border-slate-800 bg-slate-900/70 p-4">
          <h3 className="text-sm font-semibold text-slate-100">
            Add / Update Global Permission Rule (Admin Only)
          </h3>
          <form onSubmit={(e) => void handleUpsert(e)} className="mt-3 grid gap-3 sm:grid-cols-4">
            <select
              value={role}
              onChange={(e) => setRole(e.target.value as UserRole)}
              className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-slate-100"
            >
              {ROLES.map((r) => (
                <option key={r} value={r}>
                  {r}
                </option>
              ))}
            </select>

            <select
              value={toolId}
              onChange={(e) => setToolId(e.target.value)}
              className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-xs text-slate-100"
            >
              {tools.map((t) => (
                <option key={t.id} value={t.id}>
                  {t.name}
                </option>
              ))}
            </select>

            <select
              value={effect}
              onChange={(e) => setEffect(e.target.value as PermissionEffect)}
              className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-xs text-slate-100"
            >
              <option value="allow">allow</option>
              <option value="deny">deny</option>
              <option value="require_approval">require_approval</option>
            </select>

            <button
              type="submit"
              disabled={saving || !toolId}
              className="rounded-lg bg-sky-600 px-4 py-2 text-xs font-semibold text-white transition hover:bg-sky-500 disabled:opacity-50"
            >
              {saving ? "Saving..." : "Save Rule"}
            </button>
          </form>
        </section>
      ) : (
        <p className="text-center text-xs text-slate-500">
          Read-only view. Only <strong>admin</strong> users can modify RBAC permission rules.
        </p>
      )}
    </div>
  );
}
