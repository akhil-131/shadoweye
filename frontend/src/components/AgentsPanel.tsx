import { FormEvent, useCallback, useEffect, useState } from "react";

import { apiFetch } from "../api/client";
import type { AgentCreatedResponse, AgentRecord, UserProfile } from "../types";

interface AgentsPanelProps {
  currentUser: UserProfile;
  activeAgentKey: string;
  onActiveAgentKeyChange: (key: string) => void;
}

export default function AgentsPanel({
  currentUser,
  activeAgentKey,
  onActiveAgentKeyChange,
}: AgentsPanelProps) {
  const [agents, setAgents] = useState<AgentRecord[]>([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const [name, setName] = useState("");
  const [description, setDescription] = useState("");
  const [creating, setCreating] = useState(false);

  const [newKeyModal, setNewKeyModal] = useState<AgentCreatedResponse | null>(null);
  const [copied, setCopied] = useState(false);

  const canRegister = currentUser.role === "admin" || currentUser.role === "developer";

  const loadAgents = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await apiFetch("/api/v1/agents");
      if (!res.ok) {
        const body = (await res.json().catch(() => ({}))) as { detail?: string };
        throw new Error(body.detail || `HTTP ${res.status} loading agents`);
      }
      setAgents((await res.json()) as AgentRecord[]);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load agents.");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadAgents();
  }, [loadAgents]);

  const handleCreate = async (e: FormEvent) => {
    e.preventDefault();
    if (!name.trim()) return;
    setCreating(true);
    setError(null);
    try {
      const res = await apiFetch("/api/v1/agents", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ name: name.trim(), description: description.trim() }),
      });
      const body = (await res.json()) as AgentCreatedResponse & { detail?: string };
      if (!res.ok) {
        throw new Error(body.detail || `HTTP ${res.status} registering agent`);
      }
      setNewKeyModal(body);
      setCopied(false);
      onActiveAgentKeyChange(body.api_key);
      setName("");
      setDescription("");
      void loadAgents();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to create agent.");
    } finally {
      setCreating(false);
    }
  };

  const handleRevoke = async (agentId: string) => {
    setError(null);
    try {
      const res = await apiFetch(`/api/v1/agents/${agentId}/revoke`, {
        method: "PATCH",
      });
      if (!res.ok) {
        const body = (await res.json().catch(() => ({}))) as { detail?: string };
        throw new Error(body.detail || `HTTP ${res.status} revoking agent`);
      }
      void loadAgents();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to revoke agent.");
    }
  };

  const handleCopy = async (text: string) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 2000);
    } catch {
      setCopied(false);
    }
  };

  return (
    <div className="space-y-6">
      {/* One-time generated API key alert */}
      {newKeyModal && (
        <div
          role="alert"
          className="rounded-xl border border-amber-500/40 bg-amber-500/10 p-4 text-xs"
        >
          <div className="flex flex-wrap items-start justify-between gap-2">
            <div>
              <p className="font-semibold text-amber-200">
                Shown once — save it now! ({newKeyModal.name})
              </p>
              <p className="mt-0.5 text-amber-100/80">{newKeyModal.warning}</p>
            </div>
            <button
              type="button"
              onClick={() => setNewKeyModal(null)}
              className="rounded border border-amber-500/30 px-2 py-0.5 text-amber-200 hover:bg-amber-500/20"
            >
              Dismiss
            </button>
          </div>
          <div className="mt-3 flex flex-wrap items-center gap-2">
            <code className="flex-1 overflow-x-auto rounded border border-amber-500/30 bg-slate-950 px-3 py-2 font-mono text-xs text-amber-100">
              {newKeyModal.api_key}
            </code>
            <button
              type="button"
              onClick={() => void handleCopy(newKeyModal.api_key)}
              className="rounded-lg bg-amber-500 px-3 py-2 font-semibold text-slate-950 transition hover:bg-amber-400"
            >
              {copied ? "Copied!" : "Copy Key"}
            </button>
          </div>
          <p className="mt-2 text-[11px] text-amber-200/80">
            This key has also been loaded into your current browser tab&apos;s Active Agent Key field.
          </p>
        </div>
      )}

      {/* Active Agent Key (sessionStorage only) */}
      <section className="rounded-xl border border-slate-800 bg-slate-900/70 p-4">
        <h3 className="text-sm font-semibold text-slate-100">
          Active Agent API Key (Current Tab Only)
        </h3>
        <p className="mt-0.5 text-xs text-slate-400">
          Paste any <code className="text-slate-300">se_...</code> key owned by your
          account (or printed by <code>seed_phase4.py</code>). Stored in{" "}
          <code>sessionStorage</code> so closing this tab clears it.
        </p>
        <div className="mt-3 flex flex-wrap gap-2">
          <input
            type="password"
            value={activeAgentKey}
            onChange={(e) => onActiveAgentKeyChange(e.target.value)}
            placeholder="se_..."
            className="flex-1 min-w-[240px] rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-xs text-slate-100 focus:border-sky-500 focus:outline-none focus:ring-1 focus:ring-sky-500"
          />
          <button
            type="button"
            onClick={() => onActiveAgentKeyChange("")}
            className="rounded-lg border border-slate-700 bg-slate-800 px-3 py-2 text-xs text-slate-300 hover:bg-slate-700"
          >
            Clear
          </button>
        </div>
      </section>

      {/* Register Agent Form (developer/admin only) */}
      <section className="rounded-xl border border-slate-800 bg-slate-900/70 p-4">
        <h3 className="text-sm font-semibold text-slate-100">
          Register New Agent
        </h3>
        {!canRegister ? (
          <p className="mt-2 text-xs text-slate-400">
            Role <strong className="text-slate-200">{currentUser.role}</strong> cannot
            register new agents (requires <code>developer</code> or <code>admin</code>).
          </p>
        ) : (
          <form onSubmit={(e) => void handleCreate(e)} className="mt-3 grid gap-3 sm:grid-cols-3">
            <input
              type="text"
              required
              minLength={2}
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder="Agent name (e.g. faq-bot)"
              className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-slate-100 focus:border-sky-500 focus:outline-none"
            />
            <input
              type="text"
              value={description}
              onChange={(e) => setDescription(e.target.value)}
              placeholder="Short description (optional)"
              className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-slate-100 focus:border-sky-500 focus:outline-none"
            />
            <button
              type="submit"
              disabled={creating || !name.trim()}
              className="rounded-lg bg-sky-600 px-4 py-2 text-xs font-semibold text-white transition hover:bg-sky-500 disabled:opacity-50"
            >
              {creating ? "Generating..." : "Create Agent & Key"}
            </button>
          </form>
        )}
      </section>

      {/* Agents List */}
      <section className="rounded-xl border border-slate-800 bg-slate-900/70 p-4">
        <div className="mb-3 flex items-center justify-between">
          <h3 className="text-sm font-semibold text-slate-100">
            Registered Agents ({agents.length})
          </h3>
          <button
            type="button"
            onClick={() => void loadAgents()}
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

        {agents.length === 0 ? (
          <p className="rounded-lg border border-dashed border-slate-800 p-4 text-center text-xs text-slate-500">
            No registered agents visible for your account.
          </p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full border-collapse text-left text-xs">
              <thead>
                <tr className="border-b border-slate-800 text-[10px] uppercase tracking-wider text-slate-400">
                  <th className="py-2 pr-3">Name</th>
                  <th className="py-2 pr-3">Key Prefix</th>
                  <th className="py-2 pr-3">Status</th>
                  <th className="py-2 pr-3">Last Used</th>
                  <th className="py-2 pr-3 text-right">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {agents.map((agent) => (
                  <tr key={agent.id} className="hover:bg-slate-800/30">
                    <td className="py-2.5 pr-3">
                      <p className="font-semibold text-slate-100">{agent.name}</p>
                      {agent.description && (
                        <p className="text-[11px] text-slate-400">{agent.description}</p>
                      )}
                    </td>
                    <td className="py-2.5 pr-3 font-mono text-[11px] text-sky-300">
                      {agent.api_key_prefix}…
                    </td>
                    <td className="py-2.5 pr-3">
                      <span
                        className={`rounded-full border px-2 py-0.5 text-[10px] font-semibold uppercase ${
                          agent.is_active
                            ? "border-emerald-500/30 bg-emerald-500/15 text-emerald-300"
                            : "border-rose-500/30 bg-rose-500/15 text-rose-300"
                        }`}
                      >
                        {agent.is_active ? "active" : "revoked"}
                      </span>
                    </td>
                    <td className="py-2.5 pr-3 text-[11px] text-slate-400">
                      {agent.last_used_at
                        ? new Date(agent.last_used_at).toLocaleString()
                        : "Never"}
                    </td>
                    <td className="py-2.5 pr-3 text-right">
                      {agent.is_active ? (
                        <button
                          type="button"
                          onClick={() => void handleRevoke(agent.id)}
                          className="rounded border border-rose-500/30 bg-rose-500/10 px-2 py-1 text-[11px] text-rose-300 hover:bg-rose-500/20"
                        >
                          Revoke
                        </button>
                      ) : (
                        <span className="text-[11px] text-slate-500">—</span>
                      )}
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
