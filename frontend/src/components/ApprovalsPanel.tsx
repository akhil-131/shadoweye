import { useCallback, useEffect, useState } from "react";

import { apiFetch } from "../api/client";
import type {
  ApprovalDecisionResponse,
  ApprovalItem,
  ApprovalStatus,
} from "../types";

type ApprovalFilter = "pending" | "all" | "consumed" | "rejected" | "expired";

interface ApprovalsPanelProps {
  refreshSignal: number;
  onActionComplete: () => void;
}

function statusBadgeClass(status: ApprovalStatus): string {
  switch (status) {
    case "pending":
      return "border-amber-500/40 bg-amber-500/15 text-amber-300";
    case "approved":
      return "border-sky-500/40 bg-sky-500/15 text-sky-300";
    case "consumed":
      return "border-emerald-500/40 bg-emerald-500/15 text-emerald-300";
    case "rejected":
      return "border-rose-500/40 bg-rose-500/15 text-rose-300";
    default:
      return "border-slate-600 bg-slate-800 text-slate-400";
  }
}

function formatCountdown(expiresIso: string, nowMs: number): string {
  const diffSec = Math.floor((new Date(expiresIso).getTime() - nowMs) / 1000);
  if (diffSec <= 0) return "Expired";
  const mins = Math.floor(diffSec / 60);
  const secs = diffSec % 60;
  return `${mins}:${secs.toString().padStart(2, "0")}`;
}

export default function ApprovalsPanel({
  refreshSignal,
  onActionComplete,
}: ApprovalsPanelProps) {
  const [filter, setFilter] = useState<ApprovalFilter>("pending");
  const [items, setItems] = useState<ApprovalItem[]>([]);
  const [pendingCount, setPendingCount] = useState(0);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [comments, setComments] = useState<Record<string, string>>({});
  const [busyId, setBusyId] = useState<string | null>(null);
  const [issuedToken, setIssuedToken] = useState<{
    approvalId: string;
    token: string;
  } | null>(null);
  const [copied, setCopied] = useState(false);
  const [nowMs, setNowMs] = useState(() => Date.now());

  // Tick live countdown timers every second when there are pending items.
  useEffect(() => {
    const timer = window.setInterval(() => setNowMs(Date.now()), 1000);
    return () => window.clearInterval(timer);
  }, []);

  const loadApprovals = useCallback(
    async (filterOverride?: ApprovalFilter) => {
      const active = filterOverride ?? filter;
      setLoading(true);
      setError(null);
      try {
        const params = new URLSearchParams({ limit: "50" });
        if (active !== "all") {
          params.set("status", active);
        }
        const [listRes, pendingRes] = await Promise.all([
          apiFetch(`/api/v1/approvals?${params.toString()}`),
          apiFetch("/api/v1/approvals?status=pending&limit=50"),
        ]);
        if (!listRes.ok) {
          const body = (await listRes.json().catch(() => ({}))) as { detail?: string };
          throw new Error(body.detail || `HTTP ${listRes.status} loading approvals`);
        }
        const rows = (await listRes.json()) as ApprovalItem[];
        setItems(rows);
        if (pendingRes.ok) {
          const pendingRows = (await pendingRes.json()) as ApprovalItem[];
          setPendingCount(pendingRows.length);
        }
      } catch (err) {
        setError(
          err instanceof Error ? err.message : "Failed to load approval queue."
        );
      } finally {
        setLoading(false);
      }
    },
    [filter]
  );

  useEffect(() => {
    void loadApprovals();
  }, [loadApprovals, refreshSignal]);

  const handleDecide = async (
    approvalId: string,
    decision: "approve" | "reject",
    executeNow: boolean
  ) => {
    setBusyId(approvalId);
    setError(null);
    setIssuedToken(null);
    try {
      const res = await apiFetch(`/api/v1/approvals/${approvalId}/decide`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          decision,
          comment: comments[approvalId]?.trim() || null,
          execute_now: executeNow,
        }),
      });
      const body = (await res.json()) as ApprovalDecisionResponse & {
        detail?: string;
      };
      if (!res.ok) {
        throw new Error(body.detail || `HTTP ${res.status} deciding approval`);
      }

      if (decision === "approve" && !executeNow && body.approval_token) {
        setIssuedToken({ approvalId, token: body.approval_token });
        setCopied(false);
      }

      onActionComplete();
      void loadApprovals();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Approval action failed.");
      void loadApprovals();
    } finally {
      setBusyId(null);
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
    <section className="rounded-xl border border-slate-800 bg-slate-900/70 p-4">
      <div className="mb-3 flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-2">
          <div>
            <p className="text-[10px] font-semibold uppercase tracking-widest text-amber-400">
              Phase 6 &middot; Human-in-the-Loop (HITL)
            </p>
            <div className="flex items-center gap-2">
              <h3 className="text-sm font-semibold text-slate-100">
                Approval Queue
              </h3>
              <span
                className={`rounded-full border px-2 py-0.5 text-[10px] font-bold ${
                  pendingCount > 0
                    ? "border-amber-500/40 bg-amber-500/15 text-amber-300"
                    : "border-slate-700 bg-slate-800 text-slate-400"
                }`}
              >
                {pendingCount} pending
              </span>
            </div>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <div className="inline-flex overflow-hidden rounded-lg border border-slate-700 text-[11px]">
            {(["pending", "all", "consumed", "rejected", "expired"] as const).map(
              (option) => (
                <button
                  key={option}
                  type="button"
                  onClick={() => {
                    setFilter(option);
                    void loadApprovals(option);
                  }}
                  className={`px-2.5 py-1 capitalize transition ${
                    filter === option
                      ? "bg-amber-600 font-semibold text-white"
                      : "bg-slate-800 text-slate-300 hover:bg-slate-700"
                  }`}
                >
                  {option}
                </button>
              )
            )}
          </div>
          <button
            type="button"
            onClick={() => void loadApprovals()}
            disabled={loading}
            className="rounded border border-slate-700 bg-slate-800 px-2.5 py-1 text-[11px] text-slate-200 hover:bg-slate-700 disabled:opacity-50"
          >
            {loading ? "Loading..." : "Refresh"}
          </button>
        </div>
      </div>

      {/* One-time token display for Token-Only approvals */}
      {issuedToken && (
        <div
          role="alert"
          className="mb-4 rounded-lg border border-sky-500/40 bg-sky-500/10 p-3 text-xs"
        >
          <div className="flex flex-wrap items-start justify-between gap-2">
            <div>
              <p className="font-semibold text-sky-200">
                One-time approval token (shown once — save it now!)
              </p>
              <p className="mt-0.5 text-[11px] text-sky-100/80">
                Approval ID: <code>{issuedToken.approvalId}</code>
              </p>
            </div>
            <button
              type="button"
              onClick={() => setIssuedToken(null)}
              className="rounded border border-sky-500/30 px-2 py-0.5 text-sky-200 hover:bg-sky-500/20"
            >
              Dismiss
            </button>
          </div>
          <div className="mt-2 flex flex-wrap items-center gap-2">
            <code className="flex-1 overflow-x-auto rounded border border-sky-500/30 bg-slate-950 px-2.5 py-1.5 font-mono text-[11px] text-sky-100">
              {issuedToken.token}
            </code>
            <button
              type="button"
              onClick={() => void handleCopy(issuedToken.token)}
              className="rounded-lg bg-sky-600 px-3 py-1.5 font-semibold text-white hover:bg-sky-500"
            >
              {copied ? "Copied!" : "Copy Token"}
            </button>
          </div>
        </div>
      )}

      {error && (
        <div
          role="alert"
          className="mb-3 rounded-lg border border-rose-500/30 bg-rose-500/10 p-2.5 text-xs text-rose-200"
        >
          {error}
        </div>
      )}

      {items.length === 0 ? (
        <p className="rounded-lg border border-dashed border-slate-800 p-4 text-center text-xs text-slate-500">
          No approval requests matching filter <strong>{filter}</strong>.
        </p>
      ) : (
        <ul className="space-y-3">
          {items.map((item) => {
            const isPending = item.status === "pending";
            const isBusy = busyId === item.id;
            return (
              <li
                key={item.id}
                className="rounded-lg border border-slate-800 bg-slate-950/70 p-3.5 text-xs"
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-mono text-xs font-semibold text-sky-300">
                      {item.tool_name}
                    </span>
                    <span
                      className={`rounded-full border px-2 py-0.5 text-[10px] font-bold uppercase ${statusBadgeClass(
                        item.status
                      )}`}
                    >
                      {item.status}
                    </span>
                    <span className="font-mono text-[10px] text-slate-400">
                      agent: <strong className="text-slate-200">{item.agent_name}</strong>
                    </span>
                  </div>

                  <div className="flex flex-wrap items-center gap-3 font-mono text-[10px]">
                    <span>
                      risk:{" "}
                      <strong
                        className={
                          item.risk_score >= 0.7
                            ? "text-rose-300"
                            : item.risk_score >= 0.35
                              ? "text-amber-300"
                              : "text-emerald-300"
                        }
                      >
                        {item.risk_score.toFixed(2)}
                      </strong>
                    </span>
                    {isPending && (
                      <span className="rounded border border-amber-500/30 bg-amber-500/10 px-1.5 py-0.5 text-amber-300">
                        TTL {formatCountdown(item.expires_at, nowMs)}
                      </span>
                    )}
                  </div>
                </div>

                <p className="mt-1.5 text-[11px] text-slate-400">
                  {item.reason} &middot;{" "}
                  <span className="text-slate-500">
                    requester: {item.requester_email}
                  </span>
                </p>

                <pre className="mt-2 overflow-x-auto rounded border border-slate-800 bg-slate-900 p-2 font-mono text-[11px] text-slate-200">
                  {JSON.stringify(item.arguments_payload, null, 2)}
                </pre>

                {item.reviewer_comment && (
                  <p className="mt-2 text-[11px] text-slate-300">
                    <span className="text-slate-500">Reviewer note:</span>{" "}
                    {item.reviewer_comment}
                  </p>
                )}

                {isPending && (
                  <div className="mt-3 flex flex-wrap items-center gap-2">
                    <input
                      type="text"
                      value={comments[item.id] || ""}
                      onChange={(e) =>
                        setComments((prev) => ({
                          ...prev,
                          [item.id]: e.target.value,
                        }))
                      }
                      placeholder="Optional reviewer comment..."
                      className="min-w-[200px] flex-1 rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-[11px] text-slate-100 focus:border-amber-500 focus:outline-none"
                    />
                    <button
                      type="button"
                      disabled={isBusy}
                      onClick={() => void handleDecide(item.id, "approve", true)}
                      className="rounded-lg bg-emerald-600 px-3 py-1.5 text-[11px] font-semibold text-white hover:bg-emerald-500 disabled:opacity-50"
                    >
                      Approve &amp; Execute
                    </button>
                    <button
                      type="button"
                      disabled={isBusy}
                      onClick={() => void handleDecide(item.id, "approve", false)}
                      className="rounded-lg bg-sky-600 px-3 py-1.5 text-[11px] font-semibold text-white hover:bg-sky-500 disabled:opacity-50"
                    >
                      Approve (Token Only)
                    </button>
                    <button
                      type="button"
                      disabled={isBusy}
                      onClick={() => void handleDecide(item.id, "reject", false)}
                      className="rounded-lg border border-rose-500/40 bg-rose-500/15 px-3 py-1.5 text-[11px] font-semibold text-rose-300 hover:bg-rose-500/25 disabled:opacity-50"
                    >
                      Reject
                    </button>
                  </div>
                )}
              </li>
            );
          })}
        </ul>
      )}
    </section>
  );
}
