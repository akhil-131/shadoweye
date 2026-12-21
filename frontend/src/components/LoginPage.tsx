import { FormEvent, useState } from "react";

import { apiFetch, setStoredToken } from "../api/client";
import type { LoginResponse, UserProfile } from "../types";

interface LoginPageProps {
  onAuthenticated: (user: UserProfile) => void;
}

export default function LoginPage({ onAuthenticated }: LoginPageProps) {
  const [mode, setMode] = useState<"login" | "register">("login");
  const [email, setEmail] = useState("");
  const [fullName, setFullName] = useState("");
  const [password, setPassword] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [info, setInfo] = useState<string | null>(null);

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setSubmitting(true);
    setError(null);
    setInfo(null);

    try {
      if (mode === "register") {
        const res = await apiFetch("/api/v1/auth/register", {
          method: "POST",
          skipAuthRedirect: true,
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            email: email.trim(),
            full_name: fullName.trim(),
            password,
          }),
        });
        const data = (await res.json()) as { detail?: string; role?: string };
        if (!res.ok) {
          throw new Error(data.detail || `Registration failed (HTTP ${res.status})`);
        }
        setInfo(
          "Account created with lowest-privilege role 'viewer'. You can now sign in."
        );
        setMode("login");
        setPassword("");
        return;
      }

      const res = await apiFetch("/api/v1/auth/login", {
        method: "POST",
        skipAuthRedirect: true,
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email: email.trim(), password }),
      });

      const data = (await res.json()) as LoginResponse & { detail?: string };
      if (!res.ok) {
        throw new Error(data.detail || `Sign-in failed (HTTP ${res.status})`);
      }

      // Stored in localStorage for local demo simplicity; production apps often prefer HttpOnly cookies.
      setStoredToken(data.access_token);
      onAuthenticated(data.user);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Authentication error.");
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <main className="flex min-h-screen items-center justify-center bg-slate-950 p-6 text-slate-100">
      <section className="w-full max-w-md rounded-2xl border border-slate-800 bg-slate-900/80 p-8 shadow-xl">
        <header className="mb-6 text-center">
          <div className="mx-auto mb-3 flex h-11 w-11 items-center justify-center rounded-xl border border-sky-500/30 bg-sky-500/10 text-lg font-bold text-sky-300">
            S
          </div>
          <h1 className="text-xl font-bold tracking-tight text-slate-100">
            SHADOWEYE
          </h1>
          <p className="mt-1 text-xs text-slate-400">
            Runtime AI Agent Security Gateway &middot; Phase 4 Auth &amp; RBAC
          </p>
        </header>

        <div className="mb-5 grid grid-cols-2 overflow-hidden rounded-lg border border-slate-800 bg-slate-950 p-1 text-xs font-medium">
          <button
            type="button"
            onClick={() => {
              setMode("login");
              setError(null);
            }}
            className={`rounded-md py-1.5 transition ${
              mode === "login"
                ? "bg-sky-600 text-white"
                : "text-slate-400 hover:text-slate-200"
            }`}
          >
            Sign In
          </button>
          <button
            type="button"
            onClick={() => {
              setMode("register");
              setError(null);
              setInfo(null);
            }}
            className={`rounded-md py-1.5 transition ${
              mode === "register"
                ? "bg-sky-600 text-white"
                : "text-slate-400 hover:text-slate-200"
            }`}
          >
            Register
          </button>
        </div>

        <form onSubmit={(e) => void handleSubmit(e)} className="space-y-4">
          {mode === "register" && (
            <div>
              <label className="mb-1 block text-xs font-medium text-slate-300">
                Full Name
              </label>
              <input
                type="text"
                required
                value={fullName}
                onChange={(e) => setFullName(e.target.value)}
                placeholder="Aarav Mehta"
                className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100 focus:border-sky-500 focus:outline-none focus:ring-1 focus:ring-sky-500"
              />
            </div>
          )}

          <div>
            <label className="mb-1 block text-xs font-medium text-slate-300">
              Email
            </label>
            <input
              type="email"
              required
              autoComplete="email"
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              placeholder="admin@novatech.example"
              className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100 focus:border-sky-500 focus:outline-none focus:ring-1 focus:ring-sky-500"
            />
          </div>

          <div>
            <label className="mb-1 block text-xs font-medium text-slate-300">
              Password
            </label>
            <input
              type="password"
              required
              minLength={mode === "register" ? 8 : 1}
              autoComplete={mode === "login" ? "current-password" : "new-password"}
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              placeholder={mode === "register" ? "Minimum 8 characters" : "••••••••"}
              className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100 focus:border-sky-500 focus:outline-none focus:ring-1 focus:ring-sky-500"
            />
          </div>

          {error && (
            <div
              role="alert"
              className="rounded-lg border border-rose-500/30 bg-rose-500/10 p-2.5 text-xs text-rose-200"
            >
              {error}
            </div>
          )}

          {info && (
            <div className="rounded-lg border border-emerald-500/30 bg-emerald-500/10 p-2.5 text-xs text-emerald-200">
              {info}
            </div>
          )}

          <button
            type="submit"
            disabled={submitting}
            className="w-full rounded-lg bg-sky-600 py-2.5 text-sm font-semibold text-white transition hover:bg-sky-500 disabled:opacity-50"
          >
            {submitting
              ? "Please wait..."
              : mode === "login"
                ? "Sign In"
                : "Create Viewer Account"}
          </button>
        </form>

        <p className="mt-5 text-center text-[11px] text-slate-500">
          {mode === "register"
            ? "Self-registered accounts always receive the 'viewer' role to prevent privilege escalation."
            : "Seeded demo users: admin@novatech.example, dev@novatech.example, viewer@novatech.example"}
        </p>
      </section>
    </main>
  );
}
