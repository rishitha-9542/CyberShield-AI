import React, { useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import { Shield, Lock } from "lucide-react";
import { useAuth } from "../../context/AuthContext";

export const LoginPage: React.FC = () => {
  const { login, completeMfa } = useAuth();
  const navigate = useNavigate();

  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [mfaToken, setMfaToken] = useState<string | null>(null);
  const [mfaCode, setMfaCode] = useState("");
  const [useRecovery, setUseRecovery] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  const handleLogin = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setSubmitting(true);
    try {
      const data = await login(email, password);
      if (data.mfa_required && data.mfa_token) {
        setMfaToken(data.mfa_token);
      } else {
        navigate("/");
      }
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : "Invalid credentials");
    } finally {
      setSubmitting(false);
    }
  };

  const handleMfa = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!mfaToken) return;
    setError(null);
    setSubmitting(true);
    try {
      await completeMfa(mfaToken, mfaCode, useRecovery);
      navigate("/");
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : "MFA verification failed");
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="min-h-screen flex items-center justify-center bg-soc-bg p-4">
      <div className="w-full max-w-md rounded-xl border border-soc-border bg-soc-panel p-8 shadow-xl">
        <div className="flex items-center gap-3 mb-6">
          <Shield className="w-8 h-8 text-soc-accent" />
          <div>
            <h1 className="text-xl font-bold text-white">CyberShield AI</h1>
            <p className="text-xs text-slate-400">SOC Authentication Portal</p>
          </div>
        </div>

        {error && (
          <div className="mb-4 rounded-lg border border-soc-critical/50 bg-soc-critical/10 px-4 py-2 text-sm text-red-300">
            {error}
          </div>
        )}

        {!mfaToken ? (
          <form onSubmit={handleLogin} className="space-y-4">
            <div>
              <label htmlFor="email" className="block text-xs font-medium text-slate-300 mb-1">
                Email Address
              </label>
              <input
                id="email"
                type="email"
                required
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                className="w-full rounded-lg border border-soc-border bg-soc-bg px-3 py-2 text-sm text-white focus:border-soc-accent focus:outline-none"
                placeholder="analyst@cybershield.local"
              />
            </div>
            <div>
              <label htmlFor="password" className="block text-xs font-medium text-slate-300 mb-1">
                Password
              </label>
              <input
                id="password"
                type="password"
                required
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                className="w-full rounded-lg border border-soc-border bg-soc-bg px-3 py-2 text-sm text-white focus:border-soc-accent focus:outline-none"
              />
            </div>
            <button
              type="submit"
              disabled={submitting}
              className="w-full rounded-lg bg-soc-accent px-4 py-2 text-sm font-semibold text-slate-950 hover:bg-sky-300 disabled:opacity-50 transition"
            >
              {submitting ? "Signing in..." : "Sign In"}
            </button>
          </form>
        ) : (
          <form onSubmit={handleMfa} className="space-y-4">
            <div className="flex items-center gap-2 text-sm text-soc-accent">
              <Lock className="w-4 h-4" />
              <span>Multi-Factor Authentication Required</span>
            </div>
            <div>
              <label htmlFor="mfa-code" className="block text-xs font-medium text-slate-300 mb-1">
                {useRecovery ? "Recovery Code" : "6-Digit Authenticator Code"}
              </label>
              <input
                id="mfa-code"
                type="text"
                required
                value={mfaCode}
                onChange={(e) => setMfaCode(e.target.value)}
                className="w-full rounded-lg border border-soc-border bg-soc-bg px-3 py-2 text-sm text-white focus:border-soc-accent focus:outline-none"
              />
            </div>
            <button
              type="button"
              onClick={() => setUseRecovery((v) => !v)}
              className="text-xs text-soc-accent hover:underline"
            >
              {useRecovery ? "Use authenticator TOTP code instead" : "Use a single-use recovery code"}
            </button>
            <button
              type="submit"
              disabled={submitting}
              className="w-full rounded-lg bg-soc-accent px-4 py-2 text-sm font-semibold text-slate-950 hover:bg-sky-300 disabled:opacity-50 transition"
            >
              {submitting ? "Verifying..." : "Verify MFA"}
            </button>
          </form>
        )}

        <p className="mt-6 text-center text-xs text-slate-400">
          Need an account?{" "}
          <Link to="/register" className="text-soc-accent hover:underline">
            Register
          </Link>
        </p>
      </div>
    </div>
  );
};
