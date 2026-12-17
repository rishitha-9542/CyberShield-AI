import React, { useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import { Shield } from "lucide-react";
import { registerAccount } from "../../api/auth";

export const RegisterPage: React.FC = () => {
  const navigate = useNavigate();
  const [email, setEmail] = useState("");
  const [username, setUsername] = useState("");
  const [fullName, setFullName] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setSubmitting(true);
    try {
      const res = await registerAccount({ email, username, full_name: fullName, password });
      if (!res.success) {
        setError(res.error?.message || "Registration failed");
        return;
      }
      navigate("/login");
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : "Registration failed");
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
            <h1 className="text-xl font-bold text-white">Create Account</h1>
            <p className="text-xs text-slate-400">CyberShield AI SOC Platform</p>
          </div>
        </div>

        {error && (
          <div className="mb-4 rounded-lg border border-soc-critical/50 bg-soc-critical/10 px-4 py-2 text-sm text-red-300">
            {error}
          </div>
        )}

        <form onSubmit={handleSubmit} className="space-y-4">
          <div>
            <label htmlFor="reg-email" className="block text-xs font-medium text-slate-300 mb-1">
              Email Address
            </label>
            <input
              id="reg-email"
              type="email"
              required
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              className="w-full rounded-lg border border-soc-border bg-soc-bg px-3 py-2 text-sm text-white"
            />
          </div>
          <div>
            <label htmlFor="reg-username" className="block text-xs font-medium text-slate-300 mb-1">
              Username
            </label>
            <input
              id="reg-username"
              type="text"
              required
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              className="w-full rounded-lg border border-soc-border bg-soc-bg px-3 py-2 text-sm text-white"
            />
          </div>
          <div>
            <label htmlFor="reg-fullname" className="block text-xs font-medium text-slate-300 mb-1">
              Full Name
            </label>
            <input
              id="reg-fullname"
              type="text"
              value={fullName}
              onChange={(e) => setFullName(e.target.value)}
              className="w-full rounded-lg border border-soc-border bg-soc-bg px-3 py-2 text-sm text-white"
            />
          </div>
          <div>
            <label htmlFor="reg-password" className="block text-xs font-medium text-slate-300 mb-1">
              Password (min 12 chars, upper, lower, digit, symbol)
            </label>
            <input
              id="reg-password"
              type="password"
              required
              minLength={12}
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              className="w-full rounded-lg border border-soc-border bg-soc-bg px-3 py-2 text-sm text-white"
            />
          </div>
          <button
            type="submit"
            disabled={submitting}
            className="w-full rounded-lg bg-soc-accent px-4 py-2 text-sm font-semibold text-slate-950 hover:bg-sky-300 disabled:opacity-50 transition"
          >
            {submitting ? "Creating account..." : "Register"}
          </button>
        </form>

        <p className="mt-6 text-center text-xs text-slate-400">
          Already registered?{" "}
          <Link to="/login" className="text-soc-accent hover:underline">
            Sign In
          </Link>
        </p>
      </div>
    </div>
  );
};
