import React, { useState } from "react";
import { ShieldCheck } from "lucide-react";
import { disableMfa, enrollMfa, verifyMfa } from "../../api/auth";
import { useAuth } from "../../context/AuthContext";
import type { MfaEnrollmentData } from "../../types/auth";

export const ProfileMfaPage: React.FC = () => {
  const { user, refreshProfile } = useAuth();
  const [enrollment, setEnrollment] = useState<MfaEnrollmentData | null>(null);
  const [totpCode, setTotpCode] = useState("");
  const [disablePassword, setDisablePassword] = useState("");
  const [message, setMessage] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const handleEnroll = async () => {
    setError(null);
    setMessage(null);
    const res = await enrollMfa();
    if (res.success && res.data) {
      setEnrollment(res.data);
    } else {
      setError(res.error?.message || "Failed to start MFA enrollment");
    }
  };

  const handleVerify = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    const res = await verifyMfa(totpCode);
    if (res.success) {
      setEnrollment(null);
      setTotpCode("");
      setMessage("MFA enabled successfully.");
      await refreshProfile();
    } else {
      setError(res.error?.message || "Invalid TOTP code");
    }
  };

  const handleDisable = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    const res = await disableMfa({ password: disablePassword, totp_code: totpCode });
    if (res.success) {
      setDisablePassword("");
      setTotpCode("");
      setMessage("MFA has been disabled.");
      await refreshProfile();
    } else {
      setError(res.error?.message || "Unable to disable MFA");
    }
  };

  return (
    <div className="space-y-6 max-w-2xl">
      <div className="rounded-xl border border-soc-border bg-soc-panel p-6">
        <h2 className="text-xl font-semibold text-white">Account Profile</h2>
        <div className="mt-4 grid grid-cols-2 gap-4 text-sm">
          <div>
            <span className="text-slate-400">Username:</span>{" "}
            <span className="text-white font-medium">{user?.username}</span>
          </div>
          <div>
            <span className="text-slate-400">Email:</span>{" "}
            <span className="text-white font-medium">{user?.email}</span>
          </div>
          <div>
            <span className="text-slate-400">Roles:</span>{" "}
            <span className="text-soc-accent">{user?.roles.join(", ")}</span>
          </div>
          <div>
            <span className="text-slate-400">MFA Status:</span>{" "}
            <span className={user?.mfa_enabled ? "text-soc-low" : "text-soc-high"}>
              {user?.mfa_enabled ? "Enabled" : "Disabled"}
            </span>
          </div>
        </div>
      </div>

      <div className="rounded-xl border border-soc-border bg-soc-panel p-6 space-y-4">
        <div className="flex items-center gap-2">
          <ShieldCheck className="w-5 h-5 text-soc-accent" />
          <h3 className="text-lg font-semibold text-white">
            Multi-Factor Authentication (TOTP)
          </h3>
        </div>

        {message && (
          <div className="rounded-lg border border-soc-low/50 bg-soc-low/10 px-4 py-2 text-sm text-green-300">
            {message}
          </div>
        )}
        {error && (
          <div className="rounded-lg border border-soc-critical/50 bg-soc-critical/10 px-4 py-2 text-sm text-red-300">
            {error}
          </div>
        )}

        {!user?.mfa_enabled && !enrollment && (
          <button
            onClick={handleEnroll}
            className="rounded-lg bg-soc-accent px-4 py-2 text-sm font-semibold text-slate-950 hover:bg-sky-300"
          >
            Enroll TOTP MFA
          </button>
        )}

        {enrollment && (
          <form onSubmit={handleVerify} className="space-y-4">
            <div className="rounded-lg bg-soc-bg p-4 text-xs space-y-2 border border-soc-border">
              <p className="text-slate-300">
                Add this secret to your authenticator app: <code className="text-soc-accent">{enrollment.secret}</code>
              </p>
              <p className="text-slate-400 break-all">URI: {enrollment.provisioning_uri}</p>
              <div>
                <p className="text-slate-300 font-medium">Single-Use Recovery Codes (save securely):</p>
                <div className="mt-1 grid grid-cols-2 gap-1 text-slate-400 font-mono">
                  {enrollment.recovery_codes.map((c) => (
                    <span key={c}>{c}</span>
                  ))}
                </div>
              </div>
            </div>
            <div className="flex gap-3">
              <input
                type="text"
                required
                placeholder="Enter 6-digit TOTP code"
                value={totpCode}
                onChange={(e) => setTotpCode(e.target.value)}
                className="rounded-lg border border-soc-border bg-soc-bg px-3 py-2 text-sm text-white"
              />
              <button
                type="submit"
                className="rounded-lg bg-soc-low px-4 py-2 text-sm font-semibold text-slate-950"
              >
                Verify & Enable
              </button>
            </div>
          </form>
        )}

        {user?.mfa_enabled && (
          <form onSubmit={handleDisable} className="space-y-3">
            <p className="text-xs text-slate-400">
              Confirm your password and current 6-digit TOTP code to disable MFA.
            </p>
            <div className="flex flex-wrap gap-3">
              <input
                type="password"
                required
                placeholder="Current password"
                value={disablePassword}
                onChange={(e) => setDisablePassword(e.target.value)}
                className="rounded-lg border border-soc-border bg-soc-bg px-3 py-2 text-sm text-white"
              />
              <input
                type="text"
                required
                placeholder="6-digit TOTP code"
                value={totpCode}
                onChange={(e) => setTotpCode(e.target.value)}
                className="rounded-lg border border-soc-border bg-soc-bg px-3 py-2 text-sm text-white"
              />
              <button
                type="submit"
                className="rounded-lg bg-soc-critical px-4 py-2 text-sm font-semibold text-white"
              >
                Disable MFA
              </button>
            </div>
          </form>
        )}
      </div>
    </div>
  );
};
