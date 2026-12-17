import React, { useState } from "react";
import { sendAIChatApi } from "../../api/intelligence";
import type { AIMessageItem } from "../../types/intelligence";

export const AIAssistantPage: React.FC = () => {
  const [prompt, setPrompt] = useState("");
  const [sessionId, setSessionId] = useState<number | undefined>(undefined);
  const [messages, setMessages] = useState<AIMessageItem[]>([]);
  const [sending, setSending] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const handleSend = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!prompt.trim()) return;
    setError(null);
    setSending(true);
    try {
      const res = await sendAIChatApi({ prompt, session_id: sessionId });
      if (res.success && res.data) {
        setSessionId(res.data.session_id);
        setMessages((prev) => [...prev, res.data!.message]);
        setPrompt("");
      } else {
        setError(res.error?.message || "Failed to query AI Assistant.");
      }
    } catch {
      setError("Failed to query AI Security Assistant.");
    } finally {
      setSending(false);
    }
  };

  return (
    <div className="space-y-6 max-w-4xl">
      <header>
        <h2 className="text-2xl font-semibold text-white">AI Security Assistant</h2>
        <p className="text-sm text-slate-400">
          Evidence-grounded SOC assistant. Separates confirmed facts, hypotheses, and approval-gated
          defensive recommendations.
        </p>
      </header>

      {error && <p className="text-sm text-red-300">{error}</p>}

      <form onSubmit={handleSend} className="flex gap-3">
        <input
          type="text"
          required
          placeholder="Ask about recent alerts, incidents, IOCs, or remediation steps..."
          value={prompt}
          onChange={(e) => setPrompt(e.target.value)}
          className="flex-1 rounded-lg border border-soc-border bg-soc-panel px-4 py-2.5 text-sm text-white"
        />
        <button
          type="submit"
          disabled={sending}
          className="rounded-lg bg-soc-accent px-5 py-2.5 text-sm font-semibold text-slate-950 disabled:opacity-50"
        >
          {sending ? "Analyzing..." : "Ask Assistant"}
        </button>
      </form>

      <div className="space-y-4">
        {messages.length === 0 ? (
          <div className="rounded-xl border border-soc-border bg-soc-panel p-6 text-sm text-slate-400">
            Submit a security question to retrieve grounded evidence from your authorized telemetry.
          </div>
        ) : (
          messages.map((m) => (
            <div
              key={m.id}
              className="rounded-xl border border-soc-border bg-soc-panel p-5 space-y-3"
            >
              <pre className="whitespace-pre-wrap text-sm text-slate-200 font-sans">{m.content}</pre>
              {m.evidences.length > 0 && (
                <div className="border-t border-soc-border pt-3 text-xs text-slate-400">
                  <strong className="text-soc-accent">Cited Evidence:</strong>{" "}
                  {m.evidences.map((e) => `${e.evidence_type}#${e.reference_id}`).join(", ")}
                </div>
              )}
            </div>
          ))
        )}
      </div>
    </div>
  );
};
