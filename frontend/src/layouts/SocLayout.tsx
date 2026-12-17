import React from "react";
import { Shield, Activity, AlertTriangle, FileText, BrainCircuit } from "lucide-react";

interface SocLayoutProps {
  children: React.ReactNode;
}

const NAV_ITEMS = [
  { label: "SOC Overview", icon: Activity },
  { label: "Live Alerts", icon: AlertTriangle },
  { label: "Log Explorer", icon: FileText },
  { label: "AI Assistant", icon: BrainCircuit },
];

export const SocLayout: React.FC<SocLayoutProps> = ({ children }) => {
  return (
    <div className="min-h-screen flex bg-soc-bg text-slate-100">
      <aside className="w-64 border-r border-soc-border bg-soc-panel p-4 flex flex-col">
        <div className="flex items-center gap-2 pb-6 border-b border-soc-border">
          <Shield className="w-7 h-7 text-soc-accent" />
          <div>
            <h1 className="font-bold text-lg tracking-tight">CyberShield AI</h1>
            <p className="text-xs text-slate-400">Defensive SOC Console</p>
          </div>
        </div>
        <nav className="mt-6 space-y-1 flex-1" aria-label="Main Navigation">
          {NAV_ITEMS.map(({ label, icon: Icon }) => (
            <div
              key={label}
              className="flex items-center gap-3 px-3 py-2 rounded-lg text-sm text-slate-300 hover:bg-slate-800/70 hover:text-white cursor-pointer transition"
            >
              <Icon className="w-4 h-4 text-soc-accent" />
              <span>{label}</span>
            </div>
          ))}
        </nav>
        <div className="pt-4 border-t border-soc-border text-xs text-slate-500">
          v0.1.0 • Defensive Mode
        </div>
      </aside>
      <main className="flex-1 p-6 overflow-auto">{children}</main>
    </div>
  );
};
