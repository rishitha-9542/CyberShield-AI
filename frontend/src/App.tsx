import React from "react";
import { SocLayout } from "./layouts/SocLayout";

export const App: React.FC = () => {
  return (
    <SocLayout>
      <header className="mb-6">
        <h2 className="text-2xl font-semibold text-white">
          Security Operations Center
        </h2>
        <p className="text-sm text-slate-400">
          Real-time defensive telemetry, ML anomaly detection, and incident response.
        </p>
      </header>
      <section className="grid grid-cols-1 md:grid-cols-3 gap-4">
        <div className="rounded-xl border border-soc-border bg-soc-panel p-5">
          <p className="text-xs uppercase tracking-wider text-slate-400">
            Platform Status
          </p>
          <p className="mt-2 text-xl font-semibold text-soc-low">Operational</p>
        </div>
        <div className="rounded-xl border border-soc-border bg-soc-panel p-5">
          <p className="text-xs uppercase tracking-wider text-slate-400">
            Detection Engine
          </p>
          <p className="mt-2 text-xl font-semibold text-soc-accent">
            Rules + Scikit-learn
          </p>
        </div>
        <div className="rounded-xl border border-soc-border bg-soc-panel p-5">
          <p className="text-xs uppercase tracking-wider text-slate-400">
            Security Posture
          </p>
          <p className="mt-2 text-xl font-semibold text-white">Defensive Only</p>
        </div>
      </section>
    </SocLayout>
  );
};

export default App;
