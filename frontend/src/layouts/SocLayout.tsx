import React from "react";
import { Link } from "react-router-dom";
import {
  Shield,
  BookOpen,
  Activity,
  AlertTriangle,
  ShieldAlert,
  Radar,
  Gauge,
  Flame,
  Microscope,
  Briefcase,
  Bell,
  Clock,
  Database,
  Upload,
  Layers,
  FileSearch,
  BarChart3,
  UserCheck,
  Users,
  ScrollText,
  KeyRound,
  LogOut,
  BrainCircuit,
  Cpu,
  Globe,
  GitMerge,
  Bug,
  Wrench,
  ClipboardCheck,
  FileText,
  Plug,
} from "lucide-react";
import { useAuth } from "../context/AuthContext";

interface SocLayoutProps {
  children: React.ReactNode;
}

export const SocLayout: React.FC<SocLayoutProps> = ({ children }) => {
  const { user, logout, hasPermission } = useAuth();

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
        <nav className="mt-4 space-y-1 flex-1 overflow-y-auto" aria-label="Main Navigation">
          <Link to="/" className="flex items-center gap-3 px-3 py-2 rounded-lg text-sm text-slate-300 hover:bg-slate-800/70 hover:text-white transition">
            <Activity className="w-4 h-4 text-soc-accent" />
            <span>SOC Monitoring</span>
          </Link>
          <Link to="/ai/dashboard" className="flex items-center gap-3 px-3 py-2 rounded-lg text-sm text-slate-300 hover:bg-slate-800/70 hover:text-white transition">
            <BrainCircuit className="w-4 h-4 text-soc-accent" />
            <span>AI Intelligence</span>
          </Link>
          <Link to="/ai/ml" className="flex items-center gap-3 px-3 py-2 rounded-lg text-sm text-slate-300 hover:bg-slate-800/70 hover:text-white transition">
            <Cpu className="w-4 h-4 text-soc-accent" />
            <span>ML Anomalies</span>
          </Link>
          <Link to="/ai/threat-intel" className="flex items-center gap-3 px-3 py-2 rounded-lg text-sm text-slate-300 hover:bg-slate-800/70 hover:text-white transition">
            <Globe className="w-4 h-4 text-soc-accent" />
            <span>Threat Intel & IOCs</span>
          </Link>
          <Link to="/ai/correlation" className="flex items-center gap-3 px-3 py-2 rounded-lg text-sm text-slate-300 hover:bg-slate-800/70 hover:text-white transition">
            <GitMerge className="w-4 h-4 text-soc-accent" />
            <span>Correlation</span>
          </Link>
          <Link to="/ai/assistant" className="flex items-center gap-3 px-3 py-2 rounded-lg text-sm text-slate-300 hover:bg-slate-800/70 hover:text-white transition">
            <BrainCircuit className="w-4 h-4 text-soc-accent" />
            <span>AI Assistant</span>
          </Link>
          <Link to="/enterprise/dashboard" className="flex items-center gap-3 px-3 py-2 rounded-lg text-sm text-slate-300 hover:bg-slate-800/70 hover:text-white transition">
            <BarChart3 className="w-4 h-4 text-soc-accent" />
            <span>Enterprise Ops</span>
          </Link>
          <Link to="/vulnerabilities" className="flex items-center gap-3 px-3 py-2 rounded-lg text-sm text-slate-300 hover:bg-slate-800/70 hover:text-white transition">
            <Bug className="w-4 h-4 text-soc-accent" />
            <span>Vulnerabilities</span>
          </Link>
          <Link to="/remediation" className="flex items-center gap-3 px-3 py-2 rounded-lg text-sm text-slate-300 hover:bg-slate-800/70 hover:text-white transition">
            <Wrench className="w-4 h-4 text-soc-accent" />
            <span>Remediation</span>
          </Link>
          <Link to="/enterprise/asset-risk" className="flex items-center gap-3 px-3 py-2 rounded-lg text-sm text-slate-300 hover:bg-slate-800/70 hover:text-white transition">
            <Gauge className="w-4 h-4 text-soc-accent" />
            <span>Asset Risk</span>
          </Link>
          <Link to="/compliance/frameworks" className="flex items-center gap-3 px-3 py-2 rounded-lg text-sm text-slate-300 hover:bg-slate-800/70 hover:text-white transition">
            <ClipboardCheck className="w-4 h-4 text-soc-accent" />
            <span>Compliance</span>
          </Link>
          <Link to="/compliance/assessments" className="flex items-center gap-3 px-3 py-2 rounded-lg text-sm text-slate-300 hover:bg-slate-800/70 hover:text-white transition">
            <FileSearch className="w-4 h-4 text-soc-accent" />
            <span>Assessments & Gaps</span>
          </Link>
          <Link to="/enterprise/reports" className="flex items-center gap-3 px-3 py-2 rounded-lg text-sm text-slate-300 hover:bg-slate-800/70 hover:text-white transition">
            <FileText className="w-4 h-4 text-soc-accent" />
            <span>Enterprise Reports</span>
          </Link>
          <Link to="/enterprise/integrations" className="flex items-center gap-3 px-3 py-2 rounded-lg text-sm text-slate-300 hover:bg-slate-800/70 hover:text-white transition">
            <Plug className="w-4 h-4 text-soc-accent" />
            <span>Integrations</span>
          </Link>
          <Link to="/observability" className="flex items-center gap-3 px-3 py-2 rounded-lg text-sm text-slate-300 hover:bg-slate-800/70 hover:text-white transition">
            <Activity className="w-4 h-4 text-soc-accent" />
            <span>System Health</span>
          </Link>
          <Link to="/soc/operations" className="flex items-center gap-3 px-3 py-2 rounded-lg text-sm text-slate-300 hover:bg-slate-800/70 hover:text-white transition">
            <Flame className="w-4 h-4 text-soc-accent" />
            <span>SOC Operations</span>
          </Link>
          <Link to="/soc/incidents" className="flex items-center gap-3 px-3 py-2 rounded-lg text-sm text-slate-300 hover:bg-slate-800/70 hover:text-white transition">
            <ShieldAlert className="w-4 h-4 text-soc-accent" />
            <span>Incidents</span>
          </Link>
          <Link to="/soc/playbooks" className="flex items-center gap-3 px-3 py-2 rounded-lg text-sm text-slate-300 hover:bg-slate-800/70 hover:text-white transition">
            <BookOpen className="w-4 h-4 text-soc-accent" />
            <span>Playbooks</span>
          </Link>
          <Link to="/soc/investigations" className="flex items-center gap-3 px-3 py-2 rounded-lg text-sm text-slate-300 hover:bg-slate-800/70 hover:text-white transition">
            <Microscope className="w-4 h-4 text-soc-accent" />
            <span>Investigations</span>
          </Link>
          <Link to="/soc/cases" className="flex items-center gap-3 px-3 py-2 rounded-lg text-sm text-slate-300 hover:bg-slate-800/70 hover:text-white transition">
            <Briefcase className="w-4 h-4 text-soc-accent" />
            <span>Cases</span>
          </Link>
          <Link to="/soc/sla" className="flex items-center gap-3 px-3 py-2 rounded-lg text-sm text-slate-300 hover:bg-slate-800/70 hover:text-white transition">
            <Clock className="w-4 h-4 text-soc-accent" />
            <span>SLA Monitoring</span>
          </Link>
          <Link to="/notifications" className="flex items-center gap-3 px-3 py-2 rounded-lg text-sm text-slate-300 hover:bg-slate-800/70 hover:text-white transition">
            <Bell className="w-4 h-4 text-soc-accent" />
            <span>Notifications</span>
          </Link>
          <Link to="/alerts" className="flex items-center gap-3 px-3 py-2 rounded-lg text-sm text-slate-300 hover:bg-slate-800/70 hover:text-white transition">
            <AlertTriangle className="w-4 h-4 text-soc-accent" />
            <span>Security Alerts</span>
          </Link>
          <Link to="/rules" className="flex items-center gap-3 px-3 py-2 rounded-lg text-sm text-slate-300 hover:bg-slate-800/70 hover:text-white transition">
            <Radar className="w-4 h-4 text-soc-accent" />
            <span>Detection Rules</span>
          </Link>
          <Link to="/detections" className="flex items-center gap-3 px-3 py-2 rounded-lg text-sm text-slate-300 hover:bg-slate-800/70 hover:text-white transition">
            <FileSearch className="w-4 h-4 text-soc-accent" />
            <span>Detection Results</span>
          </Link>
          <Link to="/risk" className="flex items-center gap-3 px-3 py-2 rounded-lg text-sm text-slate-300 hover:bg-slate-800/70 hover:text-white transition">
            <Gauge className="w-4 h-4 text-soc-accent" />
            <span>Risk Overview</span>
          </Link>
          <Link to="/sources" className="flex items-center gap-3 px-3 py-2 rounded-lg text-sm text-slate-300 hover:bg-slate-800/70 hover:text-white transition">
            <Database className="w-4 h-4 text-soc-accent" />
            <span>Log Sources</span>
          </Link>
          {hasPermission("logs:ingest") && (
            <Link to="/logs/upload" className="flex items-center gap-3 px-3 py-2 rounded-lg text-sm text-slate-300 hover:bg-slate-800/70 hover:text-white transition">
              <Upload className="w-4 h-4 text-soc-accent" />
              <span>Upload Logs</span>
            </Link>
          )}
          <Link to="/logs/batches" className="flex items-center gap-3 px-3 py-2 rounded-lg text-sm text-slate-300 hover:bg-slate-800/70 hover:text-white transition">
            <Layers className="w-4 h-4 text-soc-accent" />
            <span>Ingestion Batches</span>
          </Link>
          <Link to="/logs/explorer" className="flex items-center gap-3 px-3 py-2 rounded-lg text-sm text-slate-300 hover:bg-slate-800/70 hover:text-white transition">
            <FileSearch className="w-4 h-4 text-soc-accent" />
            <span>Log Explorer</span>
          </Link>
          <Link to="/logs/stats" className="flex items-center gap-3 px-3 py-2 rounded-lg text-sm text-slate-300 hover:bg-slate-800/70 hover:text-white transition">
            <BarChart3 className="w-4 h-4 text-soc-accent" />
            <span>Ingestion Stats</span>
          </Link>
          <Link to="/profile" className="flex items-center gap-3 px-3 py-2 rounded-lg text-sm text-slate-300 hover:bg-slate-800/70 hover:text-white transition">
            <UserCheck className="w-4 h-4 text-soc-accent" />
            <span>Profile & MFA</span>
          </Link>
          {hasPermission("users:read") && (
            <Link to="/admin" className="flex items-center gap-3 px-3 py-2 rounded-lg text-sm text-slate-300 hover:bg-slate-800/70 hover:text-white transition">
              <Users className="w-4 h-4 text-soc-accent" />
              <span>Users & Audit</span>
            </Link>
          )}
          {hasPermission("audit:read") && (
            <Link to="/admin/audit" className="flex items-center gap-3 px-3 py-2 rounded-lg text-sm text-slate-300 hover:bg-slate-800/70 hover:text-white transition">
              <ScrollText className="w-4 h-4 text-soc-accent" />
              <span>Audit Explorer</span>
            </Link>
          )}
          {hasPermission("roles:read") && (
            <Link to="/admin/roles" className="flex items-center gap-3 px-3 py-2 rounded-lg text-sm text-slate-300 hover:bg-slate-800/70 hover:text-white transition">
              <KeyRound className="w-4 h-4 text-soc-accent" />
              <span>Roles & RBAC</span>
            </Link>
          )}
        </nav>
        <div className="pt-4 border-t border-soc-border space-y-2">
          {user && (
            <div className="text-xs text-slate-400">
              <div className="text-slate-200 font-medium">{user.username}</div>
              <div>{user.roles.join(", ")}</div>
            </div>
          )}
          <button
            onClick={() => logout()}
            className="flex items-center gap-2 text-xs text-slate-400 hover:text-white"
          >
            <LogOut className="w-3.5 h-3.5" />
            <span>Sign Out</span>
          </button>
        </div>
      </aside>
      <main className="flex-1 p-6 overflow-auto">{children}</main>
    </div>
  );
};
