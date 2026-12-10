// The How It Works flow: Sources → Collect → Store → Decide → Act, with a numbered STEPS legend that spotlights the
// boxes each step talks about. Coordinates are a fixed 1180 × 484 canvas (FlowDiagram scales it down to fit).
import {
  Bell, BrainCircuit, Database, FileCheck2, Fingerprint, GitPullRequestArrow, KeyRound, Layers, LineChart, PlayCircle,
  ScanSearch, ScrollText, ServerCog, ShieldCheck, Sparkles, Timer, Users,
} from "lucide-react";
import type { ReactElement } from "react";
import type { FlowEdge, FlowLane, FlowNode } from "../../components";

const C = {
  sources: "hsl(var(--info))",
  collect: "hsl(var(--db-orange))",
  store: "hsl(var(--db-teal))",
  decide: "hsl(var(--violet))",
  act: "hsl(var(--db-lava))",
};
const IC = { size: 14 };
const LANE_W = 218;
const laneX = (i: number) => 8 + i * 236;
const nx = (i: number) => laneX(i) + 12;
const W = 194;
const H = 84;
const row = (r: number) => 56 + r * 106;

export const FLOW_WIDTH = 1180;
export const FLOW_HEIGHT = 484;

export const LANES: FlowLane[] = [
  { x: laneX(0), w: LANE_W, label: "Sources", color: C.sources, hint: "read-only links" },
  { x: laneX(1), w: LANE_W, label: "Collect", color: C.collect, hint: "jobs + the in-app fast lane" },
  { x: laneX(2), w: LANE_W, label: "Store", color: C.store, hint: "gold Delta + Lakebase" },
  { x: laneX(3), w: LANE_W, label: "Decide", color: C.decide, hint: "rules, models, questions" },
  { x: laneX(4), w: LANE_W, label: "Act", color: C.act, hint: "approval-gated, audited" },
];

export const NODES: FlowNode[] = [
  // Sources
  { id: "sys", x: nx(0), y: row(0), w: W, h: H, step: 1, accent: C.sources, icon: <Database {...IC} />, title: "System tables",
    subtitle: "billing · audit · access · compute · lakeflow · query · data classification" },
  { id: "ucis", x: nx(0), y: row(1), w: W, h: H, step: 1, accent: C.sources, icon: <Layers {...IC} />, title: "Unity Catalog information_schema",
    subtitle: "every *_privileges row, owners and inheritance" },
  { id: "scim", x: nx(0), y: row(2), w: W, h: H, step: 1, accent: C.sources, icon: <Users {...IC} />, title: "SCIM + Permissions APIs",
    subtitle: "users · groups · service principals · entitlements · workspace ACLs" },
  // Collect
  { id: "setup", x: nx(1), y: row(0), w: W, h: H, step: 2, accent: C.collect, icon: <ServerCog {...IC} />, title: "Setup job (once)",
    subtitle: "schemas, row filters, sandbox objects, app grants" },
  { id: "collect", x: nx(1), y: row(1), w: W, h: H, step: 2, accent: C.collect, icon: <ScanSearch {...IC} />, title: "Collect job · every 4 h",
    subtitle: "snapshot, diffs, findings, cost, forecast, recommendations" },
  { id: "audit", x: nx(1), y: row(2), w: W, h: H, step: 2, accent: C.collect, icon: <Timer {...IC} />, title: "Audit job · every 30 min",
    subtitle: "privilege events from the audit log, hourly cost" },
  { id: "poller", x: nx(1), y: row(3), w: W, h: H, step: 3, accent: C.collect, icon: <Bell {...IC} />, title: "Fast-lane poller · 2 min",
    subtitle: "in-app: diffs the watch list, raises alerts" },
  // Store
  { id: "gold", x: nx(2), y: row(0), w: W, h: H, step: 4, accent: C.store, icon: <Layers {...IC} />, title: "UC gold (Delta)",
    subtitle: "row-filtered · hist_* snapshots for 90 days" },
  { id: "serving", x: nx(2), y: row(1) + 18, w: W, h: H, step: 4, accent: C.store, icon: <Database {...IC} />, title: "Lakebase pcc_serving",
    subtitle: "the app's read tier · reloaded one transaction per table" },
  { id: "appstore", x: nx(2), y: row(3), w: W, h: H, step: 5, accent: C.store, icon: <Database {...IC} />, title: "Lakebase pcc app store",
    subtitle: "alerts · requests · approvals · tokens · audit chain" },
  // Decide
  { id: "rules", x: nx(3), y: row(0), w: W, h: H, step: 6, accent: C.decide, icon: <ShieldCheck {...IC} />, title: "Rules & SoD",
    subtitle: "risk findings, alert rules, admin-editable SoD rules" },
  { id: "models", x: nx(3), y: row(1), w: W, h: H, step: 6, accent: C.decide, icon: <LineChart {...IC} />, title: "Anomalies & forecast",
    subtitle: "robust z-score · seasonal trend · savings (estimates)" },
  { id: "genie", x: nx(3), y: row(2), w: W, h: H, step: 7, accent: C.decide, icon: <Sparkles {...IC} />, title: "Genie (read-only)",
    subtitle: "answers questions over gold; never acts" },
  // Act
  { id: "request", x: nx(4), y: row(0), w: W, h: H, step: 8, accent: C.act, icon: <GitPullRequestArrow {...IC} />, title: "Approval-gated request",
    subtitle: "one canonical plan · second approver or break-glass" },
  { id: "token", x: nx(4), y: row(1), w: W, h: H, step: 9, accent: C.act, icon: <KeyRound {...IC} />, title: "Signed one-use token",
    subtitle: "HMAC over the plan · 10-minute TTL · replay refused" },
  { id: "executor", x: nx(4), y: row(2), w: W, h: H, step: 9, accent: C.act, icon: <PlayCircle {...IC} />, title: "Executor",
    subtitle: "app SP live on sandbox · break-glass job · dry-run elsewhere" },
  { id: "proof", x: nx(4), y: row(3), w: W, h: H, step: 10, accent: C.act, icon: <ScrollText {...IC} />, title: "Hash-chained audit",
    subtitle: "every step recorded · verifiable · rollback is a new request" },
];

export const EDGES: FlowEdge[] = [
  { from: "sys", to: "collect", color: C.sources, dots: 2 },
  { from: "sys", to: "audit", color: C.sources, dots: 2, fromAt: 0.7, toAt: 0.3 },
  { from: "ucis", to: "collect", color: C.sources, dots: 2, toAt: 0.6 },
  { from: "scim", to: "collect", color: C.sources, dots: 2, fromAt: 0.3, toAt: 0.8 },
  { from: "scim", to: "poller", color: C.sources, dots: 3, dashed: true, label: "every 2 min" },
  { from: "setup", to: "gold", color: C.collect, dots: 1, dashed: true },
  { from: "collect", to: "gold", color: C.collect, dots: 2, fromAt: 0.3, toAt: 0.6 },
  { from: "audit", to: "gold", color: C.collect, dots: 2, fromAt: 0.3, toAt: 0.85 },
  { from: "gold", to: "serving", fromSide: "bottom", toSide: "top", color: C.store, dots: 3 },
  { from: "poller", to: "appstore", color: C.collect, dots: 3, label: "alerts" },
  { from: "serving", to: "rules", color: C.store, dots: 2, fromAt: 0.3, toAt: 0.7 },
  { from: "serving", to: "models", color: C.store, dots: 2, fromAt: 0.6, toAt: 0.6 },
  { from: "gold", to: "genie", color: C.store, dots: 2, fromAt: 0.8, toAt: 0.3 },
  { from: "rules", to: "request", color: C.decide, dots: 2 },
  { from: "models", to: "request", color: C.decide, dots: 2, toAt: 0.8 },
  { from: "appstore", to: "proof", color: C.store, dots: 2, dashed: true, label: "audit_log" },
  { from: "request", to: "token", fromSide: "bottom", toSide: "top", color: C.act, dots: 2 },
  { from: "token", to: "executor", fromSide: "bottom", toSide: "top", color: C.act, dots: 2 },
  { from: "executor", to: "proof", fromSide: "bottom", toSide: "top", color: C.act, dots: 2 },
];

export interface Step { n: number; title: string; detail: string; nodes: string[]; icon: ReactElement }

export const STEPS: Step[] = [
  { n: 1, title: "Read the platform", nodes: ["sys", "ucis", "scim"], icon: <Database size={14} />,
    detail: "System tables, Unity Catalog information_schema, SCIM and the Permissions API — read-only, as the deployer." },
  { n: 2, title: "Collect on a schedule", nodes: ["setup", "collect", "audit"], icon: <ScanSearch size={14} />,
    detail: "Setup once; collect every 4 h (full snapshot, diffs, findings, cost); audit every 30 min (privilege events, hourly cost)." },
  { n: 3, title: "Watch the fast lane", nodes: ["scim", "poller", "appstore"], icon: <Bell size={14} />,
    detail: "Inside the app, a leader-elected poller diffs the watch list every 2 min and raises an alert within one cycle." },
  { n: 4, title: "Keep governed history", nodes: ["gold", "serving"], icon: <Layers size={14} />,
    detail: "Gold Delta tables carry a row filter and hist_* snapshots; Lakebase pcc_serving is the fast read copy." },
  { n: 5, title: "Record the app's own state", nodes: ["appstore"], icon: <Database size={14} />,
    detail: "Alerts, requests, approvals, one-use tokens and the hash-chained audit live in the app store the app owns." },
  { n: 6, title: "Decide what matters", nodes: ["rules", "models"], icon: <BrainCircuit size={14} />,
    detail: "Rules score risk and SoD; anomalies, forecasts and savings are estimates that always name their method." },
  { n: 7, title: "Ask in plain English", nodes: ["genie", "gold"], icon: <Sparkles size={14} />,
    detail: "Genie answers questions over the row-filtered gold tables. It never changes anything." },
  { n: 8, title: "Request a change", nodes: ["request", "rules", "models"], icon: <GitPullRequestArrow size={14} />,
    detail: "A finding, alert or recommendation becomes a request with one canonical plan: exact calls, rollback, blast radius." },
  { n: 9, title: "Approve, sign, execute", nodes: ["request", "token", "executor"], icon: <Fingerprint size={14} />,
    detail: "A second person approves (or break-glass), a signed one-use token confirms, and the executor runs — live only on sandbox objects." },
  { n: 10, title: "Prove it", nodes: ["proof", "appstore"], icon: <FileCheck2 size={14} />,
    detail: "Every step lands in the hash-chained audit trail; a rollback is offered and is itself a governed request." },
];
