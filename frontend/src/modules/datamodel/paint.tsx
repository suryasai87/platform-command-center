// Colours, logos and text measuring shared by the interactive canvas and the SVG exporter, so both renderers
// always match. Every lane colour derives from the lane's hue + saturation (light and dark variants). The frames
// follow the host's light navy shell: navy for systems outside the boundary, Databricks lava for the boundary.
import { LOGO_URL } from "./logos";
import { cx } from "./ui";

export interface LanePaint { accent: string; header: string; title: string; bg: string; border: string; edge: string }

export function lanePaint(hue: number, sat: number, dark: boolean): LanePaint {
  return dark
    ? {
      accent: `hsl(${hue} ${sat}% 62%)`, header: `hsl(${hue} ${Math.round(sat * 0.78)}% 30%)`, title: `hsl(${hue} ${sat}% 78%)`,
      bg: `hsl(${hue} ${sat}% 60% / 0.07)`, border: `hsl(${hue} ${sat}% 66% / 0.26)`, edge: `hsl(${hue} ${sat}% 66%)`,
    }
    : {
      accent: `hsl(${hue} ${sat}% 42%)`, header: `hsl(${hue} ${Math.min(sat, 70)}% 32%)`, title: `hsl(${hue} ${sat}% 24%)`,
      bg: `hsl(${hue} ${sat}% 50% / 0.06)`, border: `hsl(${hue} ${sat}% 38% / 0.24)`, edge: `hsl(${hue} ${sat}% 40%)`,
    };
}

/** Outside-the-boundary systems (navy), the app boundary (lava) and domain accents (navy). */
export const FRAME = {
  external: (dark: boolean) => ({
    stroke: dark ? "hsl(214 80% 66% / 0.5)" : "hsl(229 70% 28% / 0.32)", fill: dark ? "hsl(214 80% 60% / 0.06)" : "hsl(229 70% 40% / 0.035)",
    text: dark ? "hsl(214 80% 78%)" : "hsl(229 100% 22%)", link: dark ? "hsl(206 71% 62%)" : "hsl(207 68% 40%)",
  }),
  databricks: (dark: boolean) => ({
    stroke: dark ? "hsl(6 100% 64% / 0.7)" : "hsl(6 100% 56% / 0.6)", fill: dark ? "hsl(6 100% 60% / 0.03)" : "hsl(6 100% 56% / 0.018)",
    text: dark ? "hsl(6 100% 74%)" : "hsl(6 90% 42%)",
  }),
  domain: (dark: boolean) => ({ accent: dark ? "hsl(214 80% 62%)" : "hsl(229 100% 20%)", text: dark ? "hsl(214 80% 80%)" : "hsl(229 100% 20%)" }),
};

export const logoUrl = (name: string): string | undefined => LOGO_URL[name];

/** A product logo on a light rounded chip (navy line icons stay legible in dark mode); monogram when missing. */
export function LogoChip({ name, size = 18, label, className, testId }: { name: string; size?: number; label?: string; className?: string; testId?: string }) {
  const pad = Math.max(2, Math.round(size * 0.14));
  const url = logoUrl(name);
  return (
    <span data-testid={testId} className={cx("inline-grid shrink-0 place-items-center rounded-[5px] bg-white ring-1 ring-black/5", className)}
      style={{ width: size + pad * 2, height: size + pad * 2 }} title={label}>
      {url ? (
        <img src={url} alt={label ?? ""} width={size} height={size} draggable={false} decoding="async" style={{ width: size, height: size, objectFit: "contain" }} />
      ) : (
        <span aria-label={label} className="font-bold text-[#14325c]" style={{ fontSize: Math.round(size * 0.5) }}>{monogram(label ?? name)}</span>
      )}
    </span>
  );
}

export function monogram(s: string): string {
  return s.replace(/[^A-Za-z ]/g, " ").split(/\s+/).filter(Boolean).map((w) => w[0]).join("").slice(0, 2).toUpperCase() || "?";
}

/** Rough text width in px for SVG truncation and label pills (no DOM measuring, so it works in tests). */
export function textWidth(text: string, fontPx: number, mono = false, bold = false): number {
  const f = mono ? 0.6 : bold ? 0.58 : 0.55;
  return text.length * fontPx * f;
}

export function fitText(text: string, maxPx: number, fontPx: number, mono = false, bold = false): string {
  if (textWidth(text, fontPx, mono, bold) <= maxPx) return text;
  const per = fontPx * (mono ? 0.6 : bold ? 0.58 : 0.55);
  const n = Math.max(1, Math.floor(maxPx / per) - 1);
  return `${text.slice(0, n)}…`;
}

export function wrapText(text: string, maxPx: number, fontPx: number, maxLines = 3, bold = false): string[] {
  const words = text.split(/\s+/).filter(Boolean);
  const lines: string[] = [];
  let cur = "";
  let used = 0;
  for (const w of words) {
    const next = cur ? `${cur} ${w}` : w;
    if (textWidth(next, fontPx, false, bold) > maxPx && cur) {
      lines.push(cur);
      cur = w;
      if (lines.length === maxLines) break;
    } else cur = next;
    used += 1;
  }
  if (lines.length < maxLines && cur) lines.push(cur);
  if (used < words.length || (lines.length === maxLines && words.join(" ").length > lines.join(" ").length)) {
    lines[lines.length - 1] = fitText(`${lines[lines.length - 1]} …`, maxPx, fontPx, false, bold);
  }
  return lines.map((l) => fitText(l, maxPx, fontPx, false, bold));
}

/** Relationship / flow label: at most two or three lines, so it fits the gap between boxes. */
export function labelBox(label: string, level: string): { lines: string[]; w: number; h: number; font: number } {
  const font = level === "architecture" ? 11.5 : level === "domain" ? 10.5 : 10;
  const max = level === "architecture" ? 124 : level === "domain" ? 132 : 104;
  const lines = wrapText(label, max, font, level === "column" ? 2 : 3, true);
  const w = Math.max(...lines.map((l) => textWidth(l, font, false, true))) + 14;
  return { lines, w, h: lines.length * (font + 2) + 8, font };
}

/** Short column type ("TIMESTAMP" → "ts", "VARCHAR(64)" → "varchar"). */
export function shortType(t: string): string {
  const s = t.replace(/\(.*\)$/, "").replace("TIMESTAMP WITH TIME ZONE", "ts").replace("DATETIME", "ts");
  return s.length > 9 ? s.slice(0, 9) : s;
}
