// Product logos ship inside the module (bundled as hashed assets), so the explorer works in any app without a
// public/ folder. Every logo is a transparent PNG; the SVG export embeds them as data URIs.
const FILES = import.meta.glob<string>("./logos/*.png", { eager: true, query: "?url", import: "default" });

export const LOGO_URL: Record<string, string> = Object.fromEntries(
  Object.entries(FILES).map(([path, url]) => [path.split("/").pop()!.replace(/\.png$/, ""), url]),
);

export const hasLogo = (name: string | null | undefined): name is string => !!name && name in LOGO_URL;
