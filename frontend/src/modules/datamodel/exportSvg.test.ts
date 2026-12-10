import { describe, expect, it, vi } from "vitest";
import fixture from "./__fixtures__/data-model.json";
import { toErModel } from "./adapter";
import { exportLevel, logosUsed, renderErSvg, svgToPngBlob } from "./exportSvg";
import { layoutEr } from "./layout";
import { LEVELS } from "./types";
import { mockRaster } from "./__fixtures__/raster";

const model = toErModel(fixture);
const LOGO = "data:image/png;base64,iVBORw0KGgo=";

describe("SVG export", () => {
  it("every level renders a standalone, well-formed SVG", () => {
    for (const level of LEVELS) {
      const L = layoutEr(model, level);
      const svg = renderErSvg(L, model, { animated: true, logos: { "unity-catalog": LOGO, databricks: LOGO } });
      const doc = new DOMParser().parseFromString(svg, "image/svg+xml");
      expect(doc.getElementsByTagName("parsererror"), level).toHaveLength(0);
      expect(svg.startsWith("<?xml")).toBe(true);
      expect(/viewBox="0 0 [\d.]+ [\d.]+"/.test(svg)).toBe(true);
      expect(doc.getElementsByTagName("animateMotion").length).toBe(L.edges.length);
      // each logo is embedded once, as a <symbol>, and referenced by <use>
      expect(doc.getElementsByTagName("symbol")).toHaveLength(2);
      expect(doc.getElementsByTagName("use").length).toBeGreaterThan(1);
    }
  });

  it("names every table at the Entities and Columns levels, the components at Architecture", () => {
    for (const level of ["entity", "column"] as const) {
      const svg = renderErSvg(layoutEr(model, level), model);
      for (const t of model.tables) expect(svg, `${level} ${t.name}`).toContain(`>${t.name.length > 30 ? t.name.slice(0, 26) : t.name}`);
      expect(svg).not.toContain("animateMotion"); // static unless asked
    }
    const arch = renderErSvg(layoutEr(model, "architecture"), model);
    for (const n of ["System tables", "SCIM + Permissions", "Collector jobs", "Lakebase serving", "Genie space", "Platform Command Center"]) expect(arch).toContain(n);
    expect(arch).toContain("read-only link");
    const dom = renderErSvg(layoutEr(model, "domain"), model);
    for (const d of model.domains) expect(dom).toContain(d.name.split(" ")[0]);
  });

  it("asks only for logos that ship with the module", () => {
    const names = logosUsed(layoutEr(model, "architecture"));
    expect(names).toEqual(expect.arrayContaining(["databricks", "unity-catalog", "lakebase", "genie", "databricks-apps", "delta-lake"]));
    expect(names).not.toContain("lakeflow-jobs"); // no logo file → monogram
  });
});

describe("PNG export", () => {
  it("rasterises the SVG at 2× its viewBox", async () => {
    const { ctx, sizes } = mockRaster();
    const svg = renderErSvg(layoutEr(model, "domain"), model);
    const [, vw, vh] = /viewBox="0 0 ([\d.]+) ([\d.]+)"/.exec(svg)!.map(Number);
    const blob = await svgToPngBlob(svg, 2);
    expect(blob.type).toBe("image/png");
    expect(sizes[0]).toEqual([Math.round(vw * 2), Math.round(vh * 2)]);
    expect(ctx.drawImage).toHaveBeenCalledTimes(1);
  });

  it("steps the scale down when the browser refuses a canvas that large", async () => {
    const { sizes } = mockRaster([null, null]);
    const blob = await svgToPngBlob(renderErSvg(layoutEr(model, "column"), model), 2);
    expect(blob.type).toBe("image/png");
    expect(sizes).toHaveLength(3);
    expect(sizes[2][0]).toBeLessThan(sizes[0][0]);
  });

  it("exportLevel names the file <prefix>-<level> and downloads it", async () => {
    mockRaster();
    vi.stubGlobal("fetch", vi.fn(async () => { throw new Error("offline"); }));
    const urls: Blob[] = [];
    Object.assign(URL, { createObjectURL: vi.fn((b: Blob) => { urls.push(b); return "blob:x"; }), revokeObjectURL: vi.fn() });
    vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(() => {});
    const svg = await exportLevel("svg", layoutEr(model, "entity"), model, { prefix: "platform-command-center-data-model" });
    expect(svg.filename).toBe("platform-command-center-data-model-entities.svg");
    expect(await urls[0].text()).toContain("remediation_request");
    const png = await exportLevel("png", layoutEr(model, "column"), model, { prefix: "platform-command-center-data-model" });
    expect(png.filename).toBe("platform-command-center-data-model-columns.png");
    expect(urls[1].type).toBe("image/png");
  });
});
