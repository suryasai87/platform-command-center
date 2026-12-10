import { vi } from "vitest";

/** jsdom cannot decode images or rasterise: a fake Image that "loads" and a 2D context that records the draw. */
export function mockRaster(blobs: (Blob | null)[] = []) {
  class FakeImage {
    onload: (() => void) | null = null;
    onerror: (() => void) | null = null;
    decoding = "";
    set src(_v: string) { setTimeout(() => this.onload?.(), 0); }
  }
  vi.stubGlobal("Image", FakeImage);
  const sizes: [number, number][] = [];
  const ctx = { drawImage: vi.fn(), imageSmoothingQuality: "" };
  vi.spyOn(HTMLCanvasElement.prototype, "getContext").mockImplementation(function (this: HTMLCanvasElement) {
    sizes.push([this.width, this.height]);
    return ctx as unknown as CanvasRenderingContext2D;
  } as never);
  let i = 0;
  vi.spyOn(HTMLCanvasElement.prototype, "toBlob").mockImplementation((cb: BlobCallback) => {
    const next = i < blobs.length ? blobs[i] : new Blob(["\x89PNG"], { type: "image/png" });
    i += 1;
    cb(next);
  });
  return { ctx, sizes };
}
