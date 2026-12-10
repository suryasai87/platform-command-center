import "@testing-library/jest-dom/vitest";
import { cleanup } from "@testing-library/react";
import { afterEach, vi } from "vitest";

// jsdom gaps used by framer-motion, recharts, React Flow and our width hooks.
if (!window.matchMedia) {
  Object.defineProperty(window, "matchMedia", {
    writable: true,
    value: (query: string) => ({
      matches: false, media: query, onchange: null,
      addListener: () => {}, removeListener: () => {}, addEventListener: () => {}, removeEventListener: () => {}, dispatchEvent: () => false,
    }),
  });
}
class RO {
  private cb: ResizeObserverCallback;
  constructor(cb: ResizeObserverCallback) { this.cb = cb; }
  observe(target: Element) {
    this.cb([{ target, contentRect: { width: 1200, height: 800 } } as unknown as ResizeObserverEntry], this as unknown as ResizeObserver);
  }
  unobserve() {}
  disconnect() {}
}
if (!("ResizeObserver" in globalThis)) (globalThis as unknown as { ResizeObserver: unknown }).ResizeObserver = RO;
if (!("DOMMatrixReadOnly" in globalThis)) {
  class DOMMatrixReadOnly {
    m22: number; a = 1; b = 0; c = 0; d = 1; e = 0; f = 0;
    constructor(init?: string | number[]) {
      const s = typeof init === "string" ? init.match(/scale\(([1-9.]+)\)/) : null;
      this.m22 = s ? Number(s[1]) : 1;
    }
  }
  (globalThis as unknown as { DOMMatrixReadOnly: unknown }).DOMMatrixReadOnly = DOMMatrixReadOnly;
  (globalThis as unknown as { DOMMatrix: unknown }).DOMMatrix = DOMMatrixReadOnly;
}
if (!Element.prototype.scrollTo) Element.prototype.scrollTo = function () {} as typeof Element.prototype.scrollTo;
if (!Element.prototype.scrollIntoView) Element.prototype.scrollIntoView = function () {};
Object.defineProperty(navigator, "clipboard", { configurable: true, value: { writeText: vi.fn(async () => {}) } });

afterEach(() => {
  cleanup();
  try { localStorage.clear(); } catch { /* ignore */ }
});

// CSV downloads: jsdom cannot navigate to blob: URLs — swallow programmatic clicks on download anchors.
const anchorClick = HTMLAnchorElement.prototype.click;
HTMLAnchorElement.prototype.click = function click(this: HTMLAnchorElement) {
  if (this.download) return;
  anchorClick.call(this);
};
if (typeof URL.createObjectURL !== "function") (URL as unknown as { createObjectURL: () => string }).createObjectURL = () => "blob:test";
if (typeof URL.revokeObjectURL !== "function") (URL as unknown as { revokeObjectURL: () => void }).revokeObjectURL = () => {};
