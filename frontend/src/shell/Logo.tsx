/** App mark: a lava shield with a teal pulse line (governance + live telemetry). */
export function LogoMark({ size = 28 }: { size?: number }) {
  return (
    <svg width={size} height={size} viewBox="0 0 32 32" aria-hidden="true">
      <rect width="32" height="32" rx="8" fill="hsl(var(--db-lava) / 0.12)" />
      <path d="M16 4.5 26 8.5v7.2c0 6-4.2 10.4-10 11.8C10.2 26.1 6 21.7 6 15.7V8.5Z" fill="none" stroke="hsl(var(--db-lava))" strokeWidth="2.3" strokeLinejoin="round" />
      <path d="M11 16.5h3l1.6-4 2.2 7 1.6-3h1.6" fill="none" stroke="hsl(var(--db-teal))" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" />
    </svg>
  );
}
