// Screen-reader announcements (WCAG 2.2 SC 4.1.3). Content inserted together with its live-region role is not
// reliably announced (VoiceOver in particular), so the shell renders two persistent, empty live regions and every
// status message is written into them. Clearing first and writing on the next frame makes a repeated message
// announce again.
const IDS = { polite: "safe-live-polite", assertive: "safe-live-assertive" } as const;

export function announce(message: string | null | undefined, politeness: "polite" | "assertive" = "polite"): void {
  if (typeof document === "undefined") return;
  const text = (message ?? "").replace(/\s+/g, " ").trim();
  const el = document.getElementById(IDS[politeness]);
  if (!el || !text) return;
  el.textContent = "";
  window.requestAnimationFrame(() => {
    el.textContent = text.slice(0, 300);
  });
}

export const LIVE_REGION_IDS = IDS;
