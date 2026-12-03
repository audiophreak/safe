import { describe, expect, it } from "vitest";
import { ageSeconds, bytes, cleanText, countedProgress, duration, stateTone } from "./format";

describe("formatting", () => {
  it("formats bytes and unavailable values honestly", () => {
    expect(bytes(1536)).toBe("1.5 KiB");
    expect(bytes(null)).toBe("unavailable");
  });
  it("counts work units only when known", () => {
    expect(countedProgress(3, 10)).toBe("3 of 10 work units");
    expect(countedProgress(3, 0)).toBeNull();
  });
  it("bounds hostile text without interpreting it", () => {
    expect(cleanText("<script>x</script>")).toBe("<script>x</script>");
    expect(cleanText("a".repeat(3000)).length).toBe(2001);
  });
  it("computes ages, durations and tones", () => {
    expect(ageSeconds(new Date(Date.now() - 5000).toISOString())).toBeGreaterThanOrEqual(4);
    expect(duration(3725)).toBe("1h 2m");
    expect(stateTone("FAILED")).toBe("bad");
  });
});
