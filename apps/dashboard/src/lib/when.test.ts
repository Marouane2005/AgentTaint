import { describe, expect, it } from "vitest";
import { formatUtcDateTime, utcDateAndTime } from "./when";

describe("formatUtcDateTime", () => {
  it("shows date and minute in UTC", () => {
    expect(formatUtcDateTime("2026-12-05T21:41:10.735+00:00")).toBe("2026-12-05 21:41 UTC");
    expect(formatUtcDateTime("2026-12-05T23:30:00-02:00")).toBe("2026-12-06 01:30 UTC");
  });
  it("treats a zoneless timestamp as UTC and falls back to a dash", () => {
    expect(formatUtcDateTime("2026-12-05T21:41:10")).toBe("2026-12-05 21:41 UTC");
    expect(formatUtcDateTime(null)).toBe("—");
    expect(formatUtcDateTime("not a date")).toBe("—");
  });
});

describe("utcDateAndTime", () => {
  it("splits a timestamp into UTC date and time to the second", () => {
    expect(utcDateAndTime("2026-12-05T23:30:07.5-02:00")).toEqual(["2026-12-06", "01:30:07"]);
    expect(utcDateAndTime(undefined)).toBeNull();
  });
});
