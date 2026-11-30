import { afterEach, describe, expect, it, vi } from "vitest";
import { InMemoryThreatCache } from "../src/index";

describe("InMemoryThreatCache", () => {
  afterEach(() => {
    vi.useRealTimers();
  });

  it("should return cached threat matches", async () => {
    const cache = new InMemoryThreatCache();
    const matches = [{ matched: true, category: "malware" as const, source: "urlhaus" as const }];

    await cache.set("example.com", matches, 60000);

    await expect(cache.get("example.com")).resolves.toEqual(matches);
  });

  it("should return undefined for missing entries", async () => {
    const cache = new InMemoryThreatCache();

    await expect(cache.get("missing.com")).resolves.toBeUndefined();
  });

  it("should expire entries after their TTL", async () => {
    vi.useFakeTimers();
    vi.setSystemTime(new Date("2026-12-01T00:00:00Z"));

    const cache = new InMemoryThreatCache();
    const matches = [{ matched: true, category: "malware" as const, source: "urlhaus" as const }];

    await cache.set("example.com", matches, 1000);
    vi.advanceTimersByTime(1001);

    await expect(cache.get("example.com")).resolves.toBeUndefined();
  });

  it("should return copies instead of exposing internal cache data", async () => {
    const cache = new InMemoryThreatCache();
    const matches = [{ matched: true, category: "malware" as const, source: "urlhaus" as const }];

    await cache.set("example.com", matches, 60000);
    const result = await cache.get("example.com");
    result![0].matched = false;

    await expect(cache.get("example.com")).resolves.toEqual(matches);
  });

  it("should reject invalid TTL values", async () => {
    const cache = new InMemoryThreatCache();

    await expect(cache.set("example.com", [], 0)).rejects.toThrow();
    await expect(cache.set("example.com", [], -100)).rejects.toThrow();
    await expect(cache.set("example.com", [], Number.NaN)).rejects.toThrow();
  });

  it("should delete cached entries", async () => {
    const cache = new InMemoryThreatCache();

    await cache.set("example.com", [], 60000);
    await cache.delete("example.com");

    await expect(cache.get("example.com")).resolves.toBeUndefined();
  });

  it("should clear all cached entries", async () => {
    const cache = new InMemoryThreatCache();

    await cache.set("one.com", [], 60000);
    await cache.set("two.com", [], 60000);
    cache.clear();

    await expect(cache.get("one.com")).resolves.toBeUndefined();
    await expect(cache.get("two.com")).resolves.toBeUndefined();
  });
});