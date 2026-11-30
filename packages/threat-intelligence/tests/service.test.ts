import { describe, expect, it, vi } from "vitest";
import { InMemoryThreatCache, ThreatIntelligenceService } from "../src/index";
import type { ThreatProvider } from "../src/index";

describe("ThreatIntelligenceService", () => {
  const url = "https://example.com/test";
  const threat = { matched: true, category: "malware" as const, source: "urlhaus" as const };

  it("should collect threats from providers", async () => {
    const provider: ThreatProvider = {
      id: "urlhaus",
      lookup: vi.fn().mockResolvedValue([threat])
    };
    const service = new ThreatIntelligenceService([provider], new InMemoryThreatCache());

    const result = await service.lookup(url);

    expect(result.threats).toEqual([threat]);
    expect(result.checkedProviders).toEqual(["urlhaus"]);
    expect(result.errors).toEqual([]);
  });

  it("should use cached results on repeated lookups", async () => {
    const lookup = vi.fn().mockResolvedValue([threat]);
    const provider: ThreatProvider = { id: "urlhaus", lookup };
    const service = new ThreatIntelligenceService([provider], new InMemoryThreatCache());

    await service.lookup(url);
    await service.lookup(url);

    expect(lookup).toHaveBeenCalledOnce();
  });

  it("should cache empty results too", async () => {
    const lookup = vi.fn().mockResolvedValue([]);
    const provider: ThreatProvider = { id: "urlhaus", lookup };
    const service = new ThreatIntelligenceService([provider], new InMemoryThreatCache());

    await service.lookup(url);
    await service.lookup(url);

    expect(lookup).toHaveBeenCalledOnce();
  });

  it("should report provider errors without marking the URL safe", async () => {
    const provider: ThreatProvider = {
      id: "urlhaus",
      lookup: vi.fn().mockRejectedValue(new Error("API unavailable"))
    };
    const service = new ThreatIntelligenceService([provider], new InMemoryThreatCache());

    const result = await service.lookup(url);

    expect(result.threats).toEqual([]);
    expect(result.checkedProviders).toEqual([]);
    expect(result.errors).toEqual([{
      provider: "urlhaus",
      message: "API unavailable"
    }]);
  });

  it("should continue when one provider fails", async () => {
    const failedProvider: ThreatProvider = {
      id: "urlhaus",
      lookup: vi.fn().mockRejectedValue(new Error("Unavailable"))
    };
    const workingProvider: ThreatProvider = {
      id: "manual",
      lookup: vi.fn().mockResolvedValue([threat])
    };
    const service = new ThreatIntelligenceService(
      [failedProvider, workingProvider],
      new InMemoryThreatCache()
    );

    const result = await service.lookup(url);

    expect(result.threats).toEqual([threat]);
    expect(result.checkedProviders).toEqual(["manual"]);
    expect(result.errors).toHaveLength(1);
  });

  it("should reject duplicate provider IDs", () => {
    const provider: ThreatProvider = {
      id: "urlhaus",
      lookup: vi.fn().mockResolvedValue([])
    };

    expect(() => new ThreatIntelligenceService(
      [provider, provider],
      new InMemoryThreatCache()
    )).toThrow("Duplicate threat provider IDs are not allowed.");
  });

  it("should reject invalid cache TTL", () => {
    expect(() => new ThreatIntelligenceService(
      [],
      new InMemoryThreatCache(),
      { cacheTtlMs: 0 }
    )).toThrow("Cache TTL must be a positive finite number.");
  });
});