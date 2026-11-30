import { describe, expect, it } from "vitest";
import { scanUrl } from "../src/index";

describe("scanUrl", () => {
  it("should allow a normal HTTPS URL", () => {
    const result = scanUrl("https://example.com");
    expect(result.score).toBe(0);
    expect(result.riskLevel).toBe("low");
    expect(result.action).toBe("allow");
  });

  it("should increase risk for HTTP URLs", () => {
    const result = scanUrl("http://example.com");
    expect(result.score).toBeGreaterThan(0);
    expect(result.action).toBe("allow");
  });

  it("should detect IP-based URLs as suspicious", () => {
    const result = scanUrl("https://192.168.1.10/login");
    expect(result.score).toBeGreaterThanOrEqual(25);
  });

  it("should increase risk for suspicious TLDs", () => {
    const result = scanUrl("https://example.top");
    expect(result.score).toBeGreaterThanOrEqual(15);
  });

  it("should increase risk for suspicious keywords", () => {
    const result = scanUrl("https://example.com/login/verify");
    expect(result.score).toBeGreaterThan(0);
  });

  it("should block a confirmed threat", () => {
    const result = scanUrl("https://example.com", {
      threats: [{ matched: true, category: "phishing", source: "urlhaus" }]
    });
    expect(result.score).toBe(100);
    expect(result.riskLevel).toBe("critical");
    expect(result.action).toBe("block");
  });

  it("should not block based only on heuristic scoring", () => {
    const result = scanUrl("http://192.168.1.10/login/verify");
    expect(result.action).toBe("warn");
    expect(result.riskLevel).not.toBe("critical");
  });

  it("should reject invalid URLs", () => {
    expect(() => scanUrl("not-a-url")).toThrow();
  });

  it("should return normalized URL", () => {
    const result = scanUrl("https://EXAMPLE.COM/#section");
    expect(result.normalizedUrl).toBe("https://example.com/");
  });
});