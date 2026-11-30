import { describe, expect, it } from "vitest";
import { normalizeUrl, InvalidUrlError } from "../src/index";

describe("normalizeUrl", () => {
  it("should lowercase the hostname", () => {
    expect(normalizeUrl("https://EXAMPLE.COM")).toBe("https://example.com/");
  });

  it("should remove the default HTTPS port", () => {
    expect(normalizeUrl("https://example.com:443")).toBe("https://example.com/");
  });

  it("should remove URL fragments", () => {
    expect(normalizeUrl("https://example.com/page#section")).toBe("https://example.com/page");
  });

  it("should preserve path and query", () => {
    expect(normalizeUrl("https://example.com/Login?next=home")).toBe("https://example.com/Login?next=home");
  });

  it("should convert international domains to ASCII", () => {
    expect(normalizeUrl("https://bücher.example")).toBe("https://xn--bcher-kva.example/");
  });

  it("should reject unsupported protocols", () => {
    expect(() => normalizeUrl("ftp://example.com")).toThrow(InvalidUrlError);
  });

  it("should reject relative URLs", () => {
    expect(() => normalizeUrl("/login")).toThrow(InvalidUrlError);
  });

  it("should reject URLs containing credentials", () => {
    expect(() => normalizeUrl("https://user:pass@example.com")).toThrow(InvalidUrlError);
  });

  it("should reject backslashes", () => {
    expect(() => normalizeUrl("https://example.com\\@evil.com")).toThrow(InvalidUrlError);
  });

  it("should reject embedded whitespace", () => {
    expect(() => normalizeUrl("https://example.com/a b")).toThrow(InvalidUrlError);
  });

  it("should reject empty input", () => {
    expect(() => normalizeUrl("")).toThrow(InvalidUrlError);
  });
});