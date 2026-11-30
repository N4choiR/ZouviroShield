import { describe, expect, it, vi } from "vitest";
import { UrlhausProvider } from "../src/providers/urlhaus.provider";

describe("UrlhausProvider", () => {
  const authKey = "test-auth-key";
  const testUrl = "https://example.com/malware.exe";

  function createProvider(payload: unknown, status = 200) {
    const fetcher = vi.fn<typeof fetch>().mockResolvedValue(
      new Response(JSON.stringify(payload), { status })
    );

    return {
      provider: new UrlhausProvider({ authKey, fetcher }),
      fetcher
    };
  }

  it("should detect an online malware URL", async () => {
    const { provider } = createProvider({
      query_status: "ok",
      id: "123456",
      url_status: "online",
      threat: "malware_download"
    });

    await expect(provider.lookup(testUrl)).resolves.toEqual([{
      matched: true,
      category: "malware",
      source: "urlhaus",
      threatId: "123456"
    }]);
  });

  it("should return an empty array when no result exists", async () => {
    const { provider } = createProvider({ query_status: "no_results" });

    await expect(provider.lookup(testUrl)).resolves.toEqual([]);
  });

  it("should ignore offline malware URLs", async () => {
    const { provider } = createProvider({
      query_status: "ok",
      id: "123456",
      url_status: "offline",
      threat: "malware_download"
    });

    await expect(provider.lookup(testUrl)).resolves.toEqual([]);
  });

  it("should throw when the API returns an HTTP error", async () => {
    const { provider } = createProvider({}, 500);

    await expect(provider.lookup(testUrl)).rejects.toThrow(
      "URLhaus API returned HTTP 500."
    );
  });

  it("should reject unexpected API responses", async () => {
    const { provider } = createProvider({ query_status: "invalid_status" });

    await expect(provider.lookup(testUrl)).rejects.toThrow(
      "Unexpected URLhaus query status: invalid_status"
    );
  });

  it("should reject an empty API key", () => {
    expect(() => new UrlhausProvider({ authKey: " " })).toThrow(
      "URLhaus Auth-Key is required."
    );
  });

  it("should send a POST request with the expected headers and URL", async () => {
    const { provider, fetcher } = createProvider({ query_status: "no_results" });

    await provider.lookup(testUrl);

    expect(fetcher).toHaveBeenCalledOnce();

    const [endpoint, options] = fetcher.mock.calls[0];
    expect(endpoint).toBe("https://urlhaus-api.abuse.ch/v1/url/");
    expect(options?.method).toBe("POST");
    expect(new Headers(options?.headers).get("Auth-Key")).toBe(authKey);
    expect(options?.body?.toString()).toBe(
      `url=${encodeURIComponent(testUrl)}`
    );
  });
});