import type { ThreatMatch } from "@zouviro-shield/shared-types";
import type { ThreatProvider } from "../index";

interface UrlhausApiResponse {
  query_status?: string;
  id?: string | number;
  url_status?: string;
  threat?: string;
}

export interface UrlhausProviderOptions {
  authKey: string;
  endpoint?: string;
  fetcher?: typeof fetch;
  timeoutMs?: number;
}

export class UrlhausProvider implements ThreatProvider {
  readonly id = "urlhaus" as const;

  private readonly endpoint: string;
  private readonly fetcher: typeof fetch;
  private readonly timeoutMs: number;

  constructor(private readonly options: UrlhausProviderOptions) {
    if (!options.authKey.trim()) {
      throw new Error("URLhaus Auth-Key is required.");
    }

    this.endpoint = options.endpoint ?? "https://urlhaus-api.abuse.ch/v1/url/";
    this.fetcher = options.fetcher ?? fetch;
    this.timeoutMs = options.timeoutMs ?? 10000;
  }

  async lookup(normalizedUrl: string): Promise<ThreatMatch[]> {
    const body = new URLSearchParams({ url: normalizedUrl });

    const response = await this.fetcher(this.endpoint, {
      method: "POST",
      headers: {
        "Auth-Key": this.options.authKey,
        "Content-Type": "application/x-www-form-urlencoded"
      },
      body,
      signal: AbortSignal.timeout(this.timeoutMs)
    });

    if (!response.ok) {
      throw new Error(`URLhaus API returned HTTP ${response.status}.`);
    }

    const data = (await response.json()) as UrlhausApiResponse;

    if (data.query_status === "no_results") return [];

    if (data.query_status !== "ok") {
      throw new Error(`Unexpected URLhaus query status: ${data.query_status ?? "missing"}`);
    }

    if (data.url_status !== "online" || data.threat !== "malware_download" || data.id === undefined) {
      return [];
    }

    return [{
      matched: true,
      category: "malware",
      source: "urlhaus",
      threatId: String(data.id)
    }];
  }
}