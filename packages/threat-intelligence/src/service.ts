import type { ThreatMatch, ThreatSource } from "@zouviro-shield/shared-types";
import type { ThreatCache, ThreatProvider } from "./index";

export interface ThreatProviderError {
  provider: ThreatSource;
  message: string;
}

export interface ThreatIntelligenceResult {
  threats: ThreatMatch[];
  checkedProviders: ThreatSource[];
  errors: ThreatProviderError[];
}

export interface ThreatIntelligenceOptions {
  cacheTtlMs?: number;
}

export class ThreatIntelligenceService {
  private readonly cacheTtlMs: number;

  constructor(
    private readonly providers: ThreatProvider[],
    private readonly cache: ThreatCache,
    options: ThreatIntelligenceOptions = {}
  ) {
    this.cacheTtlMs = options.cacheTtlMs ?? 300000;

    if (!Number.isFinite(this.cacheTtlMs) || this.cacheTtlMs <= 0) {
      throw new Error("Cache TTL must be a positive finite number.");
    }

    const providerIds = providers.map((provider) => provider.id);
    if (new Set(providerIds).size !== providerIds.length) {
      throw new Error("Duplicate threat provider IDs are not allowed.");
    }
  }

  async lookup(normalizedUrl: string): Promise<ThreatIntelligenceResult> {
    const results = await Promise.all(
      this.providers.map(async (provider) => {
        try {
          const cacheKey = `${provider.id}:${normalizedUrl}`;
          const cached = await this.cache.get(cacheKey);

          if (cached !== undefined) {
            return { provider: provider.id, threats: cached, error: undefined };
          }

          const threats = await provider.lookup(normalizedUrl);
          await this.cache.set(cacheKey, threats, this.cacheTtlMs);

          return { provider: provider.id, threats, error: undefined };
        } catch (error) {
          return {
            provider: provider.id,
            threats: [],
            error: error instanceof Error ? error.message : "Unknown provider error"
          };
        }
      })
    );

    return {
      threats: results.flatMap((result) => result.threats),
      checkedProviders: results
        .filter((result) => result.error === undefined)
        .map((result) => result.provider),
      errors: results
        .filter((result) => result.error !== undefined)
        .map((result) => ({
          provider: result.provider,
          message: result.error!
        }))
    };
  }
}