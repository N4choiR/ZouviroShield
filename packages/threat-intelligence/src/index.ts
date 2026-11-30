import type { ThreatMatch, ThreatSource } from "@zouviro-shield/shared-types";

export interface ThreatProvider {
  readonly id: ThreatSource;
  lookup(normalizedUrl: string): Promise<ThreatMatch[]>;
}

export interface ThreatCache {
  get(key: string): Promise<ThreatMatch[] | undefined>;
  set(key: string, matches: ThreatMatch[], ttlMs: number): Promise<void>;
  delete(key: string): Promise<void>;
}

interface CacheEntry {
  matches: ThreatMatch[];
  expiresAt: number;
}

export class InMemoryThreatCache implements ThreatCache {
  private readonly entries = new Map<string, CacheEntry>();

  async get(key: string): Promise<ThreatMatch[] | undefined> {
    const entry = this.entries.get(key);

    if (!entry) return undefined;

    if (Date.now() >= entry.expiresAt) {
      this.entries.delete(key);
      return undefined;
    }

    return entry.matches.map((match) => ({ ...match }));
  }

  async set(
    key: string,
    matches: ThreatMatch[],
    ttlMs: number
  ): Promise<void> {
    if (!Number.isFinite(ttlMs) || ttlMs <= 0) {
      throw new Error("Cache TTL must be a positive finite number.");
    }

    this.entries.set(key, {
      matches: matches.map((match) => ({ ...match })),
      expiresAt: Date.now() + ttlMs
    });
  }

  async delete(key: string): Promise<void> {
    this.entries.delete(key);
  }

  clear(): void {
    this.entries.clear();
  }
}
export { UrlhausProvider } from './providers/urlhaus.provider';
export type { UrlhausProviderOptions } from './providers/urlhaus.provider';

export { ThreatIntelligenceService } from './service';
export type { ThreatIntelligenceOptions, ThreatIntelligenceResult, ThreatProviderError } from './service';
