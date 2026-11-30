export type ThreatCategory =
  | "phishing"
  | "malware"
  | "scam"
  | "suspicious"
  | "safe";

export type ThreatSource =
  | "local_database"
  | "urlhaus"
  | "phishtank"
  | "google_safe_browsing"
  | "manual";

export type RiskLevel =
  | "low"
  | "suspicious"
  | "high"
  | "critical";

export type ProtectionAction =
  | "allow"
  | "warn"
  | "block";

export interface ThreatMatch {
  matched: boolean;
  category?: ThreatCategory;
  source?: ThreatSource;
  threatId?: string;
}

export interface ScanResult {
  url: string;
  normalizedUrl: string;
  score: number;
  riskLevel: RiskLevel;
  action: ProtectionAction;
  threats: ThreatMatch[];
  scannedAt: string;
}