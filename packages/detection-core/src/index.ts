import { normalizeUrl } from "@zouviro-shield/url-normalizer";
import type {
  ScanResult,
  ThreatMatch,
  RiskLevel,
  ProtectionAction
} from "@zouviro-shield/shared-types";

export interface ScanOptions {
  threats?: ThreatMatch[];
}

const SUSPICIOUS_TLDS = new Set([
  "zip", "mov", "top", "click", "work", "country", "gq", "tk"
]);

const SUSPICIOUS_KEYWORDS = [
  "login", "signin", "verify", "verification", "account",
  "password", "secure", "wallet", "update", "authenticate"
];

function isIpAddress(hostname: string): boolean {
  return /^(\d{1,3}\.){3}\d{1,3}$/.test(hostname);
}

function calculateHeuristicScore(url: URL): number {
  let score = 0;
  const hostname = url.hostname.toLowerCase();
  const fullUrl = `${hostname}${url.pathname}${url.search}`.toLowerCase();

  if (url.protocol === "http:") score += 10;
  if (isIpAddress(hostname)) score += 25;
  if (hostname.startsWith("xn--") || hostname.includes(".xn--")) score += 20;

  const labels = hostname.split(".");
  if (labels.length >= 5) score += 10;

  const tld = labels[labels.length - 1];
  if (SUSPICIOUS_TLDS.has(tld)) score += 15;

  if (fullUrl.length > 150) score += 10;
  if (fullUrl.length > 250) score += 10;

  const keywordMatches = SUSPICIOUS_KEYWORDS.filter(
    (keyword) => fullUrl.includes(keyword)
  ).length;
  score += Math.min(keywordMatches * 5, 15);

  return Math.min(score, 79);
}

function getRiskLevel(score: number, confirmedThreat: boolean): RiskLevel {
  if (confirmedThreat || score >= 80) return "critical";
  if (score >= 60) return "high";
  if (score >= 30) return "suspicious";
  return "low";
}

function getAction(
  riskLevel: RiskLevel,
  confirmedThreat: boolean
): ProtectionAction {
  if (confirmedThreat) return "block";
  if (riskLevel === "low") return "allow";
  return "warn";
}

export function scanUrl(
  input: string,
  options: ScanOptions = {}
): ScanResult {
  const normalizedUrl = normalizeUrl(input);
  const parsedUrl = new URL(normalizedUrl);
  const threats = options.threats ?? [];

  const confirmedThreat = threats.some((threat) => threat.matched);
  const score = confirmedThreat
    ? 100
    : calculateHeuristicScore(parsedUrl);

  const riskLevel = getRiskLevel(score, confirmedThreat);
  const action = getAction(riskLevel, confirmedThreat);

  return {
    url: input,
    normalizedUrl,
    score,
    riskLevel,
    action,
    threats,
    scannedAt: new Date().toISOString()
  };
}