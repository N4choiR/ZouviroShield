export class InvalidUrlError extends Error {
  constructor() {
    super("The provided URL is invalid or unsupported.");
    this.name = "InvalidUrlError";
  }
}

export function normalizeUrl(input: string): string {
  if (typeof input !== "string") {
    throw new InvalidUrlError();
  }

  const candidate = input.trim();

  if (!candidate || /[\u0000-\u0020\u007f]/.test(candidate)) {
    throw new InvalidUrlError();
  }

  if (candidate.includes("\\")) {
    throw new InvalidUrlError();
  }

  let url: URL;

  try {
    url = new URL(candidate);
  } catch {
    throw new InvalidUrlError();
  }

  if (url.protocol !== "http:" && url.protocol !== "https:") {
    throw new InvalidUrlError();
  }

  if (!url.hostname || url.username || url.password) {
    throw new InvalidUrlError();
  }

  if (url.hostname.endsWith(".")) {
    url.hostname = url.hostname.slice(0, -1);
  }

  url.hash = "";

  return url.toString();
}