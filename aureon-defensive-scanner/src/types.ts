export interface IdentifiedTechnology {
  host: string;
  name: string;
  version: string | null;
}

export interface Vulnerability {
  cveId: string;
  description: string;
  severity: string;
  score: number | null;
  references: string[];
  matchedTechnology: string;
}

export interface ScanResult {
  domain: string;
  subdomains: string[];
  technologies: IdentifiedTechnology[];
  vulnerabilities: Vulnerability[];
  warnings: string[];
}

export interface ScanOptions {
  maxSubdomains: number;
  concurrency: number;
  skipCve: boolean;
}
