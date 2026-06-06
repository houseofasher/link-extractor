import axios from 'axios';
import { IdentifiedTechnology, Vulnerability } from '../types';

const NVD_BASE_URL = 'https://services.nvd.nist.gov/rest/json/cves/2.0';
const NVD_TIMEOUT_MS = 20_000;
const NVD_RESULTS_PER_PAGE = 5;

interface NvdResponse {
  vulnerabilities?: Array<{
    cve?: {
      id?: string;
      descriptions?: Array<{ lang?: string; value?: string }>;
      references?: Array<{ url?: string }>;
      metrics?: {
        cvssMetricV31?: Array<{ cvssData?: { baseScore?: number; baseSeverity?: string } }>;
        cvssMetricV30?: Array<{ cvssData?: { baseScore?: number; baseSeverity?: string } }>;
        cvssMetricV2?: Array<{ cvssData?: { baseScore?: number } }>;
      };
    };
  }>;
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

const GENERIC_PRODUCT_NAMES = new Set(['server', 'x-powered-by']);
const INFRASTRUCTURE_PRODUCTS = new Set([
  'cloudflare',
  'cloudfront',
  'akamai',
  'envoy',
  'varnish',
  'awselb',
  'amazons3',
  'gws',
]);

function shouldLookup(tech: IdentifiedTechnology): boolean {
  const name = tech.name.trim().toLowerCase();
  if (!name) {
    return false;
  }
  if (GENERIC_PRODUCT_NAMES.has(name) || INFRASTRUCTURE_PRODUCTS.has(name)) {
    return false;
  }
  return true;
}

function buildSearchKeyword(tech: IdentifiedTechnology): string | null {
  if (!shouldLookup(tech)) {
    return null;
  }
  const version = tech.version?.trim();
  if (version && !/^[\d./()\s-]+$/i.test(version)) {
    return tech.name;
  }

  if (version) {
    const productVersion = version.split('/').pop()?.trim();
    if (productVersion && /^\d/.test(productVersion)) {
      return `${tech.name} ${productVersion}`;
    }
  }

  return tech.name;
}

function extractSeverity(cve: NonNullable<NvdResponse['vulnerabilities']>[number]['cve']): { severity: string; score: number | null } {
  const v31 = cve?.metrics?.cvssMetricV31?.[0]?.cvssData;
  if (v31?.baseSeverity) {
    return { severity: v31.baseSeverity.toUpperCase(), score: v31.baseScore ?? null };
  }

  const v30 = cve?.metrics?.cvssMetricV30?.[0]?.cvssData;
  if (v30?.baseSeverity) {
    return { severity: v30.baseSeverity.toUpperCase(), score: v30.baseScore ?? null };
  }

  const v2 = cve?.metrics?.cvssMetricV2?.[0]?.cvssData;
  if (v2?.baseScore !== undefined) {
    const score = v2.baseScore;
    let severity = 'UNKNOWN';
    if (score >= 9) severity = 'CRITICAL';
    else if (score >= 7) severity = 'HIGH';
    else if (score >= 4) severity = 'MEDIUM';
    else severity = 'LOW';
    return { severity, score };
  }

  return { severity: 'UNKNOWN', score: null };
}

async function queryNvd(keyword: string, apiKey?: string): Promise<Vulnerability[]> {
  const headers: Record<string, string> = {};
  if (apiKey) {
    headers.apiKey = apiKey;
  }

  const response = await axios.get<NvdResponse>(NVD_BASE_URL, {
    timeout: NVD_TIMEOUT_MS,
    headers,
    params: {
      keywordSearch: keyword,
      resultsPerPage: NVD_RESULTS_PER_PAGE,
    },
    validateStatus: (status) => status >= 200 && status < 300,
  });

  const vulnerabilities: Vulnerability[] = [];

  for (const entry of response.data.vulnerabilities ?? []) {
    const cve = entry.cve;
    if (!cve?.id) {
      continue;
    }

    const description =
      cve.descriptions?.find((item) => item.lang === 'en')?.value ??
      cve.descriptions?.[0]?.value ??
      'No description available.';

    const { severity, score } = extractSeverity(cve);
    const references = (cve.references ?? [])
      .map((ref) => ref.url)
      .filter((url): url is string => Boolean(url))
      .slice(0, 3);

    vulnerabilities.push({
      cveId: cve.id,
      description,
      severity,
      score,
      references,
      matchedTechnology: keyword,
    });
  }

  return vulnerabilities;
}

export async function lookupCVEs(technologies: IdentifiedTechnology[]): Promise<{ vulnerabilities: Vulnerability[]; warnings: string[] }> {
  const warnings: string[] = [];
  const vulnerabilities: Vulnerability[] = [];
  const seenCveIds = new Set<string>();

  if (technologies.length === 0) {
    return { vulnerabilities, warnings };
  }

  const apiKey = process.env.NVD_API_KEY?.trim();
  const delayMs = apiKey ? 650 : 6_000;

  if (!apiKey) {
    warnings.push('NVD_API_KEY is not set; CVE lookups are rate-limited to ~10 requests per minute.');
  }

  console.log('  [ZOPHIEL]: Querying NVD for identified technologies...');

  const uniqueKeywords = Array.from(
    new Set(
      technologies
        .map((tech) => buildSearchKeyword(tech))
        .filter((keyword): keyword is string => keyword !== null),
    ),
  );

  if (uniqueKeywords.length === 0) {
    warnings.push('No searchable product names were identified for CVE lookup.');
    return { vulnerabilities, warnings };
  }

  for (const keyword of uniqueKeywords) {
    console.log(`    [ZOPHIEL]: NVD keyword search: "${keyword}"`);

    try {
      const results = await queryNvd(keyword, apiKey);
      for (const vuln of results) {
        if (!seenCveIds.has(vuln.cveId)) {
          seenCveIds.add(vuln.cveId);
          vulnerabilities.push(vuln);
        }
      }
    } catch (error: unknown) {
      const message = error instanceof Error ? error.message : String(error);
      warnings.push(`NVD lookup failed for "${keyword}": ${message}`);
      console.error(`      [ZOPHIEL]: NVD error for "${keyword}": ${message}`);
    }

    if (uniqueKeywords.indexOf(keyword) < uniqueKeywords.length - 1) {
      await sleep(delayMs);
    }
  }

  return { vulnerabilities, warnings };
}
