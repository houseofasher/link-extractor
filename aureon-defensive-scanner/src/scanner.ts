import { lookup } from 'dns/promises';
import { enumerateSubdomains } from './modules/subdomain_enum';
import { getWebTechnologies } from './modules/tech_fingerprint';
import { lookupCVEs } from './modules/cve_lookup';
import { generateReport } from './utils/reporter';
import { normalizeDomain, validateDomain } from './utils/domain';
import { mapWithConcurrency } from './utils/concurrency';
import { IdentifiedTechnology, ScanOptions, ScanResult } from './types';

function dedupeTechnologies(items: IdentifiedTechnology[]): IdentifiedTechnology[] {
  const seen = new Set<string>();
  const unique: IdentifiedTechnology[] = [];

  for (const item of items) {
    const key = `${item.host}|${item.name}|${item.version ?? ''}`;
    if (!seen.has(key)) {
      seen.add(key);
      unique.push(item);
    }
  }

  return unique;
}

async function filterResolvableHosts(hosts: string[]): Promise<string[]> {
  const checks = await Promise.all(
    hosts.map(async (host) => {
      try {
        await lookup(host);
        return host;
      } catch {
        return null;
      }
    }),
  );

  return checks.filter((host): host is string => host !== null);
}

export async function scanDomain(rawDomain: string, options: ScanOptions): Promise<ScanResult> {
  const domain = normalizeDomain(rawDomain);
  const validation = validateDomain(domain);

  if (!validation.valid) {
    throw new Error(validation.error);
  }

  const result: ScanResult = {
    domain,
    subdomains: [],
    technologies: [],
    vulnerabilities: [],
    warnings: [],
  };

  console.log('[ZOPHIEL]: Enumerating subdomains...');
  try {
    result.subdomains = await enumerateSubdomains(domain, options.maxSubdomains);
    console.log(`[ZOPHIEL]: Found ${result.subdomains.length} subdomains.`);
  } catch (error: unknown) {
    const message = error instanceof Error ? error.message : String(error);
    result.warnings.push(`Subdomain enumeration failed: ${message}`);
    console.error(`[ZOPHIEL]: Subdomain enumeration error: ${message}`);
  }

  const candidateHosts = Array.from(new Set([domain, ...result.subdomains]));
  const hosts = await filterResolvableHosts(candidateHosts);

  if (hosts.length < candidateHosts.length) {
    const skipped = candidateHosts.length - hosts.length;
    result.warnings.push(`Skipped ${skipped} host(s) that do not resolve in DNS.`);
  }

  console.log(`[ZOPHIEL]: Fingerprinting ${hosts.length} resolvable host(s)...`);

  const fingerprintResults = await mapWithConcurrency(
    hosts,
    options.concurrency,
    async (host) => getWebTechnologies(host),
  );

  result.technologies = dedupeTechnologies(fingerprintResults.flat());
  console.log(`[ZOPHIEL]: Identified ${result.technologies.length} technology entries.`);

  if (!options.skipCve) {
    console.log('[ZOPHIEL]: Looking up CVEs for identified technologies...');
    const cveResult = await lookupCVEs(result.technologies);
    result.vulnerabilities = cveResult.vulnerabilities;
    result.warnings.push(...cveResult.warnings);
    console.log(`[ZOPHIEL]: Found ${result.vulnerabilities.length} CVE record(s).`);
  } else {
    result.warnings.push('CVE lookup skipped (--skip-cve).');
  }

  console.log('[ZOPHIEL]: Generating scan report...');
  generateReport(result);

  return result;
}
