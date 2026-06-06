import axios from 'axios';
import { isValidSubdomainName } from '../utils/domain';

const CRT_SH_TIMEOUT_MS = 45_000;
const CRT_SH_RETRIES = 2;

interface CrtShEntry {
  name_value?: string;
}

async function queryCrtSh(domain: string): Promise<CrtShEntry[]> {
  let lastError: unknown;

  for (let attempt = 1; attempt <= CRT_SH_RETRIES; attempt++) {
    try {
      const response = await axios.get<CrtShEntry[]>(
        `https://crt.sh/?q=${encodeURIComponent(`%.${domain}`)}&output=json`,
        {
          timeout: CRT_SH_TIMEOUT_MS,
          validateStatus: (status) => status >= 200 && status < 300,
          transformResponse: [(data) => {
            if (typeof data !== 'string' || !data.trim()) {
              return [];
            }
            try {
              return JSON.parse(data);
            } catch {
              return [];
            }
          }],
        },
      );

      return Array.isArray(response.data) ? response.data : [];
    } catch (error) {
      lastError = error;
      if (attempt < CRT_SH_RETRIES) {
        console.warn(`  [ZOPHIEL]: crt.sh attempt ${attempt} failed, retrying...`);
        await new Promise((resolve) => setTimeout(resolve, 2_000));
      }
    }
  }

  throw lastError;
}

export async function enumerateSubdomains(domain: string, maxSubdomains: number): Promise<string[]> {
  console.log(`  [ZOPHIEL]: Querying Certificate Transparency logs for ${domain}...`);
  const subdomains = new Set<string>();

  try {
    const data = await queryCrtSh(domain);

    for (const entry of data) {
      if (!entry.name_value) {
        continue;
      }

      for (const rawName of entry.name_value.split('\n')) {
        const name = rawName.trim().toLowerCase().replace(/^\*\./, '');
        if (isValidSubdomainName(name, domain)) {
          subdomains.add(name);
        }
        if (subdomains.size >= maxSubdomains) {
          break;
        }
      }

      if (subdomains.size >= maxSubdomains) {
        break;
      }
    }
  } catch (error: unknown) {
    const message = error instanceof Error ? error.message : String(error);
    console.error(`  [ZOPHIEL]: crt.sh lookup failed for ${domain}: ${message}`);
  }

  const results = Array.from(subdomains).sort();
  if (results.length >= maxSubdomains) {
    console.warn(`  [ZOPHIEL]: Subdomain list capped at ${maxSubdomains}.`);
  }

  return results;
}
