import axios from 'axios';
import { assertPublicHost } from '../utils/domain';
import { IdentifiedTechnology } from '../types';

const HTTP_TIMEOUT_MS = 8_000;

const ACCEPTABLE_STATUSES = new Set([200, 201, 202, 203, 204, 301, 302, 401, 403, 404, 405]);

function parseServerHeader(value: string): IdentifiedTechnology[] {
  const found: IdentifiedTechnology[] = [];
  const normalized = value.trim();

  const nginxMatch = normalized.match(/nginx\/([\d.]+)/i);
  if (nginxMatch) {
    found.push({ host: '', name: 'nginx', version: nginxMatch[1] });
    return found;
  }

  const apacheMatch = normalized.match(/apache\/([\d.]+)/i);
  if (apacheMatch) {
    found.push({ host: '', name: 'apache', version: apacheMatch[1] });
    return found;
  }

  if (!normalized.includes('/')) {
    found.push({ host: '', name: normalized, version: null });
    return found;
  }

  found.push({ host: '', name: 'Server', version: normalized });
  return found;
}

function detectFromBody(body: string): IdentifiedTechnology[] {
  const found: IdentifiedTechnology[] = [];

  if (/wp-content|wp-includes|wordpress/i.test(body)) {
    const versionMatch = body.match(/WordPress\s+([\d.]+)/i);
    found.push({
      host: '',
      name: 'WordPress',
      version: versionMatch?.[1] ?? null,
    });
  }

  if (/drupal\.settings/i.test(body)) {
    found.push({ host: '', name: 'Drupal', version: null });
  }

  if (/Joomla!/i.test(body)) {
    found.push({ host: '', name: 'Joomla', version: null });
  }

  return found;
}

function dedupeTechnologies(items: IdentifiedTechnology[]): IdentifiedTechnology[] {
  const seen = new Set<string>();
  const unique: IdentifiedTechnology[] = [];

  for (const item of items) {
    const key = `${item.name}|${item.version ?? ''}`;
    if (!seen.has(key)) {
      seen.add(key);
      unique.push(item);
    }
  }

  return unique;
}

async function fetchHost(host: string, useHttps: boolean): Promise<{ headers: Record<string, unknown>; body: string } | null> {
  const url = `${useHttps ? 'https' : 'http'}://${host}`;

  try {
    const response = await axios.get<string>(url, {
      timeout: HTTP_TIMEOUT_MS,
      maxRedirects: 3,
      validateStatus: (status) => ACCEPTABLE_STATUSES.has(status),
      responseType: 'text',
      transformResponse: [(data) => (typeof data === 'string' ? data : String(data ?? ''))],
    });

    return {
      headers: response.headers as Record<string, unknown>,
      body: response.data ?? '',
    };
  } catch {
    return null;
  }
}

export async function getWebTechnologies(host: string): Promise<IdentifiedTechnology[]> {
  console.log(`  [ZOPHIEL]: Fingerprinting ${host}...`);

  try {
    await assertPublicHost(host);
  } catch (error: unknown) {
    const message = error instanceof Error ? error.message : String(error);
    console.warn(`  [ZOPHIEL]: Skipping ${host}: ${message}`);
    return [];
  }

  let response = await fetchHost(host, true);
  if (!response) {
    response = await fetchHost(host, false);
  }

  if (!response) {
    console.warn(`  [ZOPHIEL]: Could not reach ${host} over HTTPS or HTTP.`);
    return [];
  }

  const technologies: IdentifiedTechnology[] = [];

  const serverHeader = response.headers['server'];
  if (serverHeader) {
    technologies.push(
      ...parseServerHeader(String(serverHeader)).map((tech) => ({ ...tech, host })),
    );
  }

  const poweredByHeader = response.headers['x-powered-by'];
  if (poweredByHeader) {
    const poweredBy = String(poweredByHeader).trim();
    const phpMatch = poweredBy.match(/PHP\/([\d.]+)/i);
    if (phpMatch) {
      technologies.push({ host, name: 'PHP', version: phpMatch[1] });
    } else {
      technologies.push({ host, name: 'X-Powered-By', version: poweredBy });
    }
  }

  technologies.push(...detectFromBody(response.body).map((tech) => ({ ...tech, host })));

  return dedupeTechnologies(technologies);
}
