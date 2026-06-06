import { lookup } from 'dns/promises';
import { isIP } from 'net';

const DOMAIN_LABEL = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i;
const DOMAIN_REGEX = /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/i;

const BLOCKED_HOSTNAMES = new Set(['localhost', 'localhost.localdomain']);

export function normalizeDomain(input: string): string {
  let domain = input.trim().toLowerCase();
  domain = domain.replace(/^https?:\/\//, '');
  domain = domain.replace(/\/.*$/, '');
  domain = domain.replace(/:\d+$/, '');
  domain = domain.replace(/\.$/, '');
  return domain;
}

export function validateDomain(domain: string): { valid: true } | { valid: false; error: string } {
  if (!domain) {
    return { valid: false, error: 'Domain is required.' };
  }

  if (domain.length > 253) {
    return { valid: false, error: 'Domain exceeds maximum length (253 characters).' };
  }

  if (/[@/\\:?#]/.test(domain)) {
    return { valid: false, error: 'Domain contains invalid characters.' };
  }

  if (isIP(domain)) {
    return { valid: false, error: 'IP addresses are not supported; provide a domain name.' };
  }

  if (BLOCKED_HOSTNAMES.has(domain) || domain.endsWith('.local') || domain.endsWith('.internal')) {
    return { valid: false, error: 'Internal or local hostnames are not allowed.' };
  }

  if (!DOMAIN_REGEX.test(domain)) {
    return { valid: false, error: 'Invalid domain format.' };
  }

  const labels = domain.split('.');
  for (const label of labels) {
    if (!DOMAIN_LABEL.test(label)) {
      return { valid: false, error: `Invalid domain label: "${label}".` };
    }
  }

  return { valid: true };
}

function isPrivateOrReservedIp(ip: string): boolean {
  if (ip === '::1' || ip === '0:0:0:0:0:0:0:1') {
    return true;
  }

  if (ip.includes(':')) {
    const lower = ip.toLowerCase();
    return lower.startsWith('fc') || lower.startsWith('fd') || lower.startsWith('fe80');
  }

  const parts = ip.split('.').map(Number);
  if (parts.length !== 4 || parts.some((n) => Number.isNaN(n) || n < 0 || n > 255)) {
    return true;
  }

  const [a, b] = parts;
  return (
    a === 10 ||
    a === 127 ||
    (a === 172 && b >= 16 && b <= 31) ||
    (a === 192 && b === 168) ||
    (a === 169 && b === 254) ||
    a === 0
  );
}

export async function assertPublicHost(hostname: string): Promise<void> {
  const validation = validateDomain(hostname);
  if (!validation.valid) {
    throw new Error(validation.error);
  }

  const addresses = await lookup(hostname, { all: true });
  for (const record of addresses) {
    if (isPrivateOrReservedIp(record.address)) {
      throw new Error(`Host "${hostname}" resolves to a private or reserved address (${record.address}).`);
    }
  }
}

export function isValidSubdomainName(name: string, apexDomain: string): boolean {
  if (!name || name.startsWith('*.')) {
    return false;
  }

  if (name === apexDomain || !name.endsWith(`.${apexDomain}`)) {
    return false;
  }

  const validation = validateDomain(name);
  return validation.valid;
}
