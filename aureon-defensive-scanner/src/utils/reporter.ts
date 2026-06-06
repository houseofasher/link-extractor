import { ScanResult } from '../types';

export function generateReport(result: ScanResult): void {
  console.log('\n--- AUREON DEFENSIVE SCAN REPORT ---');
  console.log(`Target Domain: ${result.domain}`);
  console.log('------------------------------------');

  console.log('\n[SUBDOMAIN ENUMERATION]');
  if (result.subdomains.length > 0) {
    result.subdomains.forEach((sub) => console.log(`- ${sub}`));
  } else {
    console.log('No subdomains identified.');
  }

  console.log('\n[IDENTIFIED TECHNOLOGIES]');
  if (result.technologies.length > 0) {
    result.technologies.forEach((tech) => {
      console.log(`- ${tech.host}: ${tech.name} (Version: ${tech.version ?? 'Unknown'})`);
    });
  } else {
    console.log('No specific web technologies identified.');
  }

  console.log('\n[POTENTIAL VULNERABILITIES (CVEs)]');
  if (result.vulnerabilities.length > 0) {
    result.vulnerabilities.forEach((vuln) => {
      console.log(`- CVE ID: ${vuln.cveId}`);
      console.log(`  Matched: ${vuln.matchedTechnology}`);
      console.log(`  Description: ${vuln.description}`);
      console.log(`  Severity: ${vuln.severity}${vuln.score !== null ? ` (CVSS ${vuln.score})` : ''}`);
      if (vuln.references.length > 0) {
        console.log(`  References: ${vuln.references.join(', ')}`);
      }
    });
  } else {
    console.log('No CVE records returned for the identified technologies.');
  }

  if (result.warnings.length > 0) {
    console.log('\n[WARNINGS]');
    result.warnings.forEach((warning) => console.log(`- ${warning}`));
  }

  console.log('\n--- END OF REPORT ---');
  console.log('\n[ZOPHIEL]: Verify findings manually before taking action. Only scan domains you are authorized to assess.');
}
