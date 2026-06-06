import { Command } from 'commander';
import dotenv from 'dotenv';
import { scanDomain } from './scanner';

dotenv.config();

const program = new Command();

program
  .name('aureon-scanner')
  .description('A TypeScript-based tool for external attack surface management.')
  .version('1.0.0');

program
  .command('scan <domain>')
  .description('Initiate a defensive security scan for the specified domain.')
  .option('--max-subdomains <n>', 'Maximum subdomains to collect from CT logs', '100')
  .option('--concurrency <n>', 'Parallel HTTP fingerprint requests', '5')
  .option('--skip-cve', 'Skip NVD CVE lookup', false)
  .action(async (domain: string, opts: { maxSubdomains: string; concurrency: string; skipCve?: boolean }) => {
    const maxSubdomains = Number.parseInt(opts.maxSubdomains, 10);
    const concurrency = Number.parseInt(opts.concurrency, 10);

    if (Number.isNaN(maxSubdomains) || maxSubdomains < 1 || maxSubdomains > 500) {
      console.error('[ZOPHIEL]: --max-subdomains must be between 1 and 500.');
      process.exitCode = 1;
      return;
    }

    if (Number.isNaN(concurrency) || concurrency < 1 || concurrency > 20) {
      console.error('[ZOPHIEL]: --concurrency must be between 1 and 20.');
      process.exitCode = 1;
      return;
    }

    console.log(`[ZOPHIEL]: Initiating defensive scan for domain: ${domain}`);

    try {
      await scanDomain(domain, {
        maxSubdomains,
        concurrency,
        skipCve: Boolean(opts.skipCve),
      });
      console.log(`[ZOPHIEL]: Scan complete for domain: ${domain}`);
    } catch (error: unknown) {
      const message = error instanceof Error ? error.message : String(error);
      console.error(`[ZOPHIEL]: Scan failed: ${message}`);
      process.exitCode = 1;
    }
  });

program.parse(process.argv);
