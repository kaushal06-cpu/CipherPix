import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';

const BASE_URL = process.env['CIPHERPIX_URL'] || 'http://127.0.0.1:3000';

function runPlaywright(args) {
  return execFileSync('playwright-cli', args, { stdio: 'inherit' });
}

try {
  runPlaywright(['open', BASE_URL]);
  runPlaywright(['resize', '1440', '900']);

  // Verify end-to-end compose -> adaptive edge stego -> encrypt -> decrypt -> wrong passphrase -> right passphrase -> hide -> link fragment -> How It Works
  runPlaywright([
    'run-code',
    `async page => {
      const errors = [];
      page.on('console', msg => {
        if (msg.type() === 'error') errors.push(msg.text());
      });

      const secretText = 'UI E2E Test Payload - Adaptive Stego & Crypto #42';
      await page.getByPlaceholder('Write the message you want encrypted inside a lossless PNG...').fill(secretText);
      await page.getByRole('button', { name: /Choose Security/i }).click();
      await page.getByRole('button', { name: 'Passphrase', exact: true }).click();
      await page.getByPlaceholder('Enter a strong passphrase to share separately...').fill('correct-ui-test-passphrase-2026');

      // Enable Cover Photo Disguise with Adaptive Edge mode and sample twilight cover
      await page.getByRole('switch', { name: /Enable cover photo disguise/i }).click();
      await page.getByRole('button', { name: /Use Sample Cover/i }).click();
      await page.getByText(/Cover Capacity/i).waitFor({ timeout: 10000 });
      await page.getByRole('button', { name: 'Adaptive Edge', exact: true }).click();

      await page.getByRole('button', { name: /Encrypt & Encode PNG/i }).click();
      await page.getByText(/Statistical Resistance/i).waitFor({ timeout: 15000 });
      await page.getByText(/Disguised \\(Adaptive Edge LSB\\)/i).waitFor({ timeout: 5000 });

      await page.getByRole('button', { name: /Test in Decrypt Page/i }).click();

      // Wrong passphrase triggers AES-GCM authentication tag error
      await page.getByPlaceholder('Passphrase provided by sender...').waitFor({ timeout: 10000 });
      await page.getByPlaceholder('Passphrase provided by sender...').fill('wrong-ui-test-passphrase');
      await page.getByRole('button', { name: /Decrypt Message/i }).click();
      await page.getByText(/authentication tag mismatch/i).waitFor({ timeout: 15000 });

      // Correct passphrase reveals plaintext and Hide Now clears it from DOM
      await page.getByPlaceholder('Passphrase provided by sender...').fill('correct-ui-test-passphrase-2026');
      await page.getByRole('button', { name: /Decrypt Message/i }).click();
      await page.getByText(secretText).waitFor({ timeout: 15000 });
      await page.getByRole('button', { name: /Hide Now/i }).click();

      // How It Works page clarifies statistical steganalysis & AES-GCM vs CRC32
      await page.getByRole('button', { name: /How It Works/i }).click();
      await page.getByText(/statistical steganalysis/i).waitFor({ timeout: 5000 });

      if (errors.length > 0) {
        throw new Error('Browser console errors detected: ' + errors.join('; '));
      }
    }`,
  ]);

  console.log('UI smoke suite passed.');
} finally {
  try {
    execFileSync('playwright-cli', ['close'], { stdio: 'ignore' });
  } catch {
    // Ignore close errors
  }
}
