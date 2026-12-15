import { execFileSync } from 'node:child_process';

const BASE_URL = process.env['CIPHERPIX_URL'] || 'http://127.0.0.1:3000';

function runPlaywright(args) {
  return execFileSync('playwright-cli', args, { stdio: 'inherit' });
}

try {
  runPlaywright(['open', BASE_URL]);
  runPlaywright(['resize', '1440', '900']);

  runPlaywright([
    'run-code',
    `async page => {
      const errors = [];
      page.on('console', msg => {
        if (msg.type() === 'error') errors.push(msg.text());
      });
      page.on('pageerror', err => {
        errors.push(String(err));
      });

      // 1. IMAGE (PNG) ADAPTIVE EDGE LSB FLOW
      const imageSecret = 'UI E2E Test Payload - Adaptive Stego & Crypto #42';
      await page.getByPlaceholder('Write the message you want encrypted inside a lossless image, audio, or video container...').fill(imageSecret);
      await page.getByRole('button', { name: /Choose Security/i }).click();
      await page.getByRole('button', { name: 'Passphrase', exact: true }).click();
      await page.getByPlaceholder('Enter a strong passphrase to share separately...').fill('correct-ui-test-passphrase-2026');

      await page.getByRole('switch', { name: /Enable cover photo disguise/i }).click();
      await page.getByRole('button', { name: /Use Sample Cover/i }).click();
      await page.getByText(/Cover Capacity/i).waitFor({ timeout: 10000 });
      await page.getByRole('button', { name: 'Adaptive Edge', exact: true }).click();

      await page.getByRole('button', { name: /Encrypt & Encode PNG/i }).click();
      await page.getByText(/Statistical Resistance/i).waitFor({ timeout: 15000 });
      await page.getByText(/Disguised \\(Adaptive Edge LSB\\)/i).waitFor({ timeout: 5000 });

      await page.getByRole('button', { name: /Test in Decrypt Page/i }).click();

      // Wrong passphrase rejected by AES-GCM tag
      await page.getByPlaceholder('Passphrase provided by sender...').waitFor({ timeout: 10000 });
      await page.getByPlaceholder('Passphrase provided by sender...').fill('wrong-ui-test-passphrase');
      await page.getByRole('button', { name: /Decrypt Message/i }).click();
      await page.getByText(/authentication tag mismatch/i).waitFor({ timeout: 15000 });

      // Correct passphrase reveals plaintext and Hide Now clears it
      await page.getByPlaceholder('Passphrase provided by sender...').fill('correct-ui-test-passphrase-2026');
      await page.getByRole('button', { name: /Decrypt Message/i }).click();
      await page.getByText(imageSecret).waitFor({ timeout: 15000 });
      await page.getByRole('button', { name: /Hide Now/i }).click();

      // 2. AUDIO (WAV) COVER DISGUISE + SECURE LINK FLOW
      const audioSecret = 'UI E2E Audio WAV LSB Secret #88';
      await page.getByRole('button', { name: 'Compose', exact: true }).click();
      await page.getByPlaceholder('Write the message you want encrypted inside a lossless image, audio, or video container...').fill(audioSecret);
      await page.getByRole('button', { name: /Choose Security/i }).click();
      await page.getByRole('button', { name: 'Passphrase', exact: true }).click();
      await page.getByPlaceholder('Enter a strong passphrase to share separately...').fill('audio-passphrase-2026');

      await page.getByRole('tab', { name: /Audio \\(WAV\\)/i }).click();
      await page.getByRole('switch', { name: /Enable cover audio disguise/i }).click();
      await page.getByRole('button', { name: /Use Sample Cover Audio/i }).click();
      await page.getByText(/Audio Cover Capacity/i).waitFor({ timeout: 10000 });

      await page.getByRole('button', { name: /Encrypt & Encode WAV/i }).click();
      await page.getByText(/Generated Lossless WAV/i).waitFor({ timeout: 15000 });
      await page.getByText(/SNR:/i).waitFor({ timeout: 5000 });
      await page.locator('audio').waitFor({ timeout: 5000 });

      await page.getByRole('button', { name: /Generate One-Time Secure Link/i }).click();
      await page.getByLabel('Generated secure link').waitFor({ timeout: 10000 });

      await page.getByRole('button', { name: /Test in Decrypt Page/i }).click();
      await page.getByText(/Audio Stego \\(audio-lsb-1\\)/i).waitFor({ timeout: 10000 });
      await page.getByPlaceholder('Passphrase provided by sender...').fill('audio-passphrase-2026');
      await page.getByRole('button', { name: /Decrypt Message/i }).click();
      await page.getByText(audioSecret).waitFor({ timeout: 15000 });

      // 3. VIDEO (WEBM) CONTAINER + SECURE LINK FLOW
      const videoSecret = 'UI E2E Video WebM Void Secret #99';
      await page.getByRole('button', { name: 'Compose', exact: true }).click();
      await page.getByPlaceholder('Write the message you want encrypted inside a lossless image, audio, or video container...').fill(videoSecret);
      await page.getByRole('button', { name: /Choose Security/i }).click();
      await page.getByRole('button', { name: 'Passphrase', exact: true }).click();
      await page.getByPlaceholder('Enter a strong passphrase to share separately...').fill('video-passphrase-2026');

      await page.getByRole('tab', { name: /Video \\(MP4\\/WebM\\)/i }).click();
      await page.getByRole('button', { name: /Encrypt & Encode Video/i }).click();
      await page.getByText(/WebM EBML Void/i).waitFor({ timeout: 25000 });
      await page.locator('video').waitFor({ timeout: 5000 });

      await page.getByRole('button', { name: /Generate One-Time Secure Link/i }).click();
      await page.getByLabel('Generated secure link').waitFor({ timeout: 10000 });

      await page.getByRole('button', { name: /Test in Decrypt Page/i }).click();
      await page.getByText(/WebM EBML Void/i).waitFor({ timeout: 10000 });
      await page.getByPlaceholder('Passphrase provided by sender...').fill('video-passphrase-2026');
      await page.getByRole('button', { name: /Decrypt Message/i }).click();
      await page.getByText(videoSecret).waitFor({ timeout: 15000 });

      // 4. HOW IT WORKS CHECK
      await page.getByRole('button', { name: /How It Works/i }).click();
      await page.getByText(/statistical steganalysis/i).waitFor({ timeout: 5000 });

      if (errors.length > 0) {
        throw new Error('Browser console/page errors detected: ' + errors.join('; '));
      }
    }`,
  ]);

  console.log('UI smoke suite (Image + Audio + Video) passed.');
} finally {
  try {
    execFileSync('playwright-cli', ['close'], { stdio: 'ignore' });
  } catch {
    // Ignore close errors
  }
}
