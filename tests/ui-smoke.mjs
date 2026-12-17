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

      // 4. LINK FRAGMENT (#k=...) DIRECT SHARED URL + MANUAL FALLBACK FLOW
      const linkSecret = 'Shared URL #k Fragment E2E Payload #777';
      await page.getByRole('button', { name: 'Compose', exact: true }).click();
      await page.getByPlaceholder('Write the message you want encrypted inside a lossless image, audio, or video container...').fill(linkSecret);
      await page.getByRole('button', { name: /Choose Security/i }).click();
      await page.getByRole('button', { name: 'Link Key (#)', exact: true }).click();
      await page.getByRole('button', { name: /Encrypt & Encode PNG/i }).click();
      await page.getByRole('button', { name: /Generate One-Time Secure Link/i }).click();
      const shareInput = page.getByLabel('Generated secure link');
      await shareInput.waitFor({ timeout: 10000 });
      const generatedShareUrl = await shareInput.inputValue();
      const parsedShareUrl = new URL(generatedShareUrl);
      const expectedKey = new URLSearchParams(parsedShareUrl.hash.slice(1)).get('k');
      if (!expectedKey) {
        throw new Error('Generated share URL is missing #k fragment: ' + generatedShareUrl);
      }

      // Verify #k secret key is never sent in any backend request
      const leakedRequests = [];
      page.on('request', req => {
        const url = req.url();
        const body = req.postData() || '';
        if (url.includes(expectedKey) || body.includes(expectedKey)) {
          leakedRequests.push(url);
        }
      });

      // Open the complete shared URL directly (simulating recipient opening link)
      await page.goto(generatedShareUrl, { waitUntil: 'networkidle' });
      const fragInput = page.locator('#decrypt-fragment-key');
      await fragInput.waitFor({ timeout: 10000 });
      const prefilledVal = await fragInput.inputValue();
      if (prefilledVal !== expectedKey) {
        throw new Error(\`Expected #decrypt-fragment-key to be prefilled with \${expectedKey}, got \${prefilledVal}\`);
      }

      // Test Remove clears the key and Paste restores it from clipboard
      await page.context().grantPermissions(['clipboard-read', 'clipboard-write']);
      await page.evaluate((text) => navigator.clipboard.writeText(text), generatedShareUrl);
      await page.getByRole('button', { name: 'Remove', exact: true }).click();
      if ((await fragInput.inputValue()) !== '') {
        throw new Error('Expected Remove button to clear #decrypt-fragment-key');
      }
      await page.getByRole('button', { name: 'Paste', exact: true }).click();
      await page.waitForFunction(
        (key) => document.getElementById('decrypt-fragment-key')?.value === key,
        expectedKey,
        { timeout: 5000 },
      );

      // Click Decrypt Message and confirm zero "Missing #k fragment" error and plaintext reveal
      await page.getByRole('button', { name: /Decrypt Message/i }).click();
      await page.getByText(linkSecret).waitFor({ timeout: 15000 });
      await page.getByRole('button', { name: /Hide Now/i }).click();

      // Verify manual fallback: open URL without #k, paste key manually, and decrypt
      const urlWithoutHash = \`\${parsedShareUrl.origin}\${parsedShareUrl.pathname}\`;
      await page.goto(urlWithoutHash, { waitUntil: 'networkidle' });
      await fragInput.waitFor({ timeout: 10000 });
      await fragInput.fill(expectedKey);
      await page.getByRole('button', { name: /Decrypt Message/i }).click();
      await page.getByText(linkSecret).waitFor({ timeout: 15000 });

      if (leakedRequests.length > 0) {
        throw new Error('Secret #k fragment key leaked to network requests: ' + leakedRequests.join(', '));
      }

      // 5. ATTACHMENT-ONLY (EMPTY MESSAGE) AUDIO & VIDEO DECRYPTION PREVIEW FLOW
      // Compose with audio attachment only (empty message)
      await page.getByRole('button', { name: 'Compose', exact: true }).click();
      await page.evaluate(() => {
        // Build minimal 16-bit PCM WAV (~0.1s) in browser
        const samples = 4410;
        const buf = new ArrayBuffer(44 + samples * 2);
        const v = new DataView(buf);
        const writeStr = (o, s) => { for (let i = 0; i < s.length; i++) v.setUint8(o + i, s.charCodeAt(i)); };
        writeStr(0, 'RIFF');
        v.setUint32(4, 36 + samples * 2, true);
        writeStr(8, 'WAVE');
        writeStr(12, 'fmt ');
        v.setUint32(16, 16, true);
        v.setUint16(20, 1, true);
        v.setUint16(22, 1, true);
        v.setUint32(24, 44100, true);
        v.setUint32(28, 88200, true);
        v.setUint16(32, 2, true);
        v.setUint16(34, 16, true);
        writeStr(36, 'data');
        v.setUint32(40, samples * 2, true);
        const file = new File([buf], 'voice-only-note.wav', { type: 'audio/wav' });
        const dt = new DataTransfer();
        dt.items.add(file);
        const input = document.getElementById('compose-attachment');
        input.files = dt.files;
        input.dispatchEvent(new Event('change', { bubbles: true }));
      });
      await page.getByText('voice-only-note.wav').waitFor({ timeout: 5000 });
      await page.getByRole('button', { name: /Choose Security/i }).click();
      await page.getByRole('button', { name: 'Passphrase', exact: true }).click();
      await page.getByPlaceholder('Enter a strong passphrase to share separately...').fill('audio-only-passphrase');
      await page.getByRole('button', { name: /Encrypt & Encode PNG/i }).click();
      await page.getByRole('button', { name: /Test in Decrypt Page/i }).click();
      await page.getByPlaceholder('Passphrase provided by sender...').waitFor({ timeout: 10000 });
      await page.getByPlaceholder('Passphrase provided by sender...').fill('audio-only-passphrase');
      await page.getByRole('button', { name: /Decrypt Message/i }).click();
      const audioPreview = page.getByTestId('decrypted-attachment-preview');
      await audioPreview.waitFor({ timeout: 15000 });
      await audioPreview.getByText('voice-only-note.wav', { exact: true }).waitFor({ timeout: 5000 });
      await audioPreview.locator('audio[controls]').waitFor({ timeout: 5000 });

      // Compose with video attachment only (empty message)
      await page.getByRole('button', { name: 'Compose', exact: true }).click();
      await page.evaluate(() => {
        const fakeMp4 = new Uint8Array([
          0x00, 0x00, 0x00, 0x18, 0x66, 0x74, 0x79, 0x70, 0x6d, 0x70, 0x34, 0x32,
          0x00, 0x00, 0x00, 0x00, 0x6d, 0x70, 0x34, 0x32, 0x69, 0x73, 0x6f, 0x6d,
        ]);
        const file = new File([fakeMp4], 'clip-only.mp4', { type: '' });
        const dt = new DataTransfer();
        dt.items.add(file);
        const input = document.getElementById('compose-attachment');
        input.files = dt.files;
        input.dispatchEvent(new Event('change', { bubbles: true }));
      });
      await page.getByText('clip-only.mp4').waitFor({ timeout: 5000 });
      await page.getByRole('button', { name: /Choose Security/i }).click();
      await page.getByRole('button', { name: 'Passphrase', exact: true }).click();
      await page.getByPlaceholder('Enter a strong passphrase to share separately...').fill('video-only-passphrase');
      await page.getByRole('button', { name: /Encrypt & Encode PNG/i }).click();
      await page.getByRole('button', { name: /Test in Decrypt Page/i }).click();
      await page.getByPlaceholder('Passphrase provided by sender...').waitFor({ timeout: 10000 });
      await page.getByPlaceholder('Passphrase provided by sender...').fill('video-only-passphrase');
      await page.getByRole('button', { name: /Decrypt Message/i }).click();
      const videoPreview = page.getByTestId('decrypted-attachment-preview');
      await videoPreview.waitFor({ timeout: 15000 });
      await videoPreview.getByText('clip-only.mp4', { exact: true }).waitFor({ timeout: 5000 });
      await videoPreview.locator('video[controls]').waitFor({ timeout: 5000 });

      // 6. HOW IT WORKS CHECK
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
