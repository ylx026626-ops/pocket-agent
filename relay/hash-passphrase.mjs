import { randomBytes, scryptSync } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';

export function hashPassphrase(passphrase) {
  if (!passphrase || Buffer.byteLength(JSON.stringify({ passphrase })) > 4096) {
    throw new Error('Use a nonempty passphrase that fits the 4096-byte auth request.');
  }
  const salt = randomBytes(16);
  const key = scryptSync(passphrase, salt, 32, { N: 16384, r: 8, p: 1 });
  return ['scrypt', 16384, 8, 1, salt.toString('hex'), key.toString('hex')].join('$');
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  try {
    if (process.argv.length > 3) throw new Error('Usage: node hash-passphrase.mjs [passphrase | --generate]');
    let phrase = process.argv[2];
    if (phrase === '--generate') {
      phrase = randomBytes(24).toString('base64url');
      console.error('Generated passphrase (save privately):', phrase);
    }
    console.log(hashPassphrase(phrase ?? readFileSync(0, 'utf8').replace(/\r?\n$/, '')));
  } catch (error) {
    console.error(error.message);
    process.exitCode = 1;
  }
}
