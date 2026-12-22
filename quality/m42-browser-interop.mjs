/* Test-only Node harness for browser WebCrypto ↔ Python endpoint interoperability. */
import fs from 'node:fs';
await import('../managed_control/password-browser.js');
const key=JSON.parse(fs.readFileSync(process.argv[2],'utf8'));
const password=process.argv[3]||'Test-Only-Strong-Password!2026';
const result=await globalThis.AegisM42Seal.seal(password,key);
process.stdout.write(JSON.stringify(result));
