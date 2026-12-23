"""Exercise the actual packaged browser codec with five billion synthetic bytes."""
import hashlib
import os
from pathlib import Path
import sys

from playwright.sync_api import sync_playwright

web = Path(sys.argv[1]) / "Web"
with sync_playwright() as pw:
    browser = pw.chromium.launch(executable_path=os.getenv("AEGIS_CHROMIUM"),args=['--no-sandbox'])
    page = browser.new_page()
    page.route("https://preview.invalid/**",lambda route: route.fulfill(
        body="<html></html>",content_type="text/html") if route.request.url.endswith("/")
        else route.fulfill(path=web / route.request.url.rsplit("/",1)[1]))
    page.goto("https://preview.invalid/")
    result=page.evaluate("""async()=>{
      const mod=await import('/codec.js'); await mod.default();
      const h=new mod.StreamDigest("sample.pdf");
      let chunk=new Uint8Array(131072), remaining=5000000000, blocks=0;
      chunk.set(new TextEncoder().encode('%PDF-'));
      for(;remaining>0;blocks++){
        const n=Math.min(remaining,chunk.length);
        if(remaining===n)chunk.set(new TextEncoder().encode('%%EOF'),n-5);
        if(!h.push(chunk.subarray(0,n)))throw Error("block "+blocks);
        if(!blocks)chunk.fill(0);
        remaining-=n;
      }
      return [blocks,h.finish()];
    }""")
    browser.close()
h=hashlib.sha256(b"%PDF-")
chunk=bytes(1_000_000)
for _ in range(4999):
    h.update(chunk)
h.update(chunk[:-10])
h.update(b"%%EOF")
assert result==[38147,h.hexdigest()],result
print('PASS Chromium Wasm 5,000,000,000 bytes / 38,147 blocks, independently matched SHA-256',result[1])
