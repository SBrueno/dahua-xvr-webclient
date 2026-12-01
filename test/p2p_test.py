from playwright.sync_api import sync_playwright
errs=[]
with sync_playwright() as p:
    br=p.chromium.launch(); pg=br.new_page(viewport={'width':1300,'height':900})
    pg.on('console', lambda m: m.type=='error' and errs.append(m.text)); pg.on('pageerror', lambda e: errs.append(str(e)))
    pg.goto('http://127.0.0.1:18890/'); pg.fill('#lgUser','admin'); pg.fill('#lgPass','p@ss#1'); pg.click('button[type=submit]'); pg.wait_for_timeout(2000)
    pg.click('#tabs button[data-page=info]'); pg.wait_for_timeout(500); pg.click('#side button:has-text("P2P")'); pg.wait_for_timeout(1500)
    pg.click('button:has-text("Show QR code")'); pg.wait_for_timeout(500)
    pg.screenshot(path='out/s8_p2p.png'); pg.query_selector('.qrbox canvas').screenshot(path='out/qr.png')
    print(pg.inner_text('.kv')); br.close()
print('errors:', errs)
