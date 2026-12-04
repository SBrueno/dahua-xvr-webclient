from playwright.sync_api import sync_playwright
B='http://127.0.0.1:18888/'; errs=[]
with sync_playwright() as p:
    pg=p.chromium.launch().new_page(viewport={'width':1500,'height':860})
    pg.on('pageerror',lambda e:errs.append(str(e)))
    reqs=[]; pg.on('request',lambda r:'/app/stream' in r.url and reqs.append(r.post_data))
    pg.goto(B); pg.fill('#lgUser','admin'); pg.fill('#lgPass','p@ss#1'); pg.click('button[type=submit]'); pg.wait_for_timeout(2500)
    n1=len(reqs); print('initial stream reqs',n1, reqs[:1])
    pg.click('#tabs button[data-page=setup]'); pg.wait_for_timeout(800)
    print('preview hidden on setup:', pg.eval_on_selector('.host','e=>e.hidden'))
    pg.click('#tabs button[data-page=preview]'); pg.wait_for_timeout(1500)
    print('new stream reqs after return:', len(reqs)-n1, '| visible tiles:', pg.eval_on_selector_all('.host:not([hidden]) .tile','t=>t.length'))
    pg.click('.ch-item.open >> nth=0'); pg.wait_for_timeout(300); pg.click('button:has-text("Close all")'); pg.wait_for_timeout(300)
    pg.click('#tabs button[data-page=info]'); pg.wait_for_timeout(600); n2=len(reqs)
    pg.click('#tabs button[data-page=preview]'); pg.wait_for_timeout(1500)
    print('after close-all + return, auto reopened reqs:', len(reqs)-n2)
    pg.screenshot(path='out/persist.png'); print('errors',errs)
