import json,urllib.request,hashlib,time,subprocess
from playwright.sync_api import sync_playwright
with sync_playwright() as p:
    br=p.chromium.launch(); pg=br.new_page(viewport={'width':1300,'height':800})
    errs=[]; pg.on('pageerror', lambda e: errs.append(str(e)))
    pg.goto('http://127.0.0.1:18891/'); pg.fill('#lgUser','admin'); pg.fill('#lgPass','p@ss#1'); pg.click('button[type=submit]'); pg.wait_for_timeout(2000)
    print('badge before:', pg.inner_text('#modeBadge'))
    pg.click('#tabs button[data-page=setup]'); pg.wait_for_timeout(1000)
    print('Save disabled before:', pg.query_selector('button:has-text("Save")').is_disabled())
    open('out/ctl','w').write('a\n'); pg.wait_for_timeout(11000)
    print('badge after a:', pg.inner_text('#modeBadge'), '| toast:', pg.inner_text('#toast').replace('\n',' '))
    sv=pg.query_selector('button:has-text("Save")'); print('Save disabled after a:', sv.is_disabled()); sv.click(); pg.wait_for_timeout(600)
    print('save toast:', pg.inner_text('#toast').replace('\n',' '))
    open('out/ctl','w').write('s\n'); open('out/ctl','w').write('r\n'); pg.wait_for_timeout(11000)
    print('badge after r:', pg.inner_text('#modeBadge'), '| Save disabled:', pg.query_selector('button:has-text("Save")').is_disabled())
    br.close(); print('errors', errs)
