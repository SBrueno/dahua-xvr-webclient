# Preview: default 4-pane grid with only cameras that exist, persistence across pages, maximise/restore
import json
from playwright.sync_api import sync_playwright
B = 'http://127.0.0.1:18888/'; errs = []; reqs = []
chs = lambda: sorted(json.loads(r)['ch'] for r in reqs)
with sync_playwright() as p:
    pg = p.chromium.launch().new_page(viewport={'width': 1500, 'height': 860})
    pg.on('pageerror', lambda e: errs.append(str(e)))
    pg.on('request', lambda r: '/app/stream' in r.url and reqs.append(r.post_data))
    pg.goto(B); pg.fill('#lgUser', 'admin'); pg.fill('#lgPass', 'p@ss#1'); pg.click('button[type=submit]'); pg.wait_for_timeout(2500)
    tiles = lambda: pg.eval_on_selector_all('.host:not([hidden]) .tile', 't=>t.length')
    print('startup panes', tiles(), 'channels', chs(), 'sub', [json.loads(r)['sub'] for r in reqs])
    reqs.clear(); pg.click('#tabs button[data-page=setup]'); pg.wait_for_timeout(600)
    pg.click('#tabs button[data-page=preview]'); pg.wait_for_timeout(1200)
    print('return from setup: new streams', len(reqs), 'panes', tiles())
    reqs.clear(); pg.dblclick('.host:not([hidden]) .tile >> nth=1'); pg.wait_for_timeout(1000)
    print('maximised panes', tiles(), 'streams', chs(), 'sub', [json.loads(r)['sub'] for r in reqs])
    reqs.clear(); pg.dblclick('.host:not([hidden]) .tile >> nth=0'); pg.wait_for_timeout(1200)
    print('restored panes', tiles(), 'streams', chs())
    reqs.clear(); pg.click('button[title="9 window(s)"]'); pg.wait_for_timeout(1200)
    print('9-split streams', chs())
    print('errors', errs)
