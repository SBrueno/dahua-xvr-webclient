"""User management end-to-end test against mock_recorder.py.
Usage: python3 users_test.py http://127.0.0.1:18894/   (nvrweb started with -admin)"""
import sys, re
from playwright.sync_api import sync_playwright

B = sys.argv[1] if len(sys.argv) > 1 else 'http://127.0.0.1:18894/'
res, errs = [], []

def check(name, cond):
    res.append(cond); print(('PASS ' if cond else 'FAIL ') + name)

with sync_playwright() as p:
    br = p.chromium.launch(); pg = br.new_page(viewport={'width': 1400, 'height': 900}, ignore_https_errors=True)
    pg.on('pageerror', lambda e: errs.append(str(e)))
    pg.on('dialog', lambda d: d.accept())
    pg.goto(B); pg.fill('#lgUser', 'admin'); pg.fill('#lgPass', 'p@ss#1'); pg.click('button[type=submit]'); pg.wait_for_timeout(1500)
    pg.click('#tabs button[data-page=setup]'); pg.wait_for_timeout(400)
    pg.click('#side button:has-text("Users")'); pg.wait_for_timeout(1000)
    toast = lambda: pg.inner_text('#toast').replace('\n', ' | ')
    rows = lambda: [r.inner_text() for r in pg.query_selector_all('.panel table.grid tr')][1:]
    check('users listed (admin, legacy 888888)', any('admin' in r for r in rows()) and any('888888' in r and 'legacy' in r for r in rows()))
    check('Add enabled in admin mode', not pg.query_selector('button:has-text("Add user")').is_disabled())

    # add
    pg.click('button:has-text("Add user")'); pg.wait_for_timeout(200)
    f = pg.query_selector('.cfg')
    ins = f.query_selector_all('input:not([type=checkbox])')
    ins[0].fill('tester'); ins[1].fill('Test#2026x'); ins[2].fill('Test#2026x')
    f.query_selector('select').select_option('user')
    f.query_selector('button:has-text("View only")').click()
    f.query_selector('button:has-text("Create")').click(); pg.wait_for_timeout(1000)
    check('user created: ' + toast(), 'created' in toast() and any(r.startswith('tester') for r in rows()))

    def test_login(user, pw):
        row = [r for r in pg.query_selector_all('.panel table.grid tr') if r.inner_text().startswith(user)][0]
        row.query_selector('button:has-text("Test login")').click(); pg.wait_for_timeout(200)
        pg.fill('.cfg input[type=password]', pw); pg.click('.cfg button:has-text("Test")'); pg.wait_for_timeout(1200)
        return pg.inner_text('.cfg .bar span')
    out = test_login('tester', 'Test#2026x'); check('new user can log in (hash format correct): ' + out, 'works' in out)
    out = test_login('tester', 'wrongpass'); check('wrong password rejected: ' + out, '✘' in out)

    # change password
    row = [r for r in pg.query_selector_all('.panel table.grid tr') if r.inner_text().startswith('tester')][0]
    row.query_selector('button:has-text("Password")').click(); pg.wait_for_timeout(200)
    pw = pg.query_selector_all('.cfg input[type=password]')
    pw[0].fill('Test#2026x'); pw[1].fill('NewPass#2026'); pw[2].fill('NewPass#2026')
    pg.click('.cfg button:has-text("Change password")'); pg.wait_for_timeout(1000)
    check('password changed: ' + toast(), 'Password changed' in toast())
    out = test_login('tester', 'NewPass#2026'); check('login with new password: ' + out, 'works' in out)

    # wrong old password
    row = [r for r in pg.query_selector_all('.panel table.grid tr') if r.inner_text().startswith('tester')][0]
    row.query_selector('button:has-text("Password")').click(); pg.wait_for_timeout(200)
    pw = pg.query_selector_all('.cfg input[type=password]')
    pw[0].fill('nope'); pw[1].fill('Another#2026'); pw[2].fill('Another#2026')
    pg.click('.cfg button:has-text("Change password")'); pg.wait_for_timeout(1000)
    check('wrong current password refused', 'Password changed' not in toast().split(' | ')[-1])

    # edit
    row = [r for r in pg.query_selector_all('.panel table.grid tr') if r.inner_text().startswith('tester')][0]
    row.query_selector('button:has-text("Edit")').click(); pg.wait_for_timeout(200)
    pg.query_selector_all('.cfg input:not([type=checkbox])')[1].fill('front door viewer')
    pg.click('.cfg button:has-text("Save")'); pg.wait_for_timeout(1000)
    check('user edited', any(r.startswith('tester') and 'front door viewer' in r for r in rows()))
    pg.screenshot(path='out/users.png')

    # delete
    row = [r for r in pg.query_selector_all('.panel table.grid tr') if r.inner_text().startswith('tester')][0]
    row.query_selector('button:has-text("Delete")').click(); pg.wait_for_timeout(1000)
    check('user deleted', not any(r.startswith('tester') for r in rows()))
    adm = [r for r in pg.query_selector_all('.panel table.grid tr') if r.inner_text().startswith('admin')][0]
    check('cannot delete yourself (button disabled)', adm.query_selector('button:has-text("Delete")').is_disabled())

    # server-side self-delete guard
    r = pg.evaluate("""async () => (await fetch('/RPC2',{method:'POST',headers:{'X-Request':'JSON'},
        body:JSON.stringify({method:'userManager.deleteUser',params:{name:'admin'},id:9,session:JSON.parse(sessionStorage.nvr).session})})).text()""")
    check('server refuses deleting own user', 'cannot delete the user you are logged in as' in r)
    br.close()
print('errors:', errs)
print(f"{sum(res)}/{len(res)} passed")
