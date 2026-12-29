import os, time
from playwright.sync_api import sync_playwright
B = 'http://127.0.0.1:8080'
OUT = os.path.abspath('shots/out'); os.makedirs(OUT, exist_ok=True)
def snap(page, name, full=False):
    page.wait_for_timeout(1200)
    page.screenshot(path=f'{OUT}/{name}.png', full_page=full)
    print('shot', name)
def scan(page, url, name):
    page.goto(B + '/index'); page.fill('input[name=url]', url)
    with page.expect_navigation(timeout=120000):
        page.click('form[action="/error"] button[type=submit], form[action="/error"] input[type=submit]')
    snap(page, name)
with sync_playwright() as p:
    br = p.chromium.launch()
    ctx = br.new_context(viewport={'width': 1440, 'height': 810}, device_scale_factor=1.5)
    page = ctx.new_page()
    page.goto(B + '/'); snap(page, '01_landing')
    page.goto(B + '/dashboard'); snap(page, '02_login_redirect')
    page.goto(B + '/login')
    page.fill('form[action="/login"] input[name=username]', 'admin')
    page.fill('form[action="/login"] input[name=password]', 'DemoAdmin2026')
    with page.expect_navigation():
        page.click('form[action="/login"] button[type=submit]')
    snap(page, '03_home_admin')
    for url, name in [('www.utm.my', '04_scan_safe'), ('http://paypal-verify-account.com/login', '05_scan_blacklist'),
                      ('https://example.com/verify-account', '06_scan_keyword'),
                      ('tiada-laman-phishinguard-2026.com', '07_scan_notfound'),
                      ('http://127.0.0.1:8080/admin_panel', '08_scan_ssrf'), ('javascript:alert(1)', '09_scan_invalid')]:
        try: scan(page, url, name)
        except Exception as e: print('fail', name, e)
    page.goto(B + '/dashboard'); snap(page, '10_dashboard')
    for tab in ('users', 'activity', 'blacklist', 'keywords', 'feedback', 'contact'):
        page.goto(B + f'/admin_panel?tab={tab}'); snap(page, f'11_admin_{tab}')
    page.goto(B + '/profile'); snap(page, '12_profile')
    page.goto(B + '/feedback'); snap(page, '13_feedback')
    page.goto(B + '/change_password'); snap(page, '14_change_password')
    page.goto(B + '/contact'); snap(page, '15_contact')
    page.goto(B + '/search?q=paypal'); snap(page, '16_search')
    page.goto(B + '/health'); snap(page, '17_health')
    br.close()
