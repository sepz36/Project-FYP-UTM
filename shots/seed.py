"""Data demo untuk screenshot pembentangan (SQLite sementara di runner CI sahaja)."""
import os
os.environ['DATABASE_URL'] = ''
import database as db
db.create_db()
os.environ.update(ADMIN_BOOTSTRAP_USERNAME='admin', ADMIN_BOOTSTRAP_EMAIL='admin@phishinguard.my',
                  ADMIN_BOOTSTRAP_PASSWORD='DemoAdmin2026')
db.bootstrap_admin()
for u, e, n, a in [('ali', 'ali@demo.my', 'Ali Ahmad', 22), ('siti', 'siti@demo.my', 'Siti Aminah', 24),
                   ('farid', 'farid@demo.my', 'Farid Hakim', 30)]:
    db.insert_user(u, e, 'DemoUser2026', n, a)
rows = [('ali', 'https://www.utm.my', 'legit', False, 'ML'),
        ('siti', 'https://www.google.com', 'legit', False, 'ML'),
        ('farid', 'http://paypal-verify-account.com/login', 'phishing', True, 'Blacklist'),
        ('ali', 'https://example.com/verify-account', 'phishing', True, 'Keyword'),
        ('siti', 'https://www.wikipedia.org', 'legit', False, 'ML'),
        ('farid', 'http://secure-maybank2u-update.net', 'phishing', True, 'ML'),
        ('ali', 'https://www.ppj.gov.my', 'legit', False, 'ML'),
        ('admin', 'https://www.mykad-semakan.info/login', 'phishing', True, 'ML')]
for r in rows:
    db.log_activity(*r)
db.add_to_blacklist('http://paypal-verify-account.com/login')
db.add_to_blacklist('http://secure-maybank2u-update.net')
db.add_to_blacklist('https://www.mykad-semakan.info/login')
for k in ('verify-account', 'login-update', 'secure-bank'):
    db.add_keyword(k)
db.add_feedback('ali', 'Sistem mudah digunakan dan keputusan imbasan cepat.', 'Praise')
db.add_feedback('siti', 'Cadangan: tambah sejarah imbasan dalam bentuk graf.', 'Suggestion')
db.add_feedback('farid', 'Berjaya mengesan laman bank palsu yang saya terima melalui SMS.', 'Praise')
print('seeded')
