import sys
sys.path.insert(0, '.')
from dashboard.app import app

c = app.test_client()

r1 = c.get('/')
print('Page / status:', r1.status_code)

r2 = c.get('/static/css/style.css')
print('CSS status:', r2.status_code)
print('CSS bytes:', len(r2.data))
print('CSS first 100:', r2.data[:100].decode('utf-8', errors='ignore'))

r3 = c.get('/recon')
print('Recon page:', r3.status_code)

r4 = c.get('/prediction')
print('Prediction page:', r4.status_code)

r5 = c.get('/pentest')
print('Pentest page:', r5.status_code)
