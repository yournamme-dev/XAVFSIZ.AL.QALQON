from fastapi.testclient import TestClient
import pytest
from app.main import app
client=TestClient(app)
H={'X-Guest-Session':'test-v55-guest'}
def test_message_scan_persists_without_raw_text():
    secret="Darhol login parolingiz va OTP kodni yuboring, karta payment kerak"
    r=client.post('/api/v1/scans/message',json={'text':secret,'channel':'telegram'},headers=H); assert r.status_code==200
    d=r.json(); assert d['scanner']=='message'; assert d['risk']['score']>0; assert secret not in d['target']
    h=client.get('/api/v1/scans?scanner=message',headers=H).json(); assert any(x['id']==d['scan_id'] for x in h)
def test_email_scan():
    r=client.post('/api/v1/scans/email',json={'subject':'Urgent','body':'Verification code va password yuboring','sender':'support@example.com'},headers=H); assert r.status_code==200; assert r.json()['scanner']=='email'

def test_social_engineering_is_explicit_only_when_signals_exist():
    safe=client.post('/api/v1/scans/message',json={'text':'Salom. Ertaga soat 10:00 da yig‘ilish bo‘ladi.'},headers=H).json()
    risky=client.post('/api/v1/scans/message',json={'text':'Men administrator yordamchisiman. Tasdiqlash kodini hozir yuboring.'},headers=H).json()
    assert 'social_engineering' not in {item['key'] for item in safe['evidence']}
    assert 'social_engineering' in {item['key'] for item in risky['evidence']}

def test_email_optional_headers_and_attachment_metadata():
    response=client.post('/api/v1/scans/email',json={
        'subject':'Tekshiruv', 'body':'Oddiy xat.', 'sender':'info@example.org',
        'headers':'From: info@example.org\nReceived: local',
        'attachment_name':'report.pdf', 'attachment_content_type':'application/pdf', 'attachment_size':128,
    },headers=H)
    assert response.status_code==200
    data=response.json(); keys={item['key'] for item in data['evidence']}
    assert {'email_headers','attachment_metadata'} <= keys
    assert 'Email header ma’lumotlari taqdim etilmagan.' not in data['limitations']
    assert 'Attachment taqdim etilmagan.' not in data['limitations']

def test_email_missing_optional_metadata_is_transparent():
    response=client.post('/api/v1/scans/email',json={'subject':'Tekshiruv','body':'Oddiy xat.','sender':'info@example.org'},headers=H)
    assert response.status_code==200
    assert 'Email header ma’lumotlari taqdim etilmagan.' in response.json()['limitations']
    assert 'Attachment taqdim etilmagan.' in response.json()['limitations']


@pytest.mark.parametrize('payload,expected_keys,minimum_score',[
    ({'subject':'Yig‘ilish haqida','body':'Ertaga soat 10:00 da yig‘ilish bo‘ladi.','sender':'info@example.org'},set(),0),
    ({'subject':'Hisobingiz bloklanadi','body':'Hisobingizni saqlash uchun login va parolingizni darhol yuboring.','sender':'security@example.org'},{'urgency','credentials'},1),
    ({'subject':'','body':'Men administrator yordamchisiman. Tasdiqlash kodini hozir yuboring.','sender':'admin@example.org'},{'urgency','otp'},1),
    ({'subject':'','body':'Qo‘shimcha ma’lumot uchun https://example.com/verify manziliga kiring.','sender':'info@example.org'},{'embedded_urls'},0),
])
def test_email_bmi_signal_matrix(payload, expected_keys, minimum_score):
    response=client.post('/api/v1/scans/email',json=payload,headers=H)
    assert response.status_code==200
    data=response.json()
    assert data['scanner']=='email'
    assert {'risk','evidence','recommendations','limitations'} <= data.keys()
    by_key={item['key']:item for item in data['evidence']}
    assert expected_keys <= by_key.keys()
    assert data['risk']['score']>=minimum_score
    if expected_keys=={'embedded_urls'}:
        assert by_key['embedded_urls']['status']=='info'
        assert data['risk']['level']=='low'
    else:
        assert all(by_key[key]['status']=='warning' for key in expected_keys)
def test_universal_url():
    r=client.post('/api/v1/scans/universal',json={'content':'https://example.com','kind':'auto'},headers=H); assert r.status_code==200; assert r.json()['scanner']=='url'
def test_file_scan_hash_only():
    r=client.post('/api/v1/scans/file',files={'file':('report.pdf',b'%PDF-1.7\nhello','application/pdf')},headers=H); assert r.status_code==200
    d=r.json(); assert d['scanner']=='file'; assert d['normalized_target'].startswith('sha256:')

def test_file_metadata_evidence_and_limitation():
    import io, zipfile
    from pypdf import PdfWriter

    pdf=io.BytesIO(); writer=PdfWriter(); writer.add_blank_page(width=72, height=72); writer.add_metadata({'/Title':'Safe fixture'}); writer.write(pdf)
    pdf_result=client.post('/api/v1/scans/file',files={'file':('report.pdf',pdf.getvalue(),'application/pdf')},headers=H)
    assert pdf_result.status_code==200
    pdf_data=pdf_result.json(); assert any(item['key']=='metadata' for item in pdf_data['evidence'])

    docx=io.BytesIO()
    with zipfile.ZipFile(docx,'w') as archive:
        archive.writestr('word/document.xml','<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body/></w:document>')
        archive.writestr('docProps/core.xml','<cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties"><dc:title xmlns:dc="http://purl.org/dc/elements/1.1/">Safe DOCX</dc:title></cp:coreProperties>')
    docx_result=client.post('/api/v1/scans/file',files={'file':('report.docx',docx.getvalue(),'application/vnd.openxmlformats-officedocument.wordprocessingml.document')},headers=H)
    assert docx_result.status_code==200
    assert any(item['key']=='metadata' for item in docx_result.json()['evidence'])

    txt_result=client.post('/api/v1/scans/file',files={'file':('note.txt',b'safe fixture','text/plain')},headers=H)
    assert txt_result.status_code==200
    assert 'Fayl metadata ma’lumoti mavjud emas.' in txt_result.json()['limitations']


@pytest.mark.parametrize('filename,content_type,content,expected_key,minimum_score',[
    ('safe.txt','text/plain',b'Oddiy xavfsiz matn.','document_text_extracted',0),
    ('invoice.pdf.exe','application/octet-stream',b'Bu zararli kod emas; xavfsiz test fixture.','double_extension',1),
])
def test_file_bmi_safe_and_suspicious_fixtures(filename, content_type, content, expected_key, minimum_score):
    """Safe fixtures exercise local indicators; no real malware is uploaded or executed."""
    response=client.post('/api/v1/scans/file',files={'file':(filename,content,content_type)},headers=H)
    assert response.status_code==200
    data=response.json()
    assert data['scanner']=='file'
    assert {'risk','evidence','recommendations','limitations'} <= data.keys()
    by_key={item['key']:item for item in data['evidence']}
    assert expected_key in by_key
    if filename.endswith('.txt'):
        assert by_key[expected_key]['status']=='ok'
        assert data['risk']['level']=='low'
    else:
        assert by_key[expected_key]['status']=='danger'
        assert data['risk']['score']>=minimum_score
def test_scan_detail_and_delete():
    d=client.post('/api/v1/scans/message',json={'text':'oddiy salom'},headers=H).json(); sid=d['scan_id']
    assert client.get(f'/api/v1/scans/{sid}',headers=H).status_code==200
    assert client.delete(f'/api/v1/scans/{sid}',headers=H).status_code==204
    assert client.get(f'/api/v1/scans/{sid}',headers=H).status_code==404
def test_assistant_is_evidence_grounded():
    d=client.post('/api/v1/scans/message',json={'text':'Darhol password va OTP kodni yuboring'},headers=H).json()
    r=client.post('/api/v1/assistant/explain',json={'scan_id':d['scan_id'],'question':'Nega?'},headers=H); assert r.status_code==200
    body=r.json()
    assert body['scan_id']==d['scan_id']
    assert 'Risk Engine' in body['answer_uz']
    assert '### Aniqlangan dalil' in body['answer_uz']
    assert '### Tekshiruv cheklovlari' in body['answer_uz']
    assert body['evidence_keys']
    assert body['sources']


@pytest.mark.parametrize('text,expected', [
    ('Oddiy salom, ertaga uchrashamiz.', {'risk': 'no-warning'}),
    ('Hisobingiz bloklanadi, login va parolingizni darhol yuboring.', {'keys': {'urgency', 'credentials'}}),
    ('Men administrator yordamchisiman, tasdiqlash kodini yuboring.', {'keys': {'otp'}}),
])
def test_assistant_explanation_is_local_and_evidence_bound(text, expected):
    d=client.post('/api/v1/scans/message',json={'text':text},headers=H).json()
    r=client.post('/api/v1/assistant/explain',json={'scan_id':d['scan_id']},headers=H)
    assert r.status_code==200
    body=r.json()
    assert f"{d['risk']['score']}/100" in body['answer_uz']
    assert d['risk']['level'] in body['answer_uz']
    assert str(d['risk']['confidence']) in body['answer_uz']
    if expected.get('risk')=='no-warning':
        assert '100% xavfsiz' in body['answer_uz']
    else:
        assert expected['keys'] <= set(body['evidence_keys'])


def test_assistant_web_header_sources_are_official():
    d=client.post('/api/v1/scans/message',json={'text':'oddiy salom'},headers=H).json()
    from app.models.scan import ScanRecord
    from app.db.session import SessionLocal
    db=SessionLocal()
    try:
        row=db.get(ScanRecord,d['scan_id'])
        row.scanner='web-resource'
        row.evidence=[{'key':'content-security-policy','label':'Content-Security-Policy','status':'warning','detail':'Header aniqlanmadi.','weight':12}]
        db.commit()
    finally:
        db.close()
    r=client.post('/api/v1/assistant/explain',json={'scan_id':d['scan_id']},headers=H)
    assert r.status_code==200
    body=r.json()
    assert any(source['url'].startswith('https://developer.mozilla.org/') for source in body['sources'])
    assert 'Content-Security-Policy' in body['answer_uz']


@pytest.mark.parametrize('kind,payload', [
    ('url', {'url':'https://example.com/verify'}),
    ('file', {'filename':'invoice.pdf.exe','content':b'safe fixture','content_type':'application/octet-stream'}),
])
def test_assistant_preserves_url_and_file_risk(kind, payload):
    if kind == 'url':
        d=client.post('/api/v1/scans/url',json=payload,headers=H).json()
    else:
        d=client.post('/api/v1/scans/file',files={'file':(payload['filename'],payload['content'],payload['content_type'])},headers=H).json()
    r=client.post('/api/v1/assistant/explain',json={'scan_id':d['scan_id']},headers=H)
    assert r.status_code==200
    answer=r.json()['answer_uz']
    assert f"{d['risk']['score']}/100" in answer
    assert d['risk']['level'] in answer
    assert str(d['risk']['confidence']) in answer
def test_blank_message_rejected(): assert client.post('/api/v1/scans/message',json={'text':'   '},headers=H).status_code==422

def test_guest_scan_isolation():
    a={'X-Guest-Session':'guest-a'}; b={'X-Guest-Session':'guest-b'}
    sid=client.post('/api/v1/scans/message',json={'text':'guest isolated'},headers=a).json()['scan_id']
    assert client.get(f'/api/v1/scans/{sid}',headers=b).status_code==404
    assert client.get(f'/api/v1/scans/{sid}',headers=a).status_code==200


def test_profile_offer_scam_signals_are_detected():
    text="Congratulations! Send $50 now to receive your $5,000 reward. Contact us on Telegram."
    r=client.post('/api/v1/scans/message',json={'text':text,'channel':'Profil / Taklif tekshiruvi'},headers=H)
    assert r.status_code==200
    d=r.json()
    assert d['risk']['score'] >= 55
    by_key={e['key']:e for e in d['evidence']}
    assert by_key['urgency']['status']=='warning'
    assert by_key['money']['status']=='warning'
    assert by_key['prize']['status']=='warning'
    assert by_key['off_platform']['status']=='warning'


# `example.com` is IANA-reserved and is used only to verify that message text
# contains a URL; this test does not connect to it or assess its reputation.
@pytest.mark.parametrize('text,key',[
    ('Salom. Ertaga soat 10:00 da yig‘ilish bo‘ladi.', None),
    ('Diqqat! Hisobingiz 10 daqiqada bloklanadi. Darhol tasdiqlang.', 'urgency'),
    ('Hisobingizni saqlab qolish uchun login va parolingizni yuboring.', 'credentials'),
    ('Bankingizdan yuborilgan 6 xonali OTP kodni tasdiqlash uchun yuboring.', 'otp'),
    ('Pulni qaytarish uchun karta raqamingiz va CVV kodni kiriting.', 'financial'),
    ('Muammoni hal qilish uchun AnyDesk orqali ulanishingizga ruxsat bering.', 'remote'),
    ('Telegram orqali administratorga yozing va kodni yuboring.', 'off_platform'),
    ('Hisobingizni tekshirish uchun quyidagi havolaga kiring: https://example.com/verify', 'embedded_urls'),
])
def test_message_signal_matrix(text, key):
    response=client.post('/api/v1/scans/message',json={'text':text,'channel':'message'},headers=H)
    assert response.status_code==200
    data=response.json()
    assert {'risk','evidence','recommendations','limitations'} <= data.keys()
    by_key={item['key']:item for item in data['evidence']}
    if key is None:
        assert data['risk']['level']=='low'
        assert all(item['status']=='ok' for item in data['evidence'])
    else:
        if key == 'embedded_urls':
            assert by_key[key]['status']=='info'
            assert data['risk']['level']=='low'
        else:
            assert by_key[key]['status']=='warning'
            assert data['risk']['score']>0


def test_docx_text_is_extracted_and_risk_scored():
    import io, zipfile
    xml='''<?xml version="1.0" encoding="UTF-8" standalone="yes"?><w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body><w:p><w:r><w:t>Congratulations! Send $50 now to receive your $5,000 reward. Contact us on Telegram.</w:t></w:r></w:p></w:body></w:document>'''
    buf=io.BytesIO()
    with zipfile.ZipFile(buf,'w') as z:
        z.writestr('word/document.xml',xml)
    r=client.post('/api/v1/scans/file',files={'file':('offer.docx',buf.getvalue(),'application/vnd.openxmlformats-officedocument.wordprocessingml.document')},headers=H)
    assert r.status_code==200
    d=r.json(); by_key={e['key']:e for e in d['evidence']}
    assert by_key['document_text_extracted']['status']=='ok'
    assert by_key['document_money']['status']=='warning'
    assert by_key['document_prize']['status']=='warning'
    assert d['risk']['score'] >= 55


def test_scanned_or_unreadable_pdf_is_not_presented_as_content_analyzed():
    r=client.post('/api/v1/scans/file',files={'file':('scan.pdf',b'%PDF-1.7\nnot-a-real-text-layer','application/pdf')},headers=H)
    assert r.status_code==200
    d=r.json(); keys={e['key'] for e in d['evidence']}
    assert 'document_text_unavailable' in keys
    assert 'document_text_extracted' not in keys

def test_threat_ip_without_provider_is_transparent():
    r=client.post('/api/v1/threat-intel/ip',json={'ip':'8.8.8.8'})
    assert r.status_code==200
    body=r.json()
    assert body['provider']=='abuseipdb'
    assert body['configured'] is False
