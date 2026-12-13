"""Виписка з Укрсиббанку через API мобільного застосунку UKRSIB online.

Публічного API для фізосіб у банку немає, тому скрипт звертається до того самого сервера, що й застосунок.
Це НЕофіційний доступ: може зламатися після оновлення застосунку, банк може попросити підтвердити вхід.

Секрети (змінні середовища, не в код і не в чат):
  UKRSIB_PHONE     +380XXXXXXXXX
  UKRSIB_PASSWORD  пароль від UKRSIB online
  UKRSIB_STATE     (необов'язково) де зберігати сесію, за замовчуванням ~/.ukrsib_state.enc

Увага: після входу сесія дає повний доступ до рахунку, а не лише читання. Скрипт викликає тільки читання,
але пароль і файл сесії бережи як ключі від банку.

Сесія банку живе ~10 хв без активності, тому кожне вивантаження = новий SMS-код:
  python3 ukrsib.py login                       # банк надішле SMS
  python3 ukrsib.py otp 123456                  # код із SMS (живе ~5 хв)
  python3 ukrsib.py sync --from 2026-11-01 --out ukrsib.csv

Стан входу (id «пристрою», токени) шифрується ключем із пароля (PBKDF2 + AES-GCM): без пароля файл марний.
Потрібен пакет cryptography: pip install cryptography
"""
import argparse, base64, collections, csv, datetime, hashlib, json, os, re, sys, uuid
import urllib.error, urllib.request
from zoneinfo import ZoneInfo

API_URL = 'https://online.ukrsibbank.com/clientendpoint'
APP_VERSION = '2.270.0'
PAGE_SIZE = 300
KYIV = ZoneInfo('Europe/Kyiv')
TOKEN_REJECTION = {'TOKEN_EXPIRED', 'TOKEN_INVALID', '2003', '2050'}
OTP_REQUIRED = {'OTP_REQUIRED', '2020', '2021', '2048'}
INVALID_LOGIN = {'2071'}
FIELDS = ['id', 'date', 'time', 'bank', 'account', 'amount', 'currency', 'amount_orig', 'currency_orig',
          'mcc', 'description', 'comment', 'status', 'auth_code']


class NeedOtp(Exception): pass
class SessionExpired(Exception): pass
class BankError(Exception): pass


# ---------- зашифрований стан ----------
def state_path():
    return os.environ.get('UKRSIB_STATE') or os.path.expanduser('~/.ukrsib_state.enc')


def _key(password, salt):
    return hashlib.pbkdf2_hmac('sha256', password.encode(), salt, 200_000)


def load_state(password):
    p = state_path()
    if not os.path.exists(p):
        return {}
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    try:
        raw = base64.b64decode(open(p, 'rb').read())
        salt, nonce, ct = raw[:16], raw[16:28], raw[28:]
        return json.loads(AESGCM(_key(password, salt)).decrypt(nonce, ct, None))
    except Exception:
        return {}  # пароль змінили: починаємо вхід заново


def save_state(password, state):
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    p = state_path()
    os.makedirs(os.path.dirname(p) or '.', exist_ok=True)
    salt, nonce = os.urandom(16), os.urandom(12)
    ct = AESGCM(_key(password, salt)).encrypt(nonce, json.dumps(state).encode(), None)
    with open(p + '.tmp', 'wb') as f:
        f.write(base64.b64encode(salt + nonce + ct))
    os.chmod(p + '.tmp', 0o600)
    os.replace(p + '.tmp', p)


# ---------- HTTP-клієнт ----------
class Client:
    def __init__(self, phone, password):
        self.phone, self.password = phone, password
        self.st = load_state(password)
        d = self.st.get('device') or {}
        if not d.get('deviceId'):
            d = {'deviceId': str(uuid.uuid4()), 'screenResolution': '1080x2400', 'model': 'Pixel 8',
                 'manufacturer': 'Google', 'os': 'Android 15'}
        self.st['device'] = d

    def save(self):
        save_state(self.password, self.st)

    def _headers(self, extra=None):
        d = self.st['device']
        h = {'screenResolution': d['screenResolution'], 'deviceId': d['deviceId'], 'language': 'UK',
             'channel': 'MOBILE', 'deviceModel': d['model'], 'deviceManufacturer': d['manufacturer'],
             'clientVersion': APP_VERSION, 'clientPlatform': 'Android', 'os': d['os'],
             'requestId': uuid.uuid4().hex, 'Content-Type': 'application/json', 'Accept': 'application/json'}
        if self.st.get('authorization'):
            h['authorization'] = self.st['authorization']
        h.update(extra or {})
        return h

    def _update_auth(self, hdr):
        hdr = {k.lower(): v for k, v in hdr.items()}
        changed = bool(hdr.get('refreshtoken')) and hdr['refreshtoken'] != self.st.get('refreshToken')
        if hdr.get('authorization'):
            self.st['authorization'] = hdr['authorization']
        if hdr.get('refreshtoken'):
            self.st['refreshToken'] = hdr['refreshtoken']
        if changed and self.st.get('authorization'):
            self.save()  # refresh-токен одноразовий: зберігаємо одразу

    def request(self, path, method='GET', body=None, extra=None, allow_expiry=False):
        data = None if body is None else json.dumps(body).encode()
        req = urllib.request.Request(API_URL + path, data=data, method=method, headers=self._headers(extra))
        try:
            with urllib.request.urlopen(req, timeout=60) as resp:
                self._update_auth(dict(resp.headers))
                return json.loads(resp.read().decode() or 'null')
        except urllib.error.HTTPError as e:
            txt = e.read().decode(errors='replace')
            try:
                b = json.loads(txt) or {}
            except ValueError:
                b = {}
            code = str(b.get('errorCode') or '')
            if code in OTP_REQUIRED:
                self._update_auth(dict(e.headers))
                ed = b.get('errorData') or {}
                raise NeedOtp(json.dumps({'otpId': ed.get('otpId'), 'timeout': ed.get('expiredTimeout')}))
            if allow_expiry and code in TOKEN_REJECTION:
                raise SessionExpired(code)
            if path == '/auth/login' and code in INVALID_LOGIN:
                raise BankError('Неправильний телефон або пароль UKRSIB online')
            raise BankError(f"{method} {path}: HTTP {e.code} code={code} {b.get('description') or txt[:200]}")

    # --- вхід ---
    def verify_app(self):
        self.st.pop('authorization', None)
        self.st.pop('refreshToken', None)
        d = self.st['device']
        raw = '.'.join([d['deviceId'], d['model'], d['screenResolution'], d['os']]).encode()
        self.request('/auth/verify-app', 'POST', {'secretString': base64.b64encode(hashlib.sha256(raw).digest()).decode()})

    def start_login(self):
        """Холодний вхід. Банк надсилає SMS і відповідає otpId."""
        self.verify_app()
        try:
            self.request('/auth/login', 'POST', {'phone': self.phone, 'password': self.password})
        except NeedOtp as e:
            self.st['pendingOtp'] = json.loads(str(e))
            self.save()
            raise
        self._post_login()
        self.save()

    def finish_login(self, code):
        p = self.st.get('pendingOtp')
        if not p or not p.get('otpId'):
            raise BankError('Немає входу, що чекає на код: спершу запусти login')
        try:
            self.request('/auth/login', 'POST', {'phone': self.phone, 'password': self.password},
                         extra={'otpId': p['otpId'], 'otpValue': str(code).strip()})
        except NeedOtp:
            self.save()
            raise BankError('Банк не прийняв код (неправильний або прострочений). Запусти login ще раз.')
        self.st.pop('pendingOtp', None)
        if not (self.st.get('authorization') and self.st.get('refreshToken')):
            raise BankError('Після коду банк не видав токени')
        self._post_login()
        self.save()

    def refresh(self):
        if not self.st.get('refreshToken'):
            raise SessionExpired('no-token')
        self.request('/auth/refreshtoken', 'GET', extra={'RefreshToken': self.st['refreshToken']}, allow_expiry=True)
        self.save()
        self._post_login()

    def _post_login(self):
        r = self.request('/profile/postlogin-actions/mandatory', allow_expiry=True) or {}
        acts = r.get('actions') or []
        if 'MUST_SET_PASSWORD' in acts:
            raise BankError('Банк вимагає змінити пароль у застосунку UKRSIB online')
        if 'SHOULD_UPDATE_EMAIL' in acts:
            raise BankError('Банк просить додати або оновити email у застосунку UKRSIB online')

    def authed(self, path, method='GET', body=None):
        try:
            return self.request(path, method, body, allow_expiry=True)
        except SessionExpired:
            self.refresh()
            return self.request(path, method, body)

    # --- дані ---
    def products(self):
        accounts = self.authed('/product/accountlite') or []
        cards = []
        for a in accounts:
            cards += self.authed(f"/product/cardlite?accountId={a['id']}") or []
        return accounts, cards

    def transactions(self, date_from_ms, date_to_ms):
        out, offset, seen = [], 0, set()
        while True:
            page = self.authed('/product/transactions', 'POST', {'dateFrom': date_from_ms, 'dateTo': date_to_ms,
                                                                  'offset': offset, 'count': PAGE_SIZE}) or []
            sig = '|'.join(str(t.get('id')) for t in page)
            if len(page) == PAGE_SIZE and sig in seen:
                break
            seen.add(sig)
            out += page
            if len(page) < PAGE_SIZE:
                break
            offset += len(page)
        return out


# ---------- конвертація ----------
def map_accounts(accounts, cards):
    """id / IBAN / картка банку → коротка назва рахунку (валюта + останні 4 цифри картки)."""
    by_acc = collections.defaultdict(list)
    for c in cards:
        by_acc[str(c.get('accountId'))].append(c)
    amap, labels = {}, {}
    for a in accounts:
        last4 = ''
        for c in by_acc[str(a['id'])]:
            last4 = re.sub(r'\D', '', str(c.get('pan') or c.get('cardNumber') or ''))[-4:] or last4
        label = f"{a.get('currency') or 'UAH'}_{last4 or str(a['id'])[-4:]}"
        labels[label] = a
        amap[str(a['id'])] = label
        if a.get('iban'):
            amap[a['iban']] = label
        for c in by_acc[str(a['id'])]:
            amap['card:' + str(c['id'])] = label
    return amap, labels


def _side_account(side, amap):
    if not side:
        return None
    acc = side.get('account') if isinstance(side.get('account'), dict) else {}
    card = side.get('card') if isinstance(side.get('card'), dict) else {}
    for k in (side.get('accountNumber'), acc.get('number'), acc.get('id'), side.get('accountId')):
        if k is not None and str(k) in amap:
            return amap[str(k)]
    return amap.get('card:' + str(card.get('id'))) if card else None


def _amount_in(t, cur):
    keys = ['blockAmount', 'postAmount', 'operationAmount'] if t.get('status') == 'PROCESSING' \
        else ['postAmount', 'operationAmount', 'blockAmount']
    for k in keys:
        a = t.get(k)
        if a and a.get('currency') == cur and a.get('sum') is not None:
            return float(a['sum'])
    return None


def _auth_code(t):
    for p in t.get('parameters') or []:
        if p.get('label') == 'AUTH_CODE' and p.get('value'):
            return str(p['value'])
    m = re.search(r'код авторизації (\d{6})', t.get('name') or '')
    return m.group(1) if m else ''


def _mask(s):
    """Повні номери карток і рахунків (12–19 цифр) маскуємо: 444111******1234."""
    return re.sub(r'\d{12,}', lambda m: m.group(0)[:6] + '*' * (len(m.group(0)) - 10) + m.group(0)[-4:], s or '')


def convert(t, amap, labels):
    """Одна операція API → рядок CSV або None.
    Переказ між своїми рахунками банк віддає двома записами (EXPENSE і INCOME): беремо «свою» сторону кожного."""
    if t.get('status') == 'REJECTED':
        return None
    expense = t.get('type') == 'EXPENSE'
    account = _side_account(t.get('sender') if expense else t.get('receiver'), amap)
    if not account:
        return None
    cur = labels[account].get('currency') or 'UAH'
    amt = _amount_in(t, cur)
    if amt is None:
        return None
    sign = -1 if expense else 1
    op = t.get('operationAmount') or {}
    dt = datetime.datetime.fromtimestamp((t.get('blockDate') or t.get('operationDate') or t.get('postDate')) / 1000, KYIV)
    name = _mask((t.get('name') or t.get('alias') or '').strip())
    merchant = _mask((t.get('merchantName') or '').strip())
    return {
        'id': f"ukrsib_{t['id']}", 'date': dt.strftime('%Y-%m-%d'), 'time': dt.strftime('%H:%M:%S'),
        'bank': 'ukrsib', 'account': account, 'amount': round(sign * abs(amt), 2), 'currency': cur,
        'amount_orig': round(sign * abs(float(op['sum'])), 2) if op.get('sum') is not None else round(sign * abs(amt), 2),
        'currency_orig': op.get('currency') or cur, 'mcc': t.get('mcc') or '',
        'description': merchant if merchant and expense and t.get('operationType') == 'CARD_PAYMENT' else (
            f'{name} \\ {merchant}' if merchant and merchant not in name else name),
        'comment': t.get('clientDescription') or '',
        'status': 'pending' if t.get('status') == 'PROCESSING' else 'settled', 'auth_code': _auth_code(t),
    }


# ---------- команди ----------
def client():
    phone = os.environ.get('UKRSIB_PHONE', '').strip()
    pw = os.environ.get('UKRSIB_PASSWORD', '')
    if not phone or not pw:
        raise BankError('Задай змінні середовища UKRSIB_PHONE і UKRSIB_PASSWORD')
    m = re.match(r'^(?:380|0)?(\d{9})$', re.sub(r'\D', '', phone))
    if not m:
        raise BankError('UKRSIB_PHONE має бути у форматі +380XXXXXXXXX')
    return Client('+380' + m.group(1), pw)


def cmd_login(_):
    c = client()
    try:
        c.start_login()
        return {'status': 'ok', 'note': 'вхід без SMS'}
    except NeedOtp:
        return {'status': 'need_otp', 'note': 'банк надіслав SMS: python3 ukrsib.py otp <код>'}


def cmd_otp(a):
    client().finish_login(a.code)
    return {'status': 'ok', 'note': 'вхід виконано, тепер sync (сесія живе ~10 хв)'}


def cmd_sync(a):
    c = client()
    try:
        c.refresh()
    except SessionExpired:
        return {'status': 'need_otp', 'note': 'сесія закінчилась: login → otp → sync'}
    accounts, cards = c.products()
    amap, labels = map_accounts(accounts, cards)
    d_from = datetime.date.fromisoformat(a.frm)
    d_to = datetime.date.fromisoformat(a.to) if a.to else datetime.datetime.now(KYIV).date()
    tf = int(datetime.datetime.combine(d_from, datetime.time.min, KYIV).timestamp() * 1000)
    tt = int(datetime.datetime.combine(d_to, datetime.time.max, KYIV).timestamp() * 1000)
    raw = c.transactions(tf, tt)
    c.save()
    rows = [r for r in (convert(t, amap, labels) for t in raw) if r]
    rows = list({(r['id'], r['account']): r for r in rows}.values())  # обидві сторони переказу між своїми рахунками лишаються
    rows.sort(key=lambda r: (r['date'], r['time']))
    with open(a.out, 'w', newline='', encoding='utf-8') as f:
        w = csv.DictWriter(f, fieldnames=FIELDS)
        w.writeheader()
        w.writerows(rows)
    balances = {label: (acc.get('balance') or {}).get('sum') for label, acc in labels.items()}
    return {'status': 'ok', 'out': a.out, 'operations': len(rows), 'skipped': len(raw) - len(rows),
            'balances': balances, 'note': 'для кредитки банк віддає доступний ліміт, а не борг'}


def main():
    p = argparse.ArgumentParser(description='Виписка Укрсиббанку в CSV')
    sp = p.add_subparsers(dest='cmd', required=True)
    sp.add_parser('login').set_defaults(fn=cmd_login)
    o = sp.add_parser('otp')
    o.add_argument('code')
    o.set_defaults(fn=cmd_otp)
    s = sp.add_parser('sync')
    s.add_argument('--from', dest='frm', required=True, help='YYYY-MM-DD')
    s.add_argument('--to', default=None, help='YYYY-MM-DD, за замовчуванням сьогодні')
    s.add_argument('--out', default='ukrsib.csv')
    s.set_defaults(fn=cmd_sync)
    a = p.parse_args()
    try:
        res = a.fn(a)
    except (SessionExpired, NeedOtp):
        res = {'status': 'need_otp', 'note': 'сесія закінчилась: login → otp → sync'}
    except ImportError:
        res = {'status': 'error', 'error': 'потрібен пакет cryptography: pip install cryptography'}
    except (BankError, OSError, ValueError) as e:
        res = {'status': 'error', 'error': f'{type(e).__name__}: {e}'}
    print(json.dumps(res, ensure_ascii=False, indent=1))
    sys.exit(0 if res['status'] == 'ok' else 1)


if __name__ == '__main__':
    main()
