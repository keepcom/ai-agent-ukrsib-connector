"""Виписка з Монобанку через офіційний personal API (https://api.monobank.ua/docs/).

Токен: https://api.monobank.ua/ → «Отримати токен». Передається через змінну середовища MONO_TOKEN
(або його підставляє проксі середовища, якщо токен збережений як секрет для api.monobank.ua).

Обмеження API: 1 запит на 60 с до /personal/*, виписка максимум за 31 день + 1 год і 500 операцій за запит.
Скрипт сам ріже період на шматки й чекає між запитами: рік виписки тягнеться ~13 хв на кожну картку.

Запуск:
  python3 mono.py --from 2026-01-01 --out mono.csv
  python3 mono.py --from 2026-11-01 --to 2026-11-30 --out mono.csv
"""
import argparse, csv, datetime, json, os, sys, time, urllib.error, urllib.request
from zoneinfo import ZoneInfo

API = 'https://api.monobank.ua'
KYIV = ZoneInfo('Europe/Kyiv')
PAUSE = 61
CUR = {980: 'UAH', 840: 'USD', 978: 'EUR', 985: 'PLN', 826: 'GBP', 756: 'CHF', 203: 'CZK', 348: 'HUF', 946: 'RON',
       975: 'BGN', 208: 'DKK', 752: 'SEK', 578: 'NOK', 949: 'TRY', 784: 'AED', 376: 'ILS', 981: 'GEL', 392: 'JPY',
       156: 'CNY', 124: 'CAD', 36: 'AUD', 764: 'THB', 818: 'EGP', 360: 'IDR'}
FIELDS = ['id', 'date', 'time', 'bank', 'account', 'amount', 'currency', 'amount_orig', 'currency_orig',
          'mcc', 'description', 'comment', 'status', 'balance_after']
_last = [0.0]


def get(path):
    wait = PAUSE - (time.time() - _last[0])
    if _last[0] and wait > 0:
        time.sleep(wait)
    headers = {'User-Agent': 'ua-bank-sync/1.0'}
    if os.environ.get('MONO_TOKEN'):
        headers['X-Token'] = os.environ['MONO_TOKEN']
    for attempt in range(4):
        _last[0] = time.time()
        try:
            with urllib.request.urlopen(urllib.request.Request(API + path, headers=headers), timeout=60) as r:
                return json.load(r)
        except urllib.error.HTTPError as e:
            body = e.read().decode('utf-8', 'replace')[:300]
            if e.code == 429 and attempt < 3:
                time.sleep(PAUSE)
                continue
            raise RuntimeError(f'HTTP {e.code} {path}: {body}')
        except (urllib.error.URLError, TimeoutError) as e:
            if attempt < 3:
                time.sleep(10)
                continue
            raise RuntimeError(f'мережа: {e}')


def statement(account_id, frm, to):
    """Усі операції за [frm, to] (unix-час). API віддає від нових до старих, максимум 500 за раз."""
    out, step, a = {}, 31 * 86400, frm
    while a < to:
        b = min(a + step, to)
        while True:
            items = get(f'/personal/statement/{account_id}/{a}/{b}')
            out.update({i['id']: i for i in items})
            if len(items) < 500:
                break
            b = min(i['time'] for i in items) - 1
        a = min(a + step, to) + 1
    return list(out.values())


def account_label(acc):
    """Назва рахунку без номерів: black_UAH, white_UAH, fop_USD тощо."""
    return f"{acc.get('type', 'card')}_{CUR.get(acc.get('currencyCode'), acc.get('currencyCode'))}"


def to_row(it, acc):
    dt = datetime.datetime.fromtimestamp(it['time'], KYIV)
    return {
        'id': 'mono_' + it['id'], 'date': dt.strftime('%Y-%m-%d'), 'time': dt.strftime('%H:%M:%S'),
        'bank': 'monobank', 'account': account_label(acc),
        'amount': it['amount'] / 100, 'currency': CUR.get(acc.get('currencyCode'), acc.get('currencyCode')),
        'amount_orig': it['operationAmount'] / 100, 'currency_orig': CUR.get(it['currencyCode'], it['currencyCode']),
        'mcc': it.get('mcc', ''), 'description': it.get('description', ''),
        'comment': ' · '.join(x for x in (it.get('comment', ''), it.get('counterName', '')) if x),
        'status': 'pending' if it.get('hold') else 'settled', 'balance_after': it.get('balance', 0) / 100,
    }


def main():
    p = argparse.ArgumentParser(description='Виписка Монобанку в CSV')
    p.add_argument('--from', dest='frm', required=True, help='YYYY-MM-DD')
    p.add_argument('--to', default=None, help='YYYY-MM-DD, за замовчуванням сьогодні')
    p.add_argument('--out', default='mono.csv')
    p.add_argument('--accounts', default='black,white', help='типи карток через кому, або all')
    a = p.parse_args()

    frm = int(datetime.datetime.fromisoformat(a.frm).replace(tzinfo=KYIV).timestamp())
    to = int(time.time()) if not a.to else int(
        datetime.datetime.combine(datetime.date.fromisoformat(a.to), datetime.time.max, KYIV).timestamp())
    wanted = None if a.accounts == 'all' else set(a.accounts.split(','))

    info = get('/personal/client-info')
    rows, summary = [], []
    for acc in info.get('accounts', []):
        if wanted and acc.get('type') not in wanted:
            continue
        got = [to_row(i, acc) for i in statement(acc['id'], frm, to)]
        rows += got
        summary.append({'account': account_label(acc), 'operations': len(got), 'balance': acc['balance'] / 100,
                        'credit_limit': acc.get('creditLimit', 0) / 100})

    rows.sort(key=lambda r: (r['date'], r['time']))
    with open(a.out, 'w', newline='', encoding='utf-8') as f:
        w = csv.DictWriter(f, fieldnames=FIELDS)
        w.writeheader()
        w.writerows(rows)
    print(json.dumps({'status': 'ok', 'out': a.out, 'accounts': summary}, ensure_ascii=False, indent=1))


if __name__ == '__main__':
    try:
        main()
    except RuntimeError as e:
        print(json.dumps({'status': 'error', 'error': str(e)}, ensure_ascii=False))
        sys.exit(1)
