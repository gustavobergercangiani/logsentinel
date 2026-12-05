"""Analyze OpenSSH failed password events and report suspected brute force."""

import argparse
import csv
import ipaddress
import json
import os
import re
from collections import defaultdict, deque
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path

# Traditional syslog (no year) and ISO 8601 timestamps.
LINE = re.compile(
    r'^(?P<time>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}|'
    r'\d{4}-\d{2}-\d{2}T\S+)\s+\S+\s+sshd(?:-session)?(?:\[\d+\])?:\s+'
    r'Failed password for (?:invalid user )?(?P<user>\S+) from '
    r'(?P<ip>[0-9a-fA-F:.]+) port \d+(?:\s|$)'
)
MONTHS = {month: i for i, month in enumerate(
    'Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec'.split(), 1)}
API_URL = 'https://api.abuseipdb.com/api/v2/check'


@dataclass(frozen=True)
class FailedLogin:
    timestamp: datetime
    ip: str
    username: str


def parse_line(line, year, log_tz=timezone.utc):
    """Return a failed login, or None for irrelevant/invalid lines."""
    match = LINE.match(line)
    if not match:
        return None
    try:
        stamp = match['time']
        if stamp[0].isdigit():
            dt = datetime.fromisoformat(stamp.replace('Z', '+00:00'))
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=log_tz)
        else:
            month, day, clock = stamp.split()
            h, m, s = map(int, clock.split(':'))
            dt = datetime(year, MONTHS[month], int(day), h, m, s, tzinfo=log_tz)
        address = ipaddress.ip_address(match['ip'])
        # Treat IPv4-mapped IPv6 as the same source as its IPv4 address.
        if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
            address = address.ipv4_mapped
        return FailedLogin(dt.astimezone(timezone.utc), str(address), match['user'])
    except (ValueError, KeyError, OverflowError):
        return None


def read_logs(path, year, log_tz=timezone.utc):
    events = []
    total = 0
    with Path(path).open(encoding='utf-8', errors='replace') as stream:
        for line in stream:
            total += 1
            event = parse_line(line, year, log_tz)
            if event is not None:
                events.append(event)
    return events, total


def detect_brute_force(events, min_attempts=6, window_seconds=120):
    """Merge qualifying windows sharing events; separate independent bursts."""
    if min_attempts < 2 or window_seconds < 1:
        raise ValueError('Invalid detection settings')
    by_ip = defaultdict(list)
    for event in events:
        by_ip[event.ip].append(event)
    incidents = []
    for ip, failures in by_ip.items():
        failures.sort(key=lambda e: e.timestamp)
        window = deque()
        bursts = []  # [first event index, last event index, peak window count]
        for right, event in enumerate(failures):
            window.append(right)
            while (event.timestamp - failures[window[0]].timestamp).total_seconds() > window_seconds:
                window.popleft()
            if len(window) < min_attempts:
                continue
            left = window[0]
            if bursts and left <= bursts[-1][1]:
                bursts[-1][1] = right
                bursts[-1][2] = max(bursts[-1][2], len(window))
            else:
                bursts.append([left, right, len(window)])
        for left, right, peak in bursts:
            burst = failures[left:right + 1]
            incidents.append({
                'rule': 'ssh_brute_force', 'severity': 'HIGH', 'ip': ip,
                'first_seen_utc': burst[0].timestamp.isoformat(),
                'last_seen_utc': burst[-1].timestamp.isoformat(),
                'attempts': len(burst), 'peak_attempts_in_window': peak,
                'window_seconds': window_seconds, 'min_attempts': min_attempts,
                'usernames': sorted({event.username for event in burst}),
            })
    return sorted(incidents, key=lambda i: (i['first_seen_utc'], i['ip']))


def check_reputation(ip, api_key, session=None):
    """Query public unicast IPs only; failures never discard local detections."""
    address = ipaddress.ip_address(ip)
    if not address.is_global or address.is_multicast or address.is_reserved:
        return {'status': 'non_public_ip'}
    if not api_key:
        return {'status': 'missing_api_key'}
    import requests
    client = session if session is not None else requests
    try:
        response = client.get(API_URL, params={'ipAddress': ip, 'maxAgeInDays': 90},
                              headers={'Key': api_key, 'Accept': 'application/json'},
                              timeout=10, allow_redirects=False)
        if response.status_code == 429:
            return {'status': 'rate_limited'}
        if response.status_code != 200:
            return {'status': 'http_error', 'http_status': response.status_code}
        data = response.json()['data']
        if not isinstance(data, dict) or data.get('ipAddress') != ip:
            # Accept equivalent IPv6 formatting as well.
            if not isinstance(data, dict) or ipaddress.ip_address(data.get('ipAddress', '')) != address:
                return {'status': 'invalid_response'}
        score = data.get('abuseConfidenceScore')
        if type(score) is not int or not 0 <= score <= 100:
            return {'status': 'invalid_response'}
        return {'status': 'ok', 'abuse_confidence_score': score,
                'country_code': data.get('countryCode'), 'isp': data.get('isp'),
                'total_reports': data.get('totalReports'), 'domain': data.get('domain'),
                'last_reported_at': data.get('lastReportedAt')}
    except requests.exceptions.Timeout:
        return {'status': 'timeout'}
    except requests.exceptions.RequestException:
        return {'status': 'request_error'}
    except (ValueError, KeyError, TypeError):
        return {'status': 'invalid_response'}


def enrich_incidents(incidents, enabled=False, api_key=None):
    cache = {}
    for incident in incidents:
        ip = incident['ip']
        if ip not in cache:
            cache[ip] = check_reputation(ip, api_key) if enabled else {'status': 'disabled'}
        incident['threat_intelligence'] = cache[ip].copy()
    return incidents


TI_FIELDS = ['status', 'abuse_confidence_score', 'country_code', 'isp',
             'total_reports', 'domain', 'last_reported_at', 'http_status']
CSV_FIELDS = ['rule', 'severity', 'ip', 'first_seen_utc', 'last_seen_utc',
              'attempts', 'peak_attempts_in_window', 'window_seconds',
              'min_attempts', 'usernames'] + ['ti_' + k for k in TI_FIELDS]


def safe_csv(value):
    """Neutralize spreadsheet formulas from untrusted string fields."""
    if isinstance(value, str) and (value[:1] in ('\t', '\r', '\n') or
                                   value.lstrip().startswith(('=', '+', '-', '@'))):
        return "'" + value
    return value


def write_reports(incidents, output_dir):
    output_dir = Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    json_path, csv_path = output_dir / 'incidents.json', output_dir / 'incidents.csv'
    with json_path.open('w', encoding='utf-8') as stream:
        json.dump(incidents, stream, indent=2, ensure_ascii=False)
        stream.write('\n')
    with csv_path.open('w', newline='', encoding='utf-8-sig') as stream:
        writer = csv.DictWriter(stream, fieldnames=CSV_FIELDS)
        writer.writeheader()
        for incident in incidents:
            row = {k: incident.get(k) for k in CSV_FIELDS if not k.startswith('ti_')}
            row['usernames'] = json.dumps(row['usernames'], ensure_ascii=False)
            row.update({'ti_' + k: incident['threat_intelligence'].get(k) for k in TI_FIELDS})
            writer.writerow({k: safe_csv(v) for k, v in row.items()})
    return json_path, csv_path


def offset_timezone(value):
    if not re.fullmatch(r'[+-]\d{2}:\d{2}', value):
        raise argparse.ArgumentTypeError('Use an offset like -03:00 or +00:00')
    hours, minutes = map(int, value[1:].split(':'))
    if hours > 23 or minutes > 59:
        raise argparse.ArgumentTypeError('Invalid UTC offset')
    sign = -1 if value.startswith('-') else 1
    return timezone(sign * timedelta(hours=hours, minutes=minutes))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('logfile', type=Path)
    parser.add_argument('--min-attempts', type=int, default=6)
    parser.add_argument('--window-seconds', type=int, default=120)
    parser.add_argument('--year', type=int, default=datetime.now(timezone.utc).year,
                        help='Year for traditional syslog entries')
    parser.add_argument('--utc-offset', type=offset_timezone, default=timezone.utc,
                        help='Offset for timestamps without timezone, e.g. --utc-offset=-03:00')
    parser.add_argument('--output', type=Path, default=Path('reports'))
    parser.add_argument('--enrich', action='store_true', help='Opt in to AbuseIPDB lookups')
    args = parser.parse_args()
    if not 1 <= args.year <= 9999 or args.min_attempts < 2 or args.window_seconds < 1:
        parser.error('Invalid year, minimum attempts or time window')
    api_key = None
    if args.enrich:
        from dotenv import load_dotenv
        load_dotenv(Path(__file__).resolve().parent / '.env')
        api_key = os.getenv('ABUSEIPDB_API_KEY', '').strip()
        if not api_key:
            print('[WARN] API key missing; local detection will continue.')
    try:
        events, total = read_logs(args.logfile, args.year, args.utc_offset)
        incidents = detect_brute_force(events, args.min_attempts, args.window_seconds)
        enrich_incidents(incidents, args.enrich, api_key)
        paths = write_reports(incidents, args.output)
    except OSError as exc:
        parser.exit(1, f'File error: {exc}\n')
    print(f'Lines: {total} | Parsed failures: {len(events)} | Incidents: {len(incidents)}')
    for incident in incidents:
        print(f"[HIGH] {incident['ip']} | {incident['attempts']} failures | "
              f"peak: {incident['peak_attempts_in_window']}/{args.window_seconds}s | "
              f"TI: {incident['threat_intelligence']['status']}")
    print('Reports: ' + ', '.join(str(path) for path in paths))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
