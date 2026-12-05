import csv
import json
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import Mock, patch

import requests
from logsentinel import (FailedLogin, parse_line, read_logs, detect_brute_force,
                         check_reputation, enrich_incidents, write_reports, safe_csv)

ROOT = Path(__file__).resolve().parents[1]
BASE = datetime(2026, 12, 5, tzinfo=timezone.utc)


def events_at(times, ip='203.0.113.42'):
    return [FailedLogin(BASE + timedelta(seconds=t), ip, 'root') for t in times]


class ParserTests(unittest.TestCase):
    def test_legacy_invalid_user(self):
        event = parse_line('Dec  5 10:00:00 lab sshd[123]: Failed password for invalid user admin from 203.0.113.42 port 12345 ssh2', 2026)
        self.assertEqual((event.username, event.ip), ('admin', '203.0.113.42'))
        self.assertEqual(event.timestamp.hour, 10)

    def test_iso_ipv6_offset(self):
        event = parse_line('2026-12-05T09:00:00-03:00 lab sshd-session[123]: Failed password for root from 2001:0db8::1 port 1234 ssh2', 2026)
        self.assertEqual(event.ip, '2001:db8::1')
        self.assertEqual(event.timestamp.hour, 12)

    def test_accepted_and_invalid_ignored(self):
        self.assertIsNone(parse_line('Dec  5 10:00:00 lab sshd[1]: Accepted password for root from 192.0.2.1 port 1234 ssh2', 2026))
        self.assertIsNone(parse_line('Dec  5 10:00:00 lab sshd[1]: Failed password for root from 999.0.2.1 port 1234 ssh2', 2026))


class DetectionTests(unittest.TestCase):
    def test_five_failures_no_alert(self):
        self.assertEqual(detect_brute_force(events_at(range(5))), [])

    def test_exact_boundary_inclusive(self):
        self.assertEqual(len(detect_brute_force(events_at([0, 20, 40, 60, 90, 120]))), 1)
        self.assertEqual(detect_brute_force(events_at([0, 20, 40, 60, 90, 121])), [])

    def test_separate_ips(self):
        events = events_at(range(3)) + events_at(range(3), '192.0.2.1')
        self.assertEqual(detect_brute_force(events), [])

    def test_out_of_order_and_overlapping(self):
        incidents = detect_brute_force(list(reversed(events_at(range(0, 181, 20)))))
        self.assertEqual(len(incidents), 1)
        self.assertEqual(incidents[0]['attempts'], 10)
        self.assertEqual(incidents[0]['peak_attempts_in_window'], 7)

    def test_independent_bursts(self):
        self.assertEqual(len(detect_brute_force(events_at(list(range(6)) + list(range(500, 506))))), 2)

    def test_samples(self):
        events, total = read_logs(ROOT / 'samples/auth.log', 2026)
        self.assertEqual((len(events), total), (15, 17))
        self.assertEqual([i['attempts'] for i in detect_brute_force(events)], [7, 6])
        events, _ = read_logs(ROOT / 'samples/normal.log', 2026)
        self.assertEqual(detect_brute_force(events), [])


class ReputationTests(unittest.TestCase):
    def test_non_public_no_request(self):
        session = Mock()
        for ip in ('203.0.113.42', '192.168.1.1', '2001:db8::1', '224.0.0.1'):
            self.assertEqual(check_reputation(ip, 'test-key', session)['status'], 'non_public_ip')
        session.get.assert_not_called()

    def test_missing_key(self):
        session = Mock()
        self.assertEqual(check_reputation('8.8.8.8', None, session)['status'], 'missing_api_key')
        session.get.assert_not_called()

    def test_success_mock(self):
        session = Mock()
        session.get.return_value.status_code = 200
        session.get.return_value.json.return_value = {'data': {'ipAddress': '8.8.8.8', 'abuseConfidenceScore': 42, 'countryCode': 'US', 'isp': 'Mock ISP', 'totalReports': 3}}
        result = check_reputation('8.8.8.8', 'fake-key', session)
        self.assertEqual(result['abuse_confidence_score'], 42)
        self.assertEqual(result['country_code'], 'US')
        self.assertEqual(session.get.call_args.kwargs['headers']['Key'], 'fake-key')
        self.assertFalse(session.get.call_args.kwargs['allow_redirects'])

    def test_timeout_and_rate_limit(self):
        session = Mock()
        session.get.side_effect = requests.exceptions.Timeout()
        self.assertEqual(check_reputation('8.8.8.8', 'fake-key', session)['status'], 'timeout')
        session.get.side_effect = None
        session.get.return_value.status_code = 429
        self.assertEqual(check_reputation('8.8.8.8', 'fake-key', session)['status'], 'rate_limited')

    def test_http_error_and_invalid_response(self):
        session = Mock()
        session.get.return_value.status_code = 403
        self.assertEqual(check_reputation('8.8.8.8', 'fake-key', session)['http_status'], 403)
        session.get.return_value.status_code = 200
        session.get.return_value.json.return_value = {}
        self.assertEqual(check_reputation('8.8.8.8', 'fake-key', session)['status'], 'invalid_response')

    @patch('logsentinel.check_reputation', return_value={'status': 'timeout'})
    def test_cache_and_keep_incidents(self, query):
        incidents = [{'ip': '8.8.8.8'}, {'ip': '8.8.8.8'}]
        self.assertEqual(len(enrich_incidents(incidents, True, 'fake-key')), 2)
        query.assert_called_once()
        self.assertEqual(incidents[1]['threat_intelligence']['status'], 'timeout')

    @patch('logsentinel.check_reputation')
    def test_offline(self, query):
        incidents = enrich_incidents([{'ip': '8.8.8.8'}])
        self.assertEqual(incidents[0]['threat_intelligence']['status'], 'disabled')
        query.assert_not_called()


class ReportTests(unittest.TestCase):
    def test_json_csv_and_empty(self):
        with tempfile.TemporaryDirectory() as folder:
            incidents = enrich_incidents(detect_brute_force(events_at(range(6))))
            json_path, csv_path = write_reports(incidents, folder)
            self.assertEqual(json.loads(json_path.read_text()), incidents)
            with csv_path.open(encoding='utf-8-sig', newline='') as stream:
                self.assertEqual(next(csv.DictReader(stream))['attempts'], '6')
            write_reports([], folder)
            self.assertEqual(json.loads(json_path.read_text()), [])
            with csv_path.open(encoding='utf-8-sig', newline='') as stream:
                self.assertEqual(list(csv.DictReader(stream)), [])

    def test_csv_formula_protection(self):
        self.assertEqual(safe_csv(' =1+1'), "' =1+1")
        self.assertEqual(safe_csv('normal'), 'normal')


if __name__ == '__main__':
    unittest.main()
