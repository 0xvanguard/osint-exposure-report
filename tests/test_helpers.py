"""Tests for utils/helpers.py"""
import sys
import os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from utils.helpers import is_valid_domain, resolve_ip, safe_str


class TestIsValidDomain:
    def test_valid_domains(self):
        assert is_valid_domain("example.com") is True
        assert is_valid_domain("sub.domain.co.uk") is True
        assert is_valid_domain("empresa.com") is True
        assert is_valid_domain("a-b.test.io") is True

    def test_invalid_domains(self):
        assert is_valid_domain("") is False
        assert is_valid_domain("not_a_domain") is False
        assert is_valid_domain("-invalid.com") is False
        assert is_valid_domain("no_tld.") is False
        assert is_valid_domain("spaces in domain.com") is False

    def test_edge_cases(self):
        assert is_valid_domain("a.com") is True
        assert is_valid_domain("123.456.789.com") is True


class TestSafeStr:
    def test_normal_string(self):
        assert safe_str("hello") == "hello"

    def test_truncation(self):
        assert safe_str("a" * 200, max_len=100) == "a" * 100

    def test_none_value(self):
        assert safe_str(None) == ""

    def test_empty_string(self):
        assert safe_str("") == ""

    def test_number_conversion(self):
        assert safe_str(42) == "42"
