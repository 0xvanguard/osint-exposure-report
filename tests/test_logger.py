"""Tests for utils/logger.py"""
import sys
import os
import io
from contextlib import redirect_stdout
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from utils.logger import Logger


class TestLogger:
    def test_info_output(self):
        log = Logger()
        f = io.StringIO()
        with redirect_stdout(f):
            log.info("test message")
        output = f.getvalue()
        assert "test message" in output
        assert "[*]" in output

    def test_success_output(self):
        log = Logger()
        f = io.StringIO()
        with redirect_stdout(f):
            log.success("done")
        output = f.getvalue()
        assert "done" in output
        assert "[+]" in output

    def test_warn_output(self):
        log = Logger()
        f = io.StringIO()
        with redirect_stdout(f):
            log.warn("careful")
        output = f.getvalue()
        assert "careful" in output
        assert "[!]" in output

    def test_error_output(self):
        log = Logger()
        f = io.StringIO()
        with redirect_stdout(f):
            log.error("bad")
        output = f.getvalue()
        assert "bad" in output
        assert "[-]" in output

    def test_section_output(self):
        log = Logger()
        f = io.StringIO()
        with redirect_stdout(f):
            log.section("heading")
        output = f.getvalue()
        assert "heading" in output
        assert "[►]" in output
