"""Testes de integração: Proxy DNS Sandbox + EDNS0, CSV (21 colunas), Arquivamento e Logger."""

import csv
import socket
import threading
from pathlib import Path

import dns.flags
import dns.message
import dns.query
import dns.rdata
import dns.rdataclass
import dns.rdatatype
import dns.rrset

from dns_whalebone_check.adapters.outbound.dns_resolver import build_dns_query
from dns_whalebone_check.adapters.outbound.exporter import ArchiveAdapter
from dns_whalebone_check.adapters.outbound.report_writer import CSV_HEADERS, CsvReportAdapter, LoggerAdapter
from dns_whalebone_check.adapters.outbound.sandbox_dns_proxy import inject_edns0_into_packet
from dns_whalebone_check.domain.models import (
    AuditSession,
    DnsResolutionResult,
    DnsServer,
    Edns0Option,
    ExecutionMode,
    HttpProbeResult,
    ProbeVerdict,
    TargetUrl,
    TlsInspectionResult,
    UrlProbeExecution,
)


def _start_fake_upstream_dns(captured_msgs: list):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("127.0.0.1", 0))
    sock.settimeout(0.2)
    port = sock.getsockname()[1]
    stop = threading.Event()

    def _serve():
        while not stop.is_set():
            try:
                data, addr = sock.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                break
            req = dns.message.from_wire(data)
            captured_msgs.append(req)
            resp = dns.message.make_response(req)
            rrset = dns.rrset.from_text(str(req.question[0].name), 60, "IN", "A", "93.184.216.34")
            resp.answer.append(rrset)
            sock.sendto(resp.to_wire(), addr)

    t = threading.Thread(target=_serve, daemon=True)
    t.start()
    return sock, port, stop, t


def test_build_dns_query_without_and_with_edns0():
    q_no_edns = build_dns_query("example.com", edns0_options=())
    assert q_no_edns.edns == -1

    opts = [
        Edns0Option(code=65001, payload_id="11:22:33:44:55:66@aa:bb:cc:dd:ee:ff"),
        Edns0Option(code=65002, payload_id="11:22:33:44:55:66"),
    ]
    q_with_edns = build_dns_query("example.com", edns0_options=opts)
    assert q_with_edns.edns == 0
    assert len(q_with_edns.options) == 2
    assert q_with_edns.options[0].otype == 65001
    assert q_with_edns.options[0].to_wire() == b"11:22:33:44:55:66@aa:bb:cc:dd:ee:ff"
    assert q_with_edns.options[1].otype == 65002


def test_sandbox_dns_proxy_injects_multiple_edns0_and_skips_when_empty():
    opts = [
        Edns0Option(code=65001, payload_id="11:22:33:44:55:66@aa:bb:cc:dd:ee:ff"),
        Edns0Option(code=65002, payload_id="11:22:33:44:55:66"),
    ]
    raw_query = build_dns_query("example.com", edns0_options=()).to_wire()

    # 1) Com múltiplos pares EDNS0 configurados -> injeta ambos no pacote wire
    wire_with_edns = inject_edns0_into_packet(raw_query, edns0_options=opts)
    parsed_with_edns = dns.message.from_wire(wire_with_edns)
    assert parsed_with_edns.edns == 0
    assert len(parsed_with_edns.options) == 2
    assert parsed_with_edns.options[0].otype == 65001
    assert parsed_with_edns.options[0].to_wire() == b"11:22:33:44:55:66@aa:bb:cc:dd:ee:ff"
    assert parsed_with_edns.options[1].otype == 65002
    assert parsed_with_edns.options[1].to_wire() == b"11:22:33:44:55:66"

    # 2) Sem EDNS0 configurado -> pacote permanece sem seção EDNS0
    wire_no_edns = inject_edns0_into_packet(raw_query, edns0_options=())
    parsed_no_edns = dns.message.from_wire(wire_no_edns)
    assert parsed_no_edns.edns == -1


def test_csv_report_adapter_writes_21_columns_and_flushes(tmp_path: Path):
    session = AuditSession(
        session_id="20261126",
        use_case_label="UC1",
        dns_servers=[DnsServer("8.8.8.8")],
        target_urls=[TargetUrl("https://www.google.com")],
        execution_mode=ExecutionMode.SYSTEM_HOST,
        output_dir=tmp_path,
    )
    exec_item = UrlProbeExecution(
        dns_server=DnsServer("8.8.8.8"),
        target_url=TargetUrl("https://www.google.com"),
        dns_result=DnsResolutionResult(ips=["142.250.1.1"], query_ms="8", raw_log="OK"),
        tls_result=TlsInspectionResult(version="TLSv1.3", cipher="AES", verify_code="0", verify_text="ok", cert_cn="www.google.com", cert_expires="2027", log_file="/tmp/a.log"),
        http_result=HttpProbeResult(status="200", time_ms="30", final_url="https://www.google.com", ssl_status="OK"),
        verdict=ProbeVerdict(is_blocked=False, reason="200 OK"),
        screenshot_method="pillow_fallback",
        screenshot_file="8_8_8_8_https_www_google_com.png",
    )

    writer = CsvReportAdapter()
    writer.open_session(session)
    writer.write_execution(session, exec_item)
    writer.close_session()

    with (tmp_path / "report.csv").open("r", encoding="utf-8") as fh:
        rows = list(csv.reader(fh))
    assert rows[0] == CSV_HEADERS
    assert len(rows[0]) == 21
    assert rows[0][-1] == "is_blocked"
    assert rows[1][-1] == "false"


def test_logger_masks_password_and_archive_creates_zip_and_tar(tmp_path: Path):
    out_dir = tmp_path / "test_results_1"
    out_dir.mkdir()
    log_file = out_dir / "run.log"
    logger = LoggerAdapter(log_file, secrets=["MySecretPass123"])
    logger.log("Conectando com senha MySecretPass123 no servidor")

    assert "MySecretPass123" not in log_file.read_text(encoding="utf-8")
    assert "***" in log_file.read_text(encoding="utf-8")

    arch = ArchiveAdapter(logger=logger)
    zip_path = arch.create_archive(out_dir, "zip")
    tar_path = arch.create_archive(out_dir, "tar")
    assert zip_path is not None and zip_path.is_file()
    assert tar_path is not None and tar_path.is_file()
