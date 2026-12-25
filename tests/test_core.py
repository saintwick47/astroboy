# Archivo: test_core.py
# Ruta: tests/test_core.py
import os
import shutil
import stat
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

from redosint import crypto, db, util
from redosint.cli import _cfg, build_parser
from redosint.config import BASE, Cfg, DATA
from redosint.modules import report
from redosint.modules.osint import _matches_domain
from redosint.modules.recover import _sample_prefix
from redosint.util import freq_to_channel, parse_channels


class TestConfig(unittest.TestCase):
    def test_datos_dentro_del_proyecto(self):
        self.assertEqual(os.path.commonpath([DATA, BASE]), BASE)
        self.assertFalse(os.path.relpath(DATA, BASE).startswith(".."))

    def test_cfg_tiene_out(self):
        self.assertTrue(Cfg().out)

    def test_run_timeout_parametrizable(self):
        with self.assertRaises(RuntimeError) as cm:
            util.run([sys.executable, "-c", "import time; time.sleep(1)"],
                     timeout=0.05)
        self.assertIn("timeout", str(cm.exception))


class TestCli(unittest.TestCase):
    def test_dests(self):
        p = build_parser()
        a = p.parse_args(["sector", "--name", "X", "--radius", "3"])
        self.assertEqual(a.radius_km, 3.0)
        a = p.parse_args(["recover", "--rate", "2"])
        self.assertEqual(a.rate_rps, 2.0)
        a = p.parse_args(["report", "--out", "x"])
        self.assertEqual(a.out, "x")
        a = p.parse_args(["sniff-all", "--channels", "1-3", "--paranoid"])
        self.assertTrue(a.paranoid)

    def test_perfil_default_y_flags(self):
        p = build_parser()
        c = _cfg(p.parse_args(["sniff-all"]))
        self.assertEqual(c.profile, "ghost")
        self.assertEqual(c.vantage_type, "wire")
        c = _cfg(p.parse_args(["sniff-all", "--profile", "shadow", "--vantage-type", "wire"]))
        self.assertEqual(c.profile, "shadow")
        self.assertEqual(c.vantage_type, "wire")
        self.assertTrue(p.parse_args(["selftest", "--iface", "mon0"]).iface == "mon0")

    def test_flags_separados(self):
        p = build_parser()
        c = _cfg(p.parse_args(["sniff-all", "--no-local-tx"]))
        self.assertTrue(c.no_local_tx)
        self.assertFalse(c.no_third_party)

        c = _cfg(p.parse_args(["recover", "--no-third-party"]))
        self.assertTrue(c.no_third_party)
        self.assertFalse(c.no_local_tx)

        with mock.patch("sys.stderr"):
            c = _cfg(p.parse_args(["sector", "--name", "X", "--paranoid"]))
        self.assertTrue(c.no_local_tx)
        self.assertTrue(c.no_third_party)

    def test_asn_sin_http(self):
        from redosint.modules import osint
        with mock.patch.object(osint, "_cymru_dns", return_value=None), \
             mock.patch.object(osint, "_get", side_effect=AssertionError("HTTP prohibido")):
            self.assertIsNone(osint.asn_of(None, "8.8.8.8", allow_http=False))

    def test_recover_sin_terceros(self):
        from redosint.modules import osint as osint_mod
        from redosint.modules import recover
        tmp = tempfile.mkdtemp()
        p = os.path.join(tmp, "r.db")
        c = db.conn(p)
        db.queue(c, "domain", "example.com")
        c.commit()
        db.close(p)

        cfg = Cfg(db=p)
        cfg.no_third_party = True
        with mock.patch.object(osint_mod, "crt_sh", side_effect=AssertionError("crt.sh")), \
             mock.patch.object(osint_mod, "whois_lite", side_effect=AssertionError("rdap")), \
             mock.patch.object(osint_mod, "dns_enum", return_value={}), \
             mock.patch.object(recover, "jitter", lambda *a: None):
            recover.run(cfg, max_items=1)

        c = db.conn(p)
        result = c.execute("SELECT result FROM osint WHERE kind='domain'").fetchone()[0]
        self.assertIn("skip", result)


class TestUtil(unittest.TestCase):
    def test_canales(self):
        self.assertEqual(parse_channels("1-3,6"), [1, 2, 3, 6])
        self.assertEqual(freq_to_channel(2412), 1)
        self.assertEqual(freq_to_channel(2437), 6)
        self.assertEqual(freq_to_channel(5180), 36)
        self.assertIsNone(freq_to_channel("x"))

    def test_dominio(self):
        self.assertTrue(_matches_domain("mail.coop.com.ar", "coop.com.ar"))
        self.assertTrue(_matches_domain("coop.com.ar", "coop.com.ar"))
        self.assertFalse(_matches_domain("evilcoop.com.ar", "coop.com.ar"))
        self.assertFalse(_matches_domain("xcoop.com.ar", "coop.com.ar"))


class TestPrefijos(unittest.TestCase):
    def test_prefijo_grande_no_explota(self):
        t = time.time()
        ips = _sample_prefix("10.0.0.0/8", 32)
        dt = time.time() - t
        self.assertLess(dt, 1.0)
        self.assertLessEqual(len(ips), 32)
        self.assertTrue(all(ip.startswith("10.") for ip in ips))

    def test_prefijo_chico(self):
        ips = _sample_prefix("192.168.1.0/30", 8)
        self.assertEqual(ips, ["192.168.1.1", "192.168.1.2"])


class TestDb(unittest.TestCase):
    def test_rutas_distintas_no_se_pisan(self):
        tmp = tempfile.mkdtemp()
        a, b = os.path.join(tmp, "a.db"), os.path.join(tmp, "b.db")
        ca, cb = db.conn(a), db.conn(b)
        self.assertIsNot(ca, cb)
        ca.execute("INSERT INTO findings(severity,title,detail,ts) VALUES('x','A','a','now')")
        ca.commit()
        self.assertEqual(cb.execute("SELECT COUNT(*) FROM findings").fetchone()[0], 0)
        db.close(a)
        db.close(b)

    def test_no_cambia_modo_de_tmp(self):
        tmp = tempfile.gettempdir()
        before = stat.S_IMODE(os.stat(tmp).st_mode)
        p = os.path.join(tmp, "dsh-parent-test.db")
        self.addCleanup(db.close, p)
        db.conn(p)
        after = stat.S_IMODE(os.stat(tmp).st_mode)
        self.assertEqual(before, after)
        for suffix in ("", "-wal", "-shm"):
            try:
                os.remove(p + suffix)
            except OSError:
                pass

    def test_endurece_directorio_privado(self):
        tmp = tempfile.mkdtemp(dir=os.path.expanduser("~"))
        self.addCleanup(shutil.rmtree, tmp, True)
        sub = os.path.join(tmp, "private")
        os.makedirs(sub)
        os.chmod(sub, 0o755)
        p = os.path.join(sub, "x.db")
        db.conn(p)
        self.assertEqual(stat.S_IMODE(os.stat(sub).st_mode), 0o700)
        db.close(p)

    def test_conn_usable_en_otro_hilo(self):
        tmp = tempfile.mkdtemp()
        p = os.path.join(tmp, "h.db")
        c = db.conn(p)
        self.addCleanup(db.close, p)
        errors = []

        def worker():
            try:
                c.execute("INSERT INTO findings(severity,title,detail,ts) "
                          "VALUES('x','hilo','ok','now')")
                c.commit()
            except Exception as exc:
                errors.append(exc)

        t = threading.Thread(target=worker)
        t.start()
        t.join()
        self.assertEqual(errors, [])
        self.assertEqual(c.execute("SELECT COUNT(*) FROM findings").fetchone()[0], 1)

    def test_queue_deduplica(self):
        tmp = tempfile.mkdtemp()
        p = os.path.join(tmp, "q.db")
        c = db.conn(p)
        for _ in range(3):
            db.queue(c, "subdomain", "mail.coop.com.ar")
        c.commit()
        self.assertEqual(c.execute("SELECT COUNT(*) FROM osint").fetchone()[0], 1)
        db.close(p)

    def test_finding_once(self):
        tmp = tempfile.mkdtemp()
        p = os.path.join(tmp, "f.db")
        c = db.conn(p)
        self.assertTrue(db.finding_once(c, "high", "t", "d"))
        self.assertFalse(db.finding_once(c, "high", "t", "d"))
        self.assertEqual(c.execute("SELECT COUNT(*) FROM findings").fetchone()[0], 1)
        db.close(p)


class TestReport(unittest.TestCase):
    def _db(self):
        tmp = tempfile.mkdtemp()
        cfg = Cfg(db=os.path.join(tmp, "t.db"), out=os.path.join(tmp, "out"))
        c = db.conn(cfg.db)
        c.execute("INSERT INTO creds(source,proto,host,username,password,ts,confidence) "
                  "VALUES(?,?,?,?,?,?,?)",
                  ("wire", "ftp", "10.0.0.5", crypto.enc("juan"), crypto.enc("S3cr3t!"), "now", 90))
        db.finding_once(c, "high", "Credencial en claro (ftp)", "10.0.0.5 usuario=juan")
        c.commit()
        db.close(cfg.db)
        return cfg

    def _read(self, path):
        with open(path) as fh:
            return fh.read()

    def test_enmascara_sin_show_secrets(self):
        cfg = self._db()
        report.run(cfg, show_secrets=False)
        h = self._read(os.path.join(cfg.out, "informe.html"))
        self.assertNotIn("S3cr3t!", h)
        self.assertIn("******", h)
        csv_txt = self._read(os.path.join(cfg.out, "creds.csv"))
        self.assertNotIn("S3cr3t!", csv_txt)
        self.assertNotIn("juan", csv_txt)

    def test_descifra_con_show_secrets(self):
        cfg = self._db()
        report.run(cfg, show_secrets=True)
        h = self._read(os.path.join(cfg.out, "informe.html"))
        self.assertIn("S3cr3t!", h)
        self.assertIn("juan", h)
        csv_txt = self._read(os.path.join(cfg.out, "creds.csv"))
        self.assertIn("S3cr3t!", csv_txt)
        self.assertIn("juan", csv_txt)


class TestPoison(unittest.TestCase):
    def test_llmnr_valido(self):
        from scapy.all import Ether, IP, UDP
        from scapy.layers.dns import DNSQR
        from scapy.layers.llmnr import LLMNRQuery, LLMNRResponse
        from redosint.modules.poison import _build_llmnr

        q = (Ether(src="11:22:33:44:55:66") /
             IP(src="192.168.1.50", dst="224.0.0.252") /
             UDP(sport=53123, dport=5355) /
             LLMNRQuery(id=0x1234, qd=DNSQR(qname=b"fileserver", qtype="A")))
        r = _build_llmnr(q, "192.168.1.99", "aa:bb:cc:dd:ee:01")
        re_pkt = Ether(bytes(r))
        self.assertEqual(re_pkt[IP].src, "192.168.1.99")
        self.assertEqual(re_pkt[IP].dst, "192.168.1.50")
        self.assertEqual(re_pkt[LLMNRResponse].ancount, 1)
        self.assertEqual(str(re_pkt[LLMNRResponse].an[0].rdata), "192.168.1.99")

    def test_nbns_valido(self):
        from scapy.all import Ether, IP, UDP
        from scapy.layers.netbios import NBNSHeader, NBNSQueryRequest, NBNSQueryResponse
        from redosint.modules.poison import _build_nbns

        q = (Ether(src="11:22:33:44:55:66") /
             IP(src="192.168.1.50", dst="192.168.1.255") /
             UDP(sport=137, dport=137) /
             NBNSHeader(NAME_TRN_ID=0x1234, RESPONSE=0, OPCODE=0, NM_FLAGS=0x11, QDCOUNT=1) /
             NBNSQueryRequest(QUESTION_NAME=b"WORKSTATION", SUFFIX=0x00, NULL=0,
                              QUESTION_TYPE=0x20, QUESTION_CLASS=1))
        r = _build_nbns(q, "192.168.1.99", "aa:bb:cc:dd:ee:01")
        re_pkt = Ether(bytes(r))
        self.assertEqual(re_pkt[NBNSHeader].RESPONSE, 1)
        self.assertEqual(re_pkt[NBNSHeader].NAME_TRN_ID, 0x1234)
        self.assertEqual(str(re_pkt[NBNSQueryResponse].ADDR_ENTRY[0].NB_ADDRESS), "192.168.1.99")


class TestWifi(unittest.TestCase):
    def _db(self):
        tmp = tempfile.mkdtemp()
        path = os.path.join(tmp, "w.db")
        self.addCleanup(db.close, path)
        return db.conn(path)

    def _beacon(self, bssid, cap, ssid=None, rsn=False, freq=2437):
        from scapy.layers.dot11 import Dot11, Dot11Beacon, Dot11Elt, RadioTap
        p = (RadioTap(present="Channel", ChannelFrequency=freq) /
             Dot11(type=0, subtype=8, addr1="ff:ff:ff:ff:ff:ff", addr2=bssid, addr3=bssid) /
             Dot11Beacon(cap=cap))
        if ssid is not None:
            p = p / Dot11Elt(ID="SSID", info=ssid)
        if rsn:
            p = p / Dot11Elt(ID="RSNinfo", info=b"\x01\x00")
        return p

    def test_beacon_canal_y_crypto(self):
        from redosint.modules import wifi_passive as w
        c = self._db()
        w.handle(c, self._beacon("aa:bb:cc:dd:ee:ff", 0x0011, b"Coop", rsn=True))
        r = c.execute("SELECT ssid,hidden,channel,crypto FROM bssid").fetchone()
        self.assertEqual(r["ssid"], "Coop")
        self.assertEqual(r["channel"], 6)
        self.assertEqual(r["crypto"], "WPA2/3")

    def test_probe_resp_no_confunde_cliente_con_bssid(self):
        from scapy.layers.dot11 import Dot11, Dot11Elt, Dot11ProbeResp, RadioTap
        from redosint.modules import wifi_passive as w
        c = self._db()
        w.handle(c, self._beacon("aa:bb:cc:dd:ee:ff", 0x0011, b"Coop", rsn=True))
        pr = (RadioTap() /
              Dot11(type=0, subtype=5, addr1="11:22:33:44:55:66",
                    addr2="aa:bb:cc:dd:ee:ff", addr3="aa:bb:cc:dd:ee:ff") /
              Dot11ProbeResp() / Dot11Elt(ID="SSID", info=b"Coop"))
        w.handle(c, pr)
        self.assertEqual([r[0] for r in c.execute("SELECT bssid FROM bssid")], ["aa:bb:cc:dd:ee:ff"])
        self.assertIn("11:22:33:44:55:66", [r[0] for r in c.execute("SELECT mac FROM clients")])

    def test_abierto_y_oculto(self):
        from redosint.modules import wifi_passive as w
        c = self._db()
        w.handle(c, self._beacon("02:00:00:00:00:01", 0x0000, b"Libre"))
        w.handle(c, self._beacon("02:00:00:00:00:02", 0x0011, None, rsn=True))
        self.assertEqual(c.execute("SELECT crypto FROM bssid WHERE bssid='02:00:00:00:00:01'").fetchone()[0], "abierta")
        self.assertEqual(c.execute("SELECT hidden FROM bssid WHERE bssid='02:00:00:00:00:02'").fetchone()[0], 1)

    def test_eap_identity(self):
        from scapy.layers.dot11 import Dot11
        from scapy.layers.eap import EAP, EAPOL
        from redosint.modules import wifi_passive as w
        c = self._db()
        eap = EAP(code=2, id=1, type=1, len=5 + 10, identity=b"user@coop")
        frame = (Dot11(type=0, subtype=0, addr1="aa:bb:cc:dd:ee:ff",
                       addr2="11:22:33:44:55:67") / EAPOL(type=0) / eap)
        w.handle(c, frame)
        self.assertEqual(c.execute("SELECT identity FROM eap").fetchone()[0], "user@coop")


class TestLan(unittest.TestCase):
    def _db(self):
        tmp = tempfile.mkdtemp()
        path = os.path.join(tmp, "l.db")
        self.addCleanup(db.close, path)
        return db.conn(path)

    def test_mdns_a_record(self):
        from scapy.all import Ether, IP, UDP
        from scapy.layers.dns import DNS, DNSRR
        from redosint.modules import lan_passive as L
        c = self._db()
        pkt = (Ether() / IP(src="192.168.1.1", dst="192.168.1.50") /
               UDP(sport=5353, dport=5353) /
               DNS(id=1, qr=1, an=DNSRR(rrname=b"printer.local", type="A", rdata="192.168.1.20")))
        L.handle(c, pkt)
        r = c.execute("SELECT ip,mac,hostname FROM hosts WHERE ip='192.168.1.20'").fetchone()
        self.assertIsNotNone(r)
        self.assertEqual(r["hostname"], "printer.local")

    def test_arp(self):
        from scapy.layers.l2 import ARP, Ether
        from redosint.modules import lan_passive as L
        c = self._db()
        L.handle(c, Ether() / ARP(op=1, psrc="192.168.1.5", hwsrc="11:22:33:44:55:66",
                                  pdst="192.168.1.1"))
        r = c.execute("SELECT mac FROM hosts WHERE ip='192.168.1.5'").fetchone()
        self.assertEqual(r["mac"], "11:22:33:44:55:66")


class TestDedupe(unittest.TestCase):
    def _db(self):
        tmp = tempfile.mkdtemp()
        path = os.path.join(tmp, "d.db")
        self.addCleanup(db.close, path)
        return db.conn(path)

    def test_creds_hits_y_procedencia(self):
        from redosint.modules import creds
        c = self._db()
        creds._save(c, "ftp", "10.0.0.5", "juan", "S3cr3t!")
        creds._save(c, "ftp", "10.0.0.5", "juan", "S3cr3t!")
        row = c.execute("SELECT COUNT(*) n, MAX(hits) h, MIN(first_ts) f, MAX(last_ts) l FROM creds").fetchone()
        self.assertEqual(row["n"], 1)
        self.assertEqual(row["h"], 2)
        self.assertIsNotNone(row["f"])
        self.assertIsNotNone(row["l"])
        cred_id = c.execute("SELECT id FROM creds").fetchone()[0]
        self.assertEqual(c.execute("SELECT id FROM findings").fetchone()[0], 1)
        self.assertIn(f"cred #{cred_id}", c.execute("SELECT detail FROM findings").fetchone()[0])

    def test_creds_distinta_password_no_colapsa(self):
        from redosint.modules import creds
        c = self._db()
        creds._save(c, "ftp", "10.0.0.5", "juan", "uno")
        creds._save(c, "ftp", "10.0.0.5", "juan", "dos")
        self.assertEqual(c.execute("SELECT COUNT(*) FROM creds").fetchone()[0], 2)

    def test_probes_hits(self):
        from scapy.layers.dot11 import Dot11, Dot11Elt, Dot11ProbeReq
        from redosint.modules import wifi_passive as w
        c = self._db()
        pkt = (Dot11(type=0, subtype=4, addr1="ff:ff:ff:ff:ff:ff",
                     addr2="11:22:33:44:55:66", addr3="ff:ff:ff:ff:ff:ff") /
               Dot11ProbeReq() / Dot11Elt(ID="SSID", info=b"Coop"))
        w.handle(c, pkt)
        w.handle(c, pkt)
        row = c.execute("SELECT mac,ssid,hits FROM probes").fetchone()
        self.assertEqual(row["hits"], 2)
        self.assertEqual(row["ssid"], "Coop")



class TestNTLM(unittest.TestCase):
    def _db(self):
        tmp = tempfile.mkdtemp()
        path = os.path.join(tmp, "n.db")
        self.addCleanup(db.close, path)
        return db.conn(path)

    @staticmethod
    def _type2(challenge=b"12345678"):
        from scapy.layers.ntlm import NTLM_CHALLENGE
        return bytes(NTLM_CHALLENGE(ServerChallenge=challenge))

    @staticmethod
    def _type3(user=b"juan", domain=b"COOP"):
        from scapy.layers.ntlm import NTLM_AUTHENTICATE
        return bytes(NTLM_AUTHENTICATE(
            LmChallengeResponse=b"\x00" * 24, NtChallengeResponse=b"\x01" * 24,
            DomainName=domain, UserName=user, Workstation=b"WS01",
            NegotiateFlags=0x1))

    def test_parse_type2_type3(self):
        from redosint import ntlm
        info2 = ntlm.parse_ntlmssp(self._type2())
        self.assertEqual(info2["type"], 2)
        self.assertEqual(info2["challenge"], b"12345678")
        t3 = self._type3()
        info3 = ntlm.parse_ntlmssp(t3)
        self.assertEqual(info3["type"], 3)
        self.assertEqual(info3["user"], "juan")
        self.assertEqual(info3["domain"], "COOP")
        self.assertEqual(len(info3["nt"]), 24)
        # escanea la firma aunque haya cabecera SMB2 delante
        self.assertEqual(ntlm.parse_ntlmssp(b"\x00" * 68 + t3)["user"], "juan")
        self.assertIsNone(ntlm.parse_ntlmssp(t3[:30]))

    def test_save_hash_identidad_y_last_wins(self):
        from redosint import ntlm
        from redosint.modules import creds
        c = self._db()
        info = ntlm.parse_ntlmssp(self._type3())
        creds._save_hash(c, "10.0.0.5", info, b"12345678")
        creds._save_hash(c, "10.0.0.5", info, b"87654321")
        rows = c.execute("SELECT * FROM creds WHERE proto='smb'").fetchall()
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["hits"], 2)
        self.assertEqual(rows[0]["challenge"], "3837363534333231")
        line = crypto.dec(rows[0]["hashval"])
        self.assertIn("3837363534333231", line)
        self.assertEqual(crypto.dec(rows[0]["nt_user"]), "juan")
        self.assertEqual(len(crypto.dec(rows[0]["nt_response"])), 48)

        info2 = ntlm.parse_ntlmssp(self._type3(user=b"pedro"))
        creds._save_hash(c, "10.0.0.5", info2, b"12345678")
        self.assertEqual(c.execute("SELECT COUNT(*) FROM creds WHERE proto='smb'").fetchone()[0], 2)

    def test_handler_correlaciona_type2_y_type3(self):
        from scapy.all import Ether, IP, TCP, Raw
        from redosint.modules import creds
        c = self._db()
        state, challenges = {}, {}
        p2 = (Ether() / IP(src="10.0.0.5", dst="10.0.0.50") /
              TCP(sport=445, dport=50000) / Raw(self._type2()))
        p3 = (Ether() / IP(src="10.0.0.50", dst="10.0.0.5") /
              TCP(sport=50000, dport=445) / Raw(b"\x00" * 68 + self._type3()))
        creds.handle(c, p2, state, challenges)
        creds.handle(c, p3, state, challenges)
        row = c.execute("SELECT * FROM creds WHERE proto='smb'").fetchone()
        self.assertIsNotNone(row)
        self.assertEqual(row["challenge"], "3132333435363738")
        self.assertIn("3132333435363738", crypto.dec(row["hashval"]))


class TestCrypto(unittest.TestCase):
    def test_roundtrip(self):
        v = crypto.enc("secreto")
        self.assertNotEqual(v, "secreto")
        self.assertEqual(crypto.dec(v), "secreto")
        self.assertEqual(crypto.dec_or_none(v), "secreto")
        self.assertIsNone(crypto.dec_or_none("basura"))

    def test_key_id_estable(self):
        self.assertEqual(crypto.key_id(), crypto.key_id())
        self.assertEqual(len(crypto.key_id()), 16)


if __name__ == "__main__":
    unittest.main()
