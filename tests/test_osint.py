# Archivo: test_osint.py
# Ruta: tests/test_osint.py
import time
import unittest
from unittest import mock

import dns.resolver

from redosint.modules import osint


class Respuesta:
    def __init__(self, dato, status_code=200):
        self._dato = dato
        self.status_code = status_code

    def json(self):
        if isinstance(self._dato, Exception):
            raise self._dato
        return self._dato


class TestMatchesDomain(unittest.TestCase):
    def test_exacto(self):
        self.assertTrue(osint._matches_domain("acme.com", "acme.com"))

    def test_subdominio(self):
        self.assertTrue(osint._matches_domain("mail.acme.com", "acme.com"))

    def test_wildcard_se_limpia_antes_de_comparar(self):
        self.assertTrue(osint._matches_domain("*.acme.com", "acme.com"))

    def test_mayusculas_y_punto_final(self):
        self.assertTrue(osint._matches_domain("ACME.com.", "acme.com"))

    def test_dominio_no_relacionado(self):
        self.assertFalse(osint._matches_domain("notacme.com", "acme.com"))

    def test_substring_sin_punto_no_matchea(self):
        # "evilacme.com" contiene "acme.com" como substring pero no es subdominio
        self.assertFalse(osint._matches_domain("evilacme.com", "acme.com"))


class TestHasSpfDmarc(unittest.TestCase):
    def test_spf_presente(self):
        self.assertTrue(osint.has_spf({"TXT": ["v=spf1 include:_spf.acme.com ~all"]}))

    def test_spf_ausente(self):
        self.assertFalse(osint.has_spf({"TXT": ["algo irrelevante"]}))

    def test_spf_sin_clave_txt(self):
        self.assertFalse(osint.has_spf({}))

    def test_dmarc_presente(self):
        self.assertTrue(osint.has_dmarc({"DMARC": ["v=DMARC1; p=reject"]}))

    def test_dmarc_ausente(self):
        self.assertFalse(osint.has_dmarc({"DMARC": []}))


class TestCrtSh(unittest.TestCase):
    def setUp(self):
        self.s = mock.Mock()
        self.s.headers = {}
        p = mock.patch.object(osint.time, "sleep")
        p.start()
        self.addCleanup(p.stop)

    def test_filtra_por_dominio_y_normaliza(self):
        self.s.get.return_value = Respuesta([
            {"name_value": "WWW.acme.com\n*.acme.com"},
            {"name_value": "otro.com"},
            {"name_value": "correo@acme.com"},
        ])
        self.assertEqual(osint.crt_sh(self.s, "acme.com"),
                         ["acme.com", "www.acme.com"])

    def test_sin_resultados(self):
        self.s.get.return_value = Respuesta([])
        self.assertEqual(osint.crt_sh(self.s, "acme.com"), [])

    def test_http_distinto_de_200_devuelve_none(self):
        self.s.get.return_value = Respuesta([], status_code=503)
        self.assertIsNone(osint.crt_sh(self.s, "acme.com"))

    def test_sin_respuesta_devuelve_none(self):
        import requests
        self.s.get.side_effect = requests.ConnectionError("boom")
        self.assertIsNone(osint.crt_sh(self.s, "acme.com"))

    def test_json_invalido_no_rompe(self):
        self.s.get.return_value = Respuesta(ValueError("bad json"))
        self.assertIsNone(osint.crt_sh(self.s, "acme.com"))


class TestDnsEnum(unittest.TestCase):
    def test_arma_cada_tipo_y_tolera_fallos_parciales(self):
        def resolve(name, rtype, lifetime=6):
            if name == "acme.com" and rtype == "A":
                return [mock.Mock(__str__=lambda self: "10.0.0.1")]
            if name == "_dmarc.acme.com":
                return [mock.Mock(__str__=lambda self: "v=DMARC1; p=reject")]
            raise dns.resolver.NXDOMAIN()

        with mock.patch.object(dns.resolver, "resolve", side_effect=resolve):
            out = osint.dns_enum(mock.Mock(), "acme.com")
        self.assertEqual(out["A"], ["10.0.0.1"])
        # si un tipo falla, la clave ni se crea (no hay default [])
        self.assertNotIn("MX", out)
        self.assertEqual(out["DMARC"], ["v=DMARC1; p=reject"])

    def test_dmarc_tambien_puede_fallar_sin_romper(self):
        with mock.patch.object(dns.resolver, "resolve", side_effect=dns.resolver.NXDOMAIN()):
            out = osint.dns_enum(mock.Mock(), "acme.com")
        # ningun tipo resolvio: el dict queda vacio, pero no explota
        self.assertEqual(out, {})


class TestResolveIps(unittest.TestCase):
    def test_junta_a_y_aaaa_sin_duplicar(self):
        def resolve(name, rtype, lifetime=6):
            if rtype == "A":
                return [mock.Mock(__str__=lambda self: "10.0.0.1")]
            return [mock.Mock(__str__=lambda self: "10.0.0.1")]

        with mock.patch.object(dns.resolver, "resolve", side_effect=resolve):
            self.assertEqual(osint.resolve_ips("acme.com"), {"10.0.0.1"})

    def test_sin_registros_devuelve_vacio(self):
        with mock.patch.object(dns.resolver, "resolve", side_effect=dns.resolver.NXDOMAIN()):
            self.assertEqual(osint.resolve_ips("acme.com"), set())


class TestVcardEmails(unittest.TestCase):
    def test_extrae_email_directo(self):
        out = []
        entity = {"vcardArray": ["vcard", [["email", {}, "text", "admin@acme.com"]]]}
        osint._vcard_emails(entity, out)
        self.assertEqual(out, ["admin@acme.com"])

    def test_extrae_de_subentidades_anidadas(self):
        out = []
        entity = {
            "vcardArray": ["vcard", []],
            "entities": [
                {"vcardArray": ["vcard", [["email", {}, "text", "sub@acme.com"]]]},
            ],
        }
        osint._vcard_emails(entity, out)
        self.assertEqual(out, ["sub@acme.com"])

    def test_sin_vcard_no_rompe(self):
        out = []
        osint._vcard_emails({}, out)
        self.assertEqual(out, [])

    def test_valor_lista_toma_el_primero(self):
        out = []
        entity = {"vcardArray": ["vcard", [["email", {}, "text", ["uno@acme.com", "dos@acme.com"]]]]}
        osint._vcard_emails(entity, out)
        self.assertEqual(out, ["uno@acme.com"])


class TestWhoisLite(unittest.TestCase):
    def setUp(self):
        self.s = mock.Mock()
        self.s.headers = {}
        p = mock.patch.object(osint.time, "sleep")
        p.start()
        self.addCleanup(p.stop)

    def test_arma_resumen(self):
        self.s.get.return_value = Respuesta({
            "handle": "ACME-1",
            "events": [{"eventAction": "registration", "eventDate": "2020-01-01"}],
            "entities": [{"handle": "REG1",
                         "vcardArray": ["vcard", [["email", {}, "text", "admin@acme.com"]]]}],
        })
        out = osint.whois_lite(self.s, "acme.com")
        self.assertEqual(out["handle"], "ACME-1")
        self.assertEqual(out["entities"], ["REG1"])
        self.assertEqual(out["emails"], ["admin@acme.com"])

    def test_http_distinto_de_200(self):
        self.s.get.return_value = Respuesta({}, status_code=404)
        self.assertEqual(osint.whois_lite(self.s, "acme.com"), {})

    def test_json_invalido_no_rompe(self):
        self.s.get.return_value = Respuesta(ValueError("bad"))
        self.assertEqual(osint.whois_lite(self.s, "acme.com"), {})


class TestInternetdb(unittest.TestCase):
    def setUp(self):
        self.s = mock.Mock()
        self.s.headers = {}
        p = mock.patch.object(osint.time, "sleep")
        p.start()
        self.addCleanup(p.stop)

    def test_ipv4_valida(self):
        self.s.get.return_value = Respuesta({"ports": [22, 80]})
        self.assertEqual(osint.internetdb(self.s, "10.0.0.1"), {"ports": [22, 80]})

    def test_ipv6_se_omite_sin_consultar(self):
        self.assertEqual(osint.internetdb(self.s, "::1"), {})
        self.s.get.assert_not_called()

    def test_no_es_ip_se_omite(self):
        self.assertEqual(osint.internetdb(self.s, "no-es-ip"), {})
        self.s.get.assert_not_called()


class TestGeolocateBssid(unittest.TestCase):
    def setUp(self):
        self.s = mock.Mock()
        self.s.headers = {}
        p = mock.patch.object(osint.time, "sleep")
        p.start()
        self.addCleanup(p.stop)

    def test_resultado_valido(self):
        self.s.get.return_value = Respuesta(
            {"result": 200, "data": {"lat": "-31.4", "lon": "-64.2"}})
        self.assertEqual(osint.geolocate_bssid(self.s, "AA:BB:CC:DD:EE:FF"), (-31.4, -64.2))

    def test_result_distinto_de_200_en_el_body(self):
        self.s.get.return_value = Respuesta({"result": 404})
        self.assertIsNone(osint.geolocate_bssid(self.s, "AA:BB:CC:DD:EE:FF"))

    def test_http_fallido(self):
        self.s.get.return_value = Respuesta({}, status_code=500)
        self.assertIsNone(osint.geolocate_bssid(self.s, "AA:BB:CC:DD:EE:FF"))


class TestRipePrefixesCache(unittest.TestCase):
    def setUp(self):
        osint._prefix_cache.clear()
        self.s = mock.Mock()
        self.s.headers = {}
        p = mock.patch.object(osint.time, "sleep")
        p.start()
        self.addCleanup(p.stop)

    def test_segunda_llamada_usa_cache(self):
        self.s.get.return_value = Respuesta({"data": {"prefixes": [{"prefix": "10.0.0.0/24"}]}})
        primero = osint._ripe_prefixes(self.s, 64500, rps=0)
        segundo = osint._ripe_prefixes(self.s, 64500, rps=0)
        self.assertEqual(primero, segundo)
        self.assertEqual(self.s.get.call_count, 1)

    def test_cache_vencido_vuelve_a_consultar(self):
        self.s.get.return_value = Respuesta({"data": {"prefixes": [{"prefix": "10.0.0.0/24"}]}})
        osint._ripe_prefixes(self.s, 64500, rps=0)
        with mock.patch.object(time, "time", return_value=time.time() + osint._PREFIX_TTL + 1):
            osint._ripe_prefixes(self.s, 64500, rps=0)
        self.assertEqual(self.s.get.call_count, 2)

    def test_cache_devuelve_copia_no_la_lista_interna(self):
        self.s.get.return_value = Respuesta({"data": {"prefixes": [{"prefix": "10.0.0.0/24"}]}})
        primero = osint._ripe_prefixes(self.s, 64500, rps=0)
        primero.append("mutado")
        segundo = osint._ripe_prefixes(self.s, 64500, rps=0)
        self.assertNotIn("mutado", segundo)


class TestAsnOf(unittest.TestCase):
    """Orden de prioridad de fuentes: cymru DNS > RIPE Stat > BGPView."""

    def setUp(self):
        osint._prefix_cache.clear()
        self.s = mock.Mock()
        self.s.headers = {}
        p = mock.patch.object(osint.time, "sleep")
        p.start()
        self.addCleanup(p.stop)

    def test_usa_cymru_si_responde(self):
        with mock.patch.object(osint, "_cymru_dns",
                               return_value={"asn": 64500, "prefix": "10.0.0.0/24"}), \
             mock.patch.object(osint, "_cymru_desc", return_value="ACME NET"), \
             mock.patch.object(osint, "_ripe_prefixes", return_value=[]):
            out = osint.asn_of(self.s, "10.0.0.1")
        self.assertEqual(out["asn"], 64500)
        self.assertEqual(out["source"], "cymru+ripe")
        self.s.get.assert_not_called()

    def test_cae_a_ripe_overview_si_cymru_no_responde(self):
        self.s.get.return_value = Respuesta(
            {"data": {"asns": [{"asn": 64501, "holder": "OTRA NET"}]}})
        with mock.patch.object(osint, "_cymru_dns", return_value=None):
            out = osint.asn_of(self.s, "10.0.0.1")
        self.assertEqual(out["asn"], 64501)
        self.assertEqual(out["description"], "OTRA NET")

    def test_cae_a_bgpview_si_nada_mas_responde(self):
        self.s.get.side_effect = [
            Respuesta({"data": {"asns": []}}),  # ripe overview sin asns
            Respuesta({"data": {"asn": {"asn": 64502, "description": "BGPVIEW NET"},
                               "prefixes": [{"prefix": "10.0.0.0/24"}]}}),
        ]
        with mock.patch.object(osint, "_cymru_dns", return_value=None):
            out = osint.asn_of(self.s, "10.0.0.1")
        self.assertEqual(out["asn"], 64502)
        self.assertEqual(out["source"], "bgpview")

    def test_sin_http_solo_usa_cymru(self):
        with mock.patch.object(osint, "_cymru_dns", return_value=None):
            out = osint.asn_of(self.s, "10.0.0.1", allow_http=False)
        self.assertIsNone(out)
        self.s.get.assert_not_called()

    def test_nada_responde_devuelve_none(self):
        self.s.get.return_value = Respuesta({}, status_code=500)
        with mock.patch.object(osint, "_cymru_dns", return_value=None):
            out = osint.asn_of(self.s, "10.0.0.1")
        self.assertIsNone(out)


if __name__ == "__main__":
    unittest.main()
