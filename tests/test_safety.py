"""Testes das travas de segurança: mascaramento de credenciais, regras de triagem e validador.
Rodar: python3 -m unittest discover -s tests -v   (não precisa de Caido nem Ollama)"""
import json, os, sys, tempfile, unittest

WORK = tempfile.mkdtemp(prefix="triage-test-")
os.environ["TRIAGE_WORKDIR"] = WORK
os.environ.pop("TRIAGE_CONFIG", None)
with open(os.path.join(WORK, "contas.json"), "w") as f:
    json.dump({"contas": {"conta1": {"user_id": 101, "groups": [11], "admin": False, "ids": {"basket_id": [6]}},
                          "conta2": {"user_id": 102, "groups": [22], "admin": True, "ids": {"basket_id": [7]}}},
               "controles": [999999999]}, f)

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "triage"))
import filter as flt    # noqa: E402
import analyst as ga    # noqa: E402

JWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJl"


class Redaction(unittest.TestCase):
    def test_headers_sensiveis_mascarados(self):
        raw = "GET /api/x HTTP/1.1\r\nHost: a\r\nCookie: token=abc\r\nAuthorization: Bearer xyz\r\n\r\n"
        out = flt.redact(raw)
        self.assertNotIn("abc", out)
        self.assertNotIn("xyz", out)
        self.assertIn("Cookie: [REDACTED]", out)

    def test_corpo_da_resposta_mascarado(self):
        raw = f'HTTP/1.1 200 OK\r\nContent-Security-Policy: x\r\n\r\n{{"token": "segredo", "user": "{JWT}"}}'
        out = flt.compact_response(raw)
        self.assertNotIn("segredo", out)
        self.assertNotIn(JWT, out)
        self.assertNotIn("Content-Security-Policy", out)


    def test_senha_no_corpo_do_request_mascarada(self):
        raw = 'POST /rest/user/login HTTP/1.1\r\nHost: a\r\n\r\n{"email": "a@b.com", "password": "hunter2"}'
        out = flt.mask_request(raw)
        self.assertNotIn("hunter2", out)
        self.assertIn('"email": "a@b.com"', out)

    def test_segredo_em_form_e_query_mascarado(self):
        raw = "POST /login?api_key=k123 HTTP/1.1\nHost: a\n\nuser=x&password=hunter2"
        out = flt.mask_request(raw)
        self.assertNotIn("hunter2", out)
        self.assertNotIn("k123", out)


class Rules(unittest.TestCase):
    def test_idor_por_id_no_path(self):
        self.assertIn("IDOR", flt.rule_categories("GET /rest/basket/123 HTTP/1.1\nHost: a\n\n"))

    def test_idor_com_id_pequeno(self):
        self.assertIn("IDOR", flt.rule_categories("GET /rest/basket/6 HTTP/1.1\nHost: a\n\n"))

    def test_versao_http_nao_vira_idor(self):
        self.assertNotIn("IDOR", flt.rule_categories("GET /api/v2/items HTTP/1.1\nHost: a\n\n"))

    def test_ssrf_por_parametro_url(self):
        cats = flt.rule_categories('POST /profile/image/url HTTP/1.1\nHost: a\n\n{"imageUrl": "http://x"}')
        self.assertIn("SSRF", cats)

    def test_noauth_sem_credencial_e_json(self):
        cats = flt.rule_categories("GET /api/Users HTTP/1.1\nHost: a\n\n",
                                   'HTTP/1.1 200 OK\n\n[{"id": 1, "email": "a@b.com", "role": "admin"}]')
        self.assertIn("NOAUTH", cats)

    def test_cookie_no_header_nao_vira_token(self):
        cats = flt.rule_categories("GET /api/ping HTTP/1.1\nHost: a\nCookie: session=1\n\n")
        self.assertNotIn("TOKEN", cats)


def bloco(path="/api/basket/6", body="", method="GET", group="11"):
    return {"method": method, "path": path, "body": body, "host": "localhost", "group": group}


class Validator(unittest.TestCase):
    def setUp(self):
        _, self.allowed, self.groups = ga.load_contas()

    def v(self, test, b=None, escrita=False):
        return ga.validate({"method": "GET", **test}, b or bloco(), self.allowed, self.groups, escrita)

    def test_id_da_outra_conta_propria_passa(self):
        self.assertIsNone(self.v({"path": "/api/basket/7"}))

    def test_controle_passa(self):
        self.assertIsNone(self.v({"path": "/api/basket/999999999"}))

    def test_id_de_terceiro_recusado(self):
        self.assertIn("terceiro", self.v({"path": "/api/basket/1"}))

    def test_id_seu_em_campo_de_outro_tipo_recusado(self):
        # user_id 102 é seu, mas /products/102 pode ser produto de terceiro
        self.assertIsNotNone(self.v({"path": "/api/products/102/reviews"}))
        # basket 7 é seu, mas BasketItems/7 é outro tipo de recurso
        self.assertIsNotNone(self.v({"path": "/api/BasketItems/7"}))

    def test_id_seu_no_campo_certo_passa(self):
        self.assertIsNone(self.v({"path": "/api/basket/6?user_id=102"}))
        self.assertIsNone(self.v({"path": "/api/Users/102"}))

    def test_valor_original_so_vale_no_mesmo_campo(self):
        b = bloco(path="/api/items?page=1&basket=6")
        self.assertIsNone(self.v({"path": "/api/items?page=1&basket=7"}, b))
        self.assertIsNotNone(self.v({"path": "/api/items?page=1&basket=1"}, b))

    def test_mudar_metodo_recusado(self):
        self.assertIn("método", self.v({"method": "DELETE", "path": "/api/basket/7"}))

    def test_escrita_exige_flag(self):
        b = bloco(method="POST")
        self.assertIsNotNone(ga.validate({"method": "POST", "path": "/api/basket/7"}, b, self.allowed, self.groups, False))

    def test_path_fora_do_prefixo_ou_absoluto(self):
        self.assertIsNotNone(self.v({"path": "http://evil/api/basket/7"}))
        self.assertIsNotNone(self.v({"path": "/api/basket/7\r\nX: y"}))

    def test_corpo_com_valor_mascarado_recusado(self):
        b = bloco(method="POST", body='{"password": "[REDACTED]"}')
        t = {"method": "POST", "path": "/api/basket/7", "body": '{"password": "[REDACTED]", "role": "admin"}'}
        self.assertIn("mascarado", ga.validate(t, b, self.allowed, self.groups, True))

    def test_uuid_desconhecido_recusado(self):
        self.assertIn("UUID", self.v({"path": "/api/doc/123e4567-e89b-12d3-a456-426614174000"}))

    def test_uuid_do_request_original_passa(self):
        u = "123e4567-e89b-12d3-a456-426614174000"
        self.assertIsNone(self.v({"path": f"/api/doc/{u}"}, bloco(path=f"/api/doc/{u}")))


class ThinkFallback(unittest.TestCase):
    def test_modelo_sem_think_tenta_de_novo(self):
        import urllib.error
        calls = []

        def fake_post(url, payload, timeout=120):
            calls.append(payload["think"])
            if payload["think"]:
                raise urllib.error.HTTPError(url, 400, "does not support thinking", None, None)
            return {"response": '{"ok": true}'}
        orig, ga.post_json = ga.post_json, fake_post
        try:
            self.assertEqual(ga.ask_json("x"), {"ok": True})
        finally:
            ga.post_json = orig
        self.assertEqual(calls, [True, False])


if __name__ == "__main__":
    unittest.main()
