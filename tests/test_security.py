"""Security and behaviour tests. Run with:  python -m unittest -v"""
import os
import re
import sqlite3
import tempfile
import unittest

import app as appmod

SQLI_PAYLOADS = [
    "' OR '1'='1",
    "' OR 1=1 --",
    "admin'--",
    "'; DROP TABLE slots; --",
    "\" OR \"\"=\"",
    "' UNION SELECT id, username, password_hash, role, 1, 1, 1 FROM users --",
]


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
        self.tmp.close()
        appmod.app.config["DB_PATH"] = self.tmp.name
        appmod.app.config["TESTING"] = True
        appmod.init_db()
        self.client = appmod.app.test_client()

    def tearDown(self):
        os.unlink(self.tmp.name)

    def token(self, path="/login"):
        html = self.client.get(path).get_data(as_text=True)
        return re.search(r'name="csrf_token" value="([^"]+)"', html).group(1)

    def login(self, user, pw):
        return self.client.post("/login", data={
            "username": user, "password": pw, "csrf_token": self.token()})

    def table_count(self, table):
        con = sqlite3.connect(self.tmp.name)
        try:
            return con.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]
        finally:
            con.close()


class SqlInjectionTests(Base):
    def test_login_rejects_sqli_payloads(self):
        for payload in SQLI_PAYLOADS:
            for field in ("username", "password"):
                c = appmod.app.test_client()
                html = c.get("/login").get_data(as_text=True)
                tok = re.search(r'name="csrf_token" value="([^"]+)"', html).group(1)
                data = {"username": "admin", "password": "x", "csrf_token": tok}
                data[field] = payload
                r = c.post("/login", data=data)
                self.assertEqual(r.status_code, 200, payload)
                self.assertIn("incorrect", r.get_data(as_text=True), payload)
                self.assertEqual(c.get("/").status_code, 302, "must still be logged out")

    def test_search_filter_is_not_injectable(self):
        self.login("admin", "ChangeMe!2026")
        before = self.table_count("slots")
        for payload in SQLI_PAYLOADS:
            r = self.client.get("/", query_string={"q": payload})
            self.assertEqual(r.status_code, 200, payload)
            self.assertNotIn("password_hash", r.get_data(as_text=True))
        self.assertEqual(self.table_count("slots"), before)

    def test_wildcards_are_literal(self):
        self.login("admin", "ChangeMe!2026")
        html = self.client.get("/", query_string={"q": "%"}).get_data(as_text=True)
        self.assertIn("No slots match", html)

    def test_slot_form_rejects_bad_input(self):
        self.login("admin", "ChangeMe!2026")
        before = self.table_count("slots")
        self.client.post("/slots", data={
            "course_code": "X'; DROP TABLE slots;--", "day": "Mon", "start_time": "09:00",
            "end_time": "10:00", "room": "R1", "tutors_needed": "1",
            "csrf_token": self.token("/")})
        self.assertEqual(self.table_count("slots"), before)


class AccessTests(Base):
    def test_password_is_hashed(self):
        con = sqlite3.connect(self.tmp.name)
        pw = con.execute("SELECT password_hash FROM users WHERE username='admin'").fetchone()[0]
        con.close()
        self.assertNotIn("ChangeMe", pw)

    def test_requires_login(self):
        self.assertEqual(self.client.get("/").status_code, 302)
        self.assertEqual(self.client.get("/slots/1").status_code, 302)

    def test_post_without_csrf_is_rejected(self):
        r = self.client.post("/login", data={"username": "admin", "password": "ChangeMe!2026"})
        self.assertEqual(r.status_code, 400)

    def test_tutor_cannot_use_admin_actions_or_other_slots(self):
        self.login("asha", "TutorPass!2026")
        tok = self.token("/")
        self.assertEqual(self.client.post("/slots/1/assign", data={
            "tutor_id": "2", "csrf_token": tok}).status_code, 403)
        self.assertEqual(self.client.post("/slots/1/delete", data={"csrf_token": tok}).status_code, 403)
        self.assertEqual(self.client.get("/slots/1").status_code, 403)  # not assigned to her

    def test_xss_is_escaped(self):
        con = sqlite3.connect(self.tmp.name)
        con.execute("UPDATE slots SET room = ? WHERE id = 1", ("<script>alert(1)</script>",))
        con.commit()
        con.close()
        self.login("admin", "ChangeMe!2026")
        html = self.client.get("/slots/1").get_data(as_text=True)
        self.assertNotIn("<script>alert(1)</script>", html)
        self.assertIn("&lt;script&gt;", html)


class AllocationRuleTests(Base):
    def assign(self, slot, tutor):
        return self.client.post(f"/slots/{slot}/assign", data={
            "tutor_id": str(tutor), "csrf_token": self.token("/")}, follow_redirects=True)

    def test_assign_and_capacity(self):
        self.login("admin", "ChangeMe!2026")
        # slot 2 (COMP1010 Wed) needs 1 tutor
        self.assertIn("Assigned", self.assign(2, 2).get_data(as_text=True))
        self.assertIn("already has all", self.assign(2, 3).get_data(as_text=True))

    def test_double_booking_is_blocked(self):
        self.login("admin", "ChangeMe!2026")
        con = sqlite3.connect(self.tmp.name)  # add an overlapping Monday slot
        con.execute("INSERT INTO slots (course_code, day, start_time, end_time, room, tutors_needed) "
                    "VALUES ('COMP9999','Mon','09:30','10:30','Z1',1)")
        con.commit()
        con.close()
        self.assign(1, 2)
        self.assertIn("already teaching", self.assign(6, 2).get_data(as_text=True))


if __name__ == "__main__":
    unittest.main()
