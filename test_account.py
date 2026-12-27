import os,unittest
from unittest.mock import patch,AsyncMock
from fastapi.testclient import TestClient
import app
class AccountTests(unittest.TestCase):
    def setUp(self):
        self.c=TestClient(app.app)
        self.h={"Origin":"https://portal.example.test","Authorization":"Bearer fake.header.signature"}
        self.env={"PORTAL_ROLE":"account","GOOGLE_CLIENT_ID":"123-synthetic.apps.googleusercontent.com","PUBLIC_ORIGIN":"https://portal.example.test"}
    def test_account_scope(self):
        with patch.dict(os.environ,self.env),patch.object(app,"account_upstream",new_callable=AsyncMock) as up:
            up.return_value={"username":"alice","api_key_active":True,"unexpected":"secret"}
            r=self.c.post("/portal/account/credentials",headers=self.h,json={})
            self.assertEqual(r.json(),{"username":"alice","api_key_active":True})
            up.assert_awaited_once_with("GET","credentials","fake.header.signature")
            self.assertEqual(self.c.post("/portal/account/rotate",headers=self.h,json={}).status_code,400)
            up.return_value={"username":"alice","api_key":"sa_"+"X"*43,"unexpected":"secret"}
            r=self.c.post("/portal/account/rotate",headers=self.h,json={"confirm":True})
            self.assertEqual(r.json(),{"username":"alice","api_key":"sa_"+"X"*43})
            self.assertEqual(r.headers["cache-control"],"no-store")
            up.assert_awaited_with("POST","api-key","fake.header.signature",{"rotate":"true","confirm":"true"})
    def test_google_security(self):
        with patch.dict(os.environ,self.env):
            self.assertEqual(self.c.get("/portal/config").json()["google_client_id"],self.env["GOOGLE_CLIENT_ID"])
            self.assertEqual(self.c.post("/portal/account/credentials",headers={"Authorization":"Bearer fake.header.signature"},json={}).status_code,403)
            self.assertEqual(self.c.post("/portal/account/credentials",headers={"Origin":self.h["Origin"]},json={}).status_code,401)
        with patch.dict(os.environ,{"PORTAL_ROLE":"account","GOOGLE_CLIENT_ID":"","PUBLIC_ORIGIN":"https://portal.example.test"}):
            self.assertIsNone(self.c.get("/portal/config").json()["google_client_id"])
            self.assertEqual(self.c.post("/portal/account/credentials",headers=self.h,json={}).status_code,503)
    def test_isolated_account_routes(self):
        r=self.c.get("/")
        self.assertIn("google_button",r.text)
        self.assertIn("skills-and-plugin-super-agent-upload.up.railway.app",r.text)
        self.assertEqual(self.c.get("/portal/alice/connect").status_code,404)
        self.assertEqual(self.c.post("/mcp/alice",json={}).status_code,404)
        self.assertEqual(self.c.post("/portal/alice/plugins",json={}).status_code,404)
        self.assertEqual(self.c.get("/portal.js").status_code,404)
if __name__=="__main__":unittest.main()
