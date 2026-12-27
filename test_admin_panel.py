import os,unittest
from unittest.mock import patch,AsyncMock
from fastapi.testclient import TestClient
from fastapi import HTTPException
import app
class AdminPanelTests(unittest.TestCase):
    def setUp(self):
        self.c=TestClient(app.app)
        self.h={"Origin":"https://portal.example.test","Authorization":"Bearer admin.synthetic.signature"}
        self.env={"GOOGLE_CLIENT_ID":"123-synthetic.apps.googleusercontent.com","PUBLIC_ORIGIN":"https://portal.example.test"}
    def post(self,action,data=None):
        return self.c.post("/portal/account/"+action,headers=self.h,json=data or {})
    def test_denial_and_status(self):
        with patch.dict(os.environ,self.env),patch.object(app,"admin_upstream",new_callable=AsyncMock) as up:
            up.side_effect=HTTPException(403,"private details")
            self.assertEqual(self.post("admin-status").json(),{"admin":False})
            r=self.post("admin-queue");self.assertEqual(r.status_code,403)
            r=self.c.post("/portal/account/admin-status",headers={"Origin":"https://evil.test","Authorization":"Bearer admin.synthetic.signature"},json={})
            self.assertEqual(r.status_code,403)
            self.assertNotIn("admin_panel",self.c.get("/portal/config").text)
            self.assertIn('id="admin_panel" hidden',self.c.get("/").text)
    def test_management_workflow(self):
        with patch.dict(os.environ,self.env),patch.object(app,"admin_upstream",new_callable=AsyncMock) as up:
            up.return_value={"admin":True,"unknown":"private"}
            self.assertEqual(self.post("admin-status").json(),{"admin":True})
            up.return_value={"submissions":[{"id":"fixture","kind":"skill"}]}
            self.assertTrue(self.post("admin-queue").json()["untrusted_content"])
            up.return_value={"id":"fixture","version":1,"sha256":"a"*64,"text":"malicious fixture"}
            self.assertTrue(self.post("admin-inspect",{"kind":"skill","submission_id":"fixture","file_path":"SKILL.md","offset":0}).json()["untrusted_content"])
            up.assert_awaited_with("GET","inspect/skill/fixture","admin.synthetic.signature",params={"file_path":"SKILL.md"})
            self.assertEqual(self.post("admin-inspect",{"kind":"skill","submission_id":"fixture","file_path":"../secret"}).status_code,400)
            data={"kind":"skill","submission_id":"fixture","decision":"approve","expected_version":"1","expected_hash":"a"*64,"reason":"Static review","confirm":False}
            self.assertEqual(self.post("admin-decision",data).status_code,400)
            up.return_value={"id":"fixture","visibility":"public"}
            self.assertEqual(self.post("admin-decision",{**data,"confirm":True}).json()["visibility"],"public")
            up.assert_awaited_with("POST","decision/skill/fixture","admin.synthetic.signature",body={"decision":"approve","expected_version":"1","expected_hash":"a"*64,"reason":"Static review","confirm":True})
    def test_admin_key(self):
        with patch.dict(os.environ,self.env),patch.object(app,"admin_upstream",new_callable=AsyncMock) as up:
            up.return_value={"review_key":"sam_"+"X"*43,"unexpected":"secret"}
            r=self.post("admin-key-rotate",{"confirm":True})
            self.assertEqual(r.json(),{"review_key":"sam_"+"X"*43})
            self.assertEqual(r.headers["cache-control"],"no-store")
            up.assert_awaited_with("POST","mcp-key","admin.synthetic.signature",params={"confirm":"true","rotate":"true"})
            self.assertEqual(self.post("admin-key-issue").status_code,400)
            up.return_value={"revoked":True}
            self.assertEqual(self.post("admin-key-revoke",{"confirm":True}).json(),{"revoked":True})
if __name__=="__main__":unittest.main()
