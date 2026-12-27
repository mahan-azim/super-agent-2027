import os,unittest
from unittest.mock import patch,AsyncMock
from fastapi.testclient import TestClient
import app
class OAuthConsentTests(unittest.TestCase):
    def setUp(self):
        self.c=TestClient(app.app)
        self.ticket="st_"+"T"*43
        self.h={"Origin":"https://portal.example.test","Authorization":"Bearer consent.synthetic.signature"}
        self.env={"GOOGLE_CLIENT_ID":"123-synthetic.apps.googleusercontent.com","PUBLIC_ORIGIN":"https://portal.example.test"}
    def test_consent_page(self):
        with patch.dict(os.environ,self.env):
            r=self.c.get("/oauth/admin",params={"ticket":self.ticket})
            self.assertEqual(r.status_code,200)
            self.assertIn("Allow Admin Review",r.text)
            self.assertIn("Deny",r.text)
            self.assertNotIn(self.ticket,r.text)
            self.assertEqual(r.headers["cache-control"],"no-store")
            self.assertEqual(self.c.get("/oauth/admin").status_code,400)
            self.assertEqual(self.c.get("/oauth/admin.js").status_code,200)
    def test_explicit_decisions(self):
        with patch.dict(os.environ,self.env),patch.object(app,"admin_upstream",new_callable=AsyncMock) as up:
            for allow,query in ((True,"code=synthetic-code&state=s"),(False,"error=access_denied&state=s")):
                url="https://chatgpt.com/connector_platform_oauth_redirect?"+query
                up.return_value={"redirect_url":url}
                r=self.c.post("/portal/admin/oauth-consent",headers=self.h,json={"ticket":self.ticket,"allow":allow})
                self.assertEqual(r.json(),{"redirect_url":url})
                self.assertEqual(r.headers["cache-control"],"no-store")
                up.assert_awaited_with("POST","oauth/consent","consent.synthetic.signature",body={"ticket":self.ticket,"allow":allow})
            n=up.await_count
            self.assertEqual(self.c.post("/portal/admin/oauth-consent",headers=self.h,json={"ticket":self.ticket}).status_code,400)
            self.assertEqual(self.c.post("/portal/admin/oauth-consent",headers=self.h,json={"ticket":self.ticket,"allow":"true"}).status_code,400)
            self.assertEqual(self.c.post("/portal/admin/oauth-consent",headers={**self.h,"Origin":"https://evil.test"},json={"ticket":self.ticket,"allow":True}).status_code,403)
            self.assertEqual(up.await_count,n)
    def test_redirect_safety(self):
        with patch.dict(os.environ,self.env),patch.object(app,"admin_upstream",new_callable=AsyncMock) as up:
            for url in ("http://chatgpt.com/connector_platform_oauth_redirect?code=a&state=b","https://chatgpt.com.evil.test/connector_platform_oauth_redirect?code=a&state=b","https://evil@chatgpt.com/connector_platform_oauth_redirect?code=a&state=b","https://chatgpt.com:443/connector_platform_oauth_redirect?code=a&state=b","https://chatgpt.com/elsewhere?code=a&state=b","https://chatgpt.com/connector_platform_oauth_redirect?code=a&state=b&redirect_uri=https://evil.test"):
                up.return_value={"redirect_url":url}
                self.assertEqual(self.c.post("/portal/admin/oauth-consent",headers=self.h,json={"ticket":self.ticket,"allow":True}).status_code,502)
if __name__=="__main__":unittest.main()
