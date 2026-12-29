import os, unittest
from unittest.mock import patch, AsyncMock
from fastapi.testclient import TestClient
from app import app
class StorageActivationTests(unittest.TestCase):
 def test_verified_gateway_and_challenge(self):
  with patch.dict(os.environ,{"GOOGLE_CLIENT_ID":"synthetic.apps.googleusercontent.com","PUBLIC_ORIGIN":"https://test.invalid"}):
   with patch("app.account_upstream",new_callable=AsyncMock) as verified, patch("app.storage_approve",new_callable=AsyncMock) as approve:
    verified.return_value={"username":"test","api_key_active":False}
    approve.return_value={"approved":True}
    c=TestClient(app); h={"Origin":"https://test.invalid","Authorization":"Bearer synthetic.test.jwt"}
    route="/portal/account/storage-activation"
    self.assertEqual(c.post(route,headers=h,json={"challenge":"a"*64}).status_code,200)
    verified.assert_awaited_once_with("GET","credentials","synthetic.test.jwt")
    approve.assert_awaited_once_with("synthetic.test.jwt","a"*64)
    self.assertEqual(c.post(route,headers=h,json={"challenge":"invalid"}).status_code,400)
    self.assertEqual(c.post(route,headers={"Origin":"https://test.invalid"},json={"challenge":"a"*64}).status_code,401)
    self.assertEqual(c.post(route,headers={"Origin":"https://other.invalid","Authorization":"Bearer synthetic.test.jwt"},json={"challenge":"a"*64}).status_code,403)
