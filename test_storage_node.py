import os,tempfile,unittest
from pathlib import Path
from unittest.mock import patch
from fastapi.testclient import TestClient
import storage_node as node
class StorageTests(unittest.TestCase):
    def test_isolation(self):
        with tempfile.TemporaryDirectory() as td, patch.object(node,"ROOT",Path(td)/"skills-objects"),patch.object(node,"mounted",return_value=True),patch.dict(os.environ,{"ACCOUNT_STORAGE_NODE_TOKEN":"a"*64}),patch.object(os,"O_NOFOLLOW",getattr(os,"O_NOFOLLOW",0),create=True):
            c=TestClient(node.app);h={"Authorization":"Bearer "+"a"*64}
            key="/objects/skills/12345678-1234-1234-1234-123456789abc.zip"
            self.assertEqual(c.put(key,content=b"test").status_code,401)
            self.assertEqual(c.get(key,headers={"Authorization":"Bearer "+"b"*64}).status_code,401)
            with patch.dict(os.environ,{"ACCOUNT_STORAGE_NODE_TOKEN":""}):
                self.assertEqual(c.get("/health",headers=h).status_code,503)
            self.assertEqual(c.get("/health",headers=h).status_code,200)
            self.assertEqual(c.put(key,content=b"test",headers=h).status_code,201)
            self.assertEqual(c.put(key,content=b"changed",headers=h).status_code,409)
            self.assertEqual(c.get(key,headers=h).content,b"test")
            self.assertEqual(c.put("/objects/other/file.zip",content=b"x",headers=h).status_code,400)
            with patch.object(node,"mounted",return_value=False):
                self.assertEqual(c.get(key,headers=h).status_code,503)
if __name__=="__main__":unittest.main()
