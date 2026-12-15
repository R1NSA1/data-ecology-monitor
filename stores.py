"""Одинаковые операции для облачных API и локального HTTP-стенда."""
import os
from urllib.parse import urlsplit
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, HTTPServer
from threading import Thread
import json
import requests
from botocore.auth import S3SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials
from probe import StorageError


class ProtocolError(StorageError):
    pass


class HttpError(StorageError):
    def __init__(self, status):
        super().__init__(str(status))
        self.status = status


class Remote:
    def __init__(self, base):
        self.base = base.rstrip("/")
        self.calls = 0

    def request(self, method, url, **kwargs):
        self.calls += 1
        response = requests.request(method, url, timeout=(4, 12), allow_redirects=False, **kwargs)
        if not 200 <= response.status_code < 300:
            raise HttpError(response.status_code)
        return response


class Disk(Remote):
    def __init__(self, base, token):
        super().__init__(base)
        self.headers = {"Authorization": "OAuth " + token}

    def link(self, key, action):
        response = self.request("GET", self.base + "/resources/" + action,
                                headers=self.headers, params={"path": "disk:/" + key})
        try:
            url = response.json()["href"]
            host = urlsplit(url)
            if host.scheme != "https" and not (self.base.startswith("http://127.0.0.1:")
                                               and host.netloc == urlsplit(self.base).netloc):
                raise ProtocolError("unsafe link")
            return url
        except (ValueError, KeyError, TypeError) as exc:
            raise ProtocolError("invalid link") from exc

    def put(self, key, data):
        self.request("PUT", self.link(key, "upload"), data=data)

    def get(self, key):
        return self.request("GET", self.link(key, "download")).content

    def delete(self, key):
        try:
            result = self.request("DELETE", self.base + "/resources", headers=self.headers,
                                  params={"path": "disk:/" + key, "permanently": "true"})
            if result.status_code == 202:
                raise ProtocolError("cleanup pending")
        except HttpError as exc:
            if exc.status != 404:
                raise


class S3(Remote):
    def __init__(self, base, bucket, region, access, secret):
        super().__init__(base)
        self.bucket = bucket
        self.signer = S3SigV4Auth(Credentials(access, secret), "s3", region)

    def operation(self, method, key, data=None):
        url = f"{self.base}/{self.bucket}/monitor/{key}"
        request = AWSRequest(method=method, url=url, data=data)
        self.signer.add_auth(request)
        return self.request(method, url, data=data, headers=dict(request.headers))

    def put(self, key, data):
        self.operation("PUT", key, data)

    def get(self, key):
        return self.operation("GET", key).content

    def delete(self, key):
        self.operation("DELETE", key)


class Model(BaseHTTPRequestHandler):
    """Два маршрута тестового сервера. Содержимое хранится только до завершения пробы."""
    def log_message(self, *_):
        pass

    def handle_api(self):
        server = self.server
        path = urlsplit(self.path).path
        if path.startswith("/resources/"):
            data = json.dumps({"href": server.base + "/object"}).encode()
        elif self.command == "DELETE":
            if server.fault == "cleanup":
                return self.send_error(503)
            server.data = None
            data = b""
        elif self.command == "PUT":
            data = self.rfile.read(int(self.headers["Content-Length"]))
            if server.fault == "write":
                return self.send_error(503)
            server.data = data
            data = b""
        elif self.command == "GET":
            if server.fault == "read" or server.data is None:
                return self.send_error(503)
            data = server.data
            if server.fault == "integrity":
                data = bytes([data[0] ^ 1]) + data[1:]
        else:
            return self.send_error(405)
        self.send_response(200)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    do_GET = do_PUT = do_DELETE = handle_api


@contextmanager
def connection(target, fault=None):
    if target in ("disk", "s3"):
        if fault:
            raise ValueError("Внедрение сбоев доступно только на стенде")
        if target == "disk":
            yield Disk("https://cloud-api.yandex.net/v1/disk", os.environ["YADISK_TOKEN"])
        else:
            yield S3("https://storage.yandexcloud.net", os.environ["S3_BUCKET"],
                     "ru-central1", os.environ["S3_ACCESS"], os.environ["S3_SECRET"])
        return
    if target not in ("disk-demo", "s3-demo"):
        raise ValueError("Неизвестный источник")
    with HTTPServer(("127.0.0.1", 0), Model) as server:
        server.base = f"http://127.0.0.1:{server.server_port}"
        server.fault, server.data = fault, None
        thread = Thread(target=server.serve_forever, args=(.005,), daemon=True)
        thread.start()
        try:
            yield (Disk(server.base, "local") if target == "disk-demo"
                   else S3(server.base, "lab", "ru-central1", "demo", "demo"))
        finally:
            server.shutdown()
            thread.join()
