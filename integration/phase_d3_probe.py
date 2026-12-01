"""D3 TLS/HTTP probe: what a service does with the Trino connector client certificate.

Input (stdin JSON): a list of probes with label, url, method, ca, optional
client identity PEM, optional bearer token and optional form body. Bearer
tokens arrive on stdin only. Output (stdout JSON): per label, only the outcome
class, HTTP status and booleans; never response bodies, tokens or credentials.
"""

import json
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request

TEMPORARY = ("s3.access-key-id", "s3.secret-access-key", "s3.session-token")


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        raise RuntimeError("redirect refused")


def classify(body):
    text = body.decode("utf-8", "replace")
    return {
        "credential": any(key in text for key in TEMPORARY),
        "access_token": '"access_token"' in text,
        "bucket_names": "<Name>" in text,
    }


def probe(item):
    context = ssl.create_default_context(cafile=item["ca"])
    if item.get("identity"):
        context.load_cert_chain(item["identity"])
    headers = {}
    if item.get("bearer"):
        headers["Authorization"] = "Bearer " + item["bearer"]
    data = None
    if item.get("form") is not None:
        data = urllib.parse.urlencode(item["form"]).encode()
        headers["Content-Type"] = "application/x-www-form-urlencoded"
    elif item.get("json") is not None:
        data = json.dumps(item["json"]).encode()
        headers["Content-Type"] = "application/json"
    request = urllib.request.Request(
        item["url"], data=data, headers=headers, method=item.get("method", "GET")
    )
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({}),
        NoRedirect(),
        urllib.request.HTTPSHandler(context=context),
    )
    try:
        with opener.open(request, timeout=20) as response:
            return {"outcome": "http", "status": response.status, **classify(response.read())}
    except urllib.error.HTTPError as exc:
        return {"outcome": "http", "status": exc.code, **classify(exc.read())}
    except (ssl.SSLError, ConnectionResetError, BrokenPipeError) as exc:
        return {"outcome": "tls_refused", "error": type(exc).__name__}
    except urllib.error.URLError as exc:
        reason = exc.reason
        if isinstance(reason, (ssl.SSLError, ConnectionResetError, BrokenPipeError)):
            return {"outcome": "tls_refused", "error": type(reason).__name__}
        return {"outcome": "unreachable", "error": type(reason).__name__}


if __name__ == "__main__":
    assert __debug__, "Assertions must be enabled"
    print(json.dumps({item["label"]: probe(item) for item in json.load(sys.stdin)}))
