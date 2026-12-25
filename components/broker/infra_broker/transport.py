"""One outbound HTTP request to a fixed or operator-configured host, without redirects."""

from http.client import HTTPException
import json
import urllib.error
import urllib.request


class Denied(Exception):
    """A refusal with the HTTP status and fixed category the caller receives."""

    def __init__(self, status, category):
        super().__init__(category)
        self.status, self.category = status, category


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        del req, fp, code, msg, headers, newurl
        return None


def fetch(method, url, headers=None, body=None, limit=1 << 18):
    """Return `(status, body)`; an unreachable host or an oversized body is an upstream failure."""
    headers = dict(headers or {})
    if body is None or isinstance(body, bytes):
        data = body
    else:
        # Without this urllib labels the body as a form, which the JSON APIs refuse.
        data, headers["Content-Type"] = json.dumps(body).encode(), "application/json"
    request = urllib.request.Request(url, data=data, method=method, headers=headers)
    try:
        with urllib.request.build_opener(NoRedirect).open(request, timeout=10) as response:
            status, payload = response.status, response.read(limit + 1)
    except urllib.error.HTTPError as error:
        error.close()
        return error.code, b""
    except (OSError, HTTPException):
        raise Denied(502, "upstream") from None
    if len(payload) > limit:
        raise Denied(502, "upstream")
    return status, payload


def unique_object(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("duplicate member name")
    return result


def json_object(data):
    """A JSON object without duplicate member names, or None."""
    try:
        value = json.loads(data, object_pairs_hook=unique_object)
    except (ValueError, RecursionError):
        return None
    return value if isinstance(value, dict) else None
