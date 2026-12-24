"""Serve the broker on `$PORT`. An invalid `BROKER_CONFIG` stops the start."""

from functools import partial
import os

from waitress import serve

from .cloud import Cloud
from .service import Broker, application, load

if __name__ == "__main__":
    broker = Broker(load(os.environ["BROKER_CONFIG"]), Cloud())
    # `ident=None` omits the Server header; waitress writes no access log.
    serve(partial(application, broker), host="0.0.0.0", port=int(os.environ.get("PORT", "8080")), threads=8, ident=None)
