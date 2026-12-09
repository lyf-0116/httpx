import socket
import threading
import time

import pytest

import httpx

from .concurrency import sleep


@pytest.mark.anyio
async def test_read_timeout(server):
    timeout = httpx.Timeout(None, read=1e-6)

    async with httpx.AsyncClient(timeout=timeout) as client:
        with pytest.raises(httpx.ReadTimeout):
            await client.get(server.url.copy_with(path="/slow_response"))


@pytest.mark.anyio
async def test_write_timeout(server):
    timeout = httpx.Timeout(None, write=1e-6)

    async with httpx.AsyncClient(timeout=timeout) as client:
        with pytest.raises(httpx.WriteTimeout):
            data = b"*" * 1024 * 1024 * 100
            await client.put(server.url.copy_with(path="/slow_response"), content=data)


@pytest.mark.anyio
@pytest.mark.network
async def test_connect_timeout(server):
    timeout = httpx.Timeout(None, connect=1e-6)

    async with httpx.AsyncClient(timeout=timeout) as client:
        with pytest.raises(httpx.ConnectTimeout):
            # See https://stackoverflow.com/questions/100841/
            await client.get("http://10.255.255.1/")


@pytest.mark.anyio
async def test_pool_timeout(server):
    limits = httpx.Limits(max_connections=1)
    timeout = httpx.Timeout(None, pool=1e-4)

    async with httpx.AsyncClient(limits=limits, timeout=timeout) as client:
        with pytest.raises(httpx.PoolTimeout):
            async with client.stream("GET", server.url):
                await client.get(server.url)


@pytest.mark.anyio
async def test_async_client_new_request_send_timeout(server):
    timeout = httpx.Timeout(1e-6)

    async with httpx.AsyncClient(timeout=timeout) as client:
        with pytest.raises(httpx.TimeoutException):
            await client.send(
                httpx.Request("GET", server.url.copy_with(path="/slow_response"))
            )


def test_total_timeout_config():
    timeout = httpx.Timeout(5.0, total=30.0)
    assert timeout.connect == 5.0
    assert timeout.read == 5.0
    assert timeout.write == 5.0
    assert timeout.pool == 5.0
    assert timeout.total == 30.0
    assert timeout.as_dict()["total"] == 30.0

    # Defaults and the existing four-field configuration are unchanged.
    default = httpx.Timeout(5.0)
    assert default.total is None
    assert repr(default) == "Timeout(timeout=5.0)"

    explicit = httpx.Timeout(connect=1.0, read=2.0, write=3.0, pool=4.0)
    assert explicit.total is None

    from_tuple = httpx.Timeout((1.0, 2.0, 3.0, 4.0))
    assert from_tuple.total is None


class DripServer:
    """
    Sends the response headers immediately, then drips one byte at a time.
    Every individual read stays within the per-read timeout, while the full
    response would take far longer than the total deadline.
    """

    def __init__(self, delay=0.02, body_size=1000):
        self._delay = delay
        self._body_size = body_size
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind(("127.0.0.1", 0))
        self._sock.listen(128)
        self.port = self._sock.getsockname()[1]
        self.url = f"http://127.0.0.1:{self.port}/"
        self.closed_connections = 0
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def _serve(self):
        while True:
            try:
                conn, _ = self._sock.accept()
            except OSError:
                return
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

    def _handle(self, conn):
        try:
            with conn:
                conn.sendall(
                    b"HTTP/1.1 200 OK\r\nContent-Length: "
                    + str(self._body_size).encode()
                    + b"\r\n\r\n"
                )
                for _ in range(self._body_size):
                    conn.sendall(b"x")
                    time.sleep(self._delay)
        except OSError:
            self.closed_connections += 1

    def close(self):
        self._sock.close()


class SlowHeaderServer:
    """Accepts the connection and request, but never sends response headers."""

    def __init__(self):
        import socket
        import threading

        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind(("127.0.0.1", 0))
        self._sock.listen(128)
        self.port = self._sock.getsockname()[1]
        self.url = f"http://127.0.0.1:{self.port}/"
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def _serve(self):
        while True:
            try:
                conn, _ = self._sock.accept()
            except OSError:
                return

            def handle(connection):
                with connection:
                    try:
                        connection.recv(4096)
                        time.sleep(10.0)
                    except OSError:
                        pass

            threading.Thread(target=handle, args=(conn,), daemon=True).start()

    def close(self):
        self._sock.close()


@pytest.fixture
def slow_header_server():
    server = SlowHeaderServer()
    yield server
    server.close()


@pytest.fixture
def drip_server():
    server = DripServer()
    yield server
    server.close()


@pytest.mark.anyio
async def test_async_total_timeout_on_drip(drip_server):
    timeout = httpx.Timeout(None, read=5.0, total=0.3)
    async with httpx.AsyncClient(timeout=timeout) as client:
        with pytest.raises(httpx.TotalTimeout):
            await client.get(drip_server.url)


def test_sync_total_timeout_on_drip(drip_server):
    timeout = httpx.Timeout(None, read=5.0, total=0.3)
    with httpx.Client(timeout=timeout) as client:
        with pytest.raises(httpx.TotalTimeout):
            client.get(drip_server.url)


@pytest.mark.anyio
async def test_async_total_timeout_waiting_for_headers(slow_header_server):
    timeout = httpx.Timeout(None, read=5.0, total=0.3)
    async with httpx.AsyncClient(timeout=timeout) as client:
        with pytest.raises(httpx.TotalTimeout):
            await client.get(slow_header_server.url)


def test_sync_total_timeout_waiting_for_headers(slow_header_server):
    timeout = httpx.Timeout(None, read=5.0, total=0.3)
    with httpx.Client(timeout=timeout) as client:
        with pytest.raises(httpx.TotalTimeout):
            client.get(slow_header_server.url)


@pytest.mark.anyio
async def test_async_total_timeout_releases_connection(drip_server):
    limits = httpx.Limits(max_connections=4)
    timeout = httpx.Timeout(None, read=5.0, total=0.2)
    async with httpx.AsyncClient(limits=limits, timeout=timeout) as client:
        for _ in range(8):
            with pytest.raises(httpx.TotalTimeout):
                await client.get(drip_server.url)
        pool = client._transport._pool
        assert len(pool._requests) == 0


def test_sync_total_timeout_releases_connection(drip_server):
    limits = httpx.Limits(max_connections=4)
    timeout = httpx.Timeout(None, read=5.0, total=0.2)
    with httpx.Client(limits=limits, timeout=timeout) as client:
        for _ in range(8):
            with pytest.raises(httpx.TotalTimeout):
                client.get(drip_server.url)
        pool = client._transport._pool
        assert len(pool._requests) == 0


@pytest.mark.anyio
async def test_async_total_timeout_while_waiting_for_pool(drip_server):
    limits = httpx.Limits(max_connections=1)
    timeout = httpx.Timeout(None, read=5.0, pool=10.0, total=0.3)
    async with httpx.AsyncClient(limits=limits, timeout=timeout) as client:
        async with client.stream("GET", drip_server.url) as held:
            stream = held.aiter_raw().__aiter__()
            await stream.__anext__()
            start = time.perf_counter()
            with pytest.raises(httpx.TotalTimeout):
                await client.get(drip_server.url)
            assert time.perf_counter() - start < 1.0
        pool = client._transport._pool
        assert len(pool._requests) == 0


def test_sync_total_timeout_while_waiting_for_pool(drip_server):
    limits = httpx.Limits(max_connections=1)
    timeout = httpx.Timeout(None, read=5.0, pool=10.0, total=0.3)
    with httpx.Client(limits=limits, timeout=timeout) as client:
        with client.stream("GET", drip_server.url) as held:
            stream = iter(held.iter_raw())
            next(stream)
            start = time.perf_counter()
            with pytest.raises(httpx.TotalTimeout):
                client.get(drip_server.url)
            assert time.perf_counter() - start < 1.0
        pool = client._transport._pool
        assert len(pool._requests) == 0


@pytest.mark.anyio
async def test_async_streaming_request_ignores_total_timeout(drip_server):
    timeout = httpx.Timeout(None, read=5.0, total=0.1)
    async with httpx.AsyncClient(timeout=timeout) as client:
        start = time.perf_counter()
        async with client.stream("GET", drip_server.url) as response:
            got_first = False
            async for chunk in response.aiter_raw():
                assert chunk
                got_first = True
                break
        assert got_first
        # Streaming requests are exempt from the total deadline and keep
        # running well past it as long as data keeps flowing.
        await sleep(0.25)
        assert time.perf_counter() - start > 0.2


def test_sync_streaming_request_ignores_total_timeout(drip_server):
    timeout = httpx.Timeout(None, read=5.0, total=0.1)
    with httpx.Client(timeout=timeout) as client:
        with client.stream("GET", drip_server.url) as response:
            chunks = []
            for chunk in response.iter_raw():
                chunks.append(chunk)
                break
        assert chunks
