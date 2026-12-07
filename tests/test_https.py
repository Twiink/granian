import json
import pathlib
import shutil
import socket
import ssl

import httpx
import pytest
import websockets

from granian import Granian


def test_tls_certificate_paths_follow_rotation(tmp_path, monkeypatch):
    fixtures = pathlib.Path(__file__).parent / 'fixtures' / 'tls'
    old = tmp_path / 'old'
    new = tmp_path / 'new'
    for target in (old, new):
        target.mkdir()
        for name in ('cert.pem', 'key.pem'):
            shutil.copyfile(fixtures / name, target / name)

    live = tmp_path / 'live'
    live.mkdir()
    try:
        for name in ('cert.pem', 'key.pem'):
            (live / name).symlink_to(old / name)
    except OSError as exc:
        if getattr(exc, 'winerror', None) == 1314:
            pytest.skip('creating a symlink requires additional privileges on Windows')
        raise

    monkeypatch.chdir(tmp_path)
    server = Granian(
        'tests.apps.asgi:app', ssl_cert=pathlib.Path('live/cert.pem'), ssl_key=pathlib.Path('live/key.pem')
    )

    for name in ('cert.pem', 'key.pem'):
        replacement = tmp_path / name
        replacement.symlink_to(new / name)
        replacement.replace(live / name)
    shutil.rmtree(old)

    _, cert, key, passphrase, *_ = server.ssl_ctx
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, key, passphrase)


@pytest.mark.asyncio
@pytest.mark.parametrize('server_tls', ['asgi', 'rsgi', 'wsgi'], indirect=True)
@pytest.mark.parametrize('runtime_mode', ['mt', 'st'])
@pytest.mark.parametrize(
    'tls_scope', [('tls1.2', ssl.TLSVersion.TLSv1_2, 'TLSv1.2'), ('tls1.3', ssl.TLSVersion.TLSv1_3, 'TLSv1.3')]
)
async def test_tls_protocol(server_tls, runtime_mode, tls_scope):
    tls_input, tls_max_proto, tls_expected = tls_scope

    async with server_tls(runtime_mode, ws=False, tls_proto=tls_input) as port:
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        context.maximum_version = tls_max_proto

        with socket.create_connection(('localhost', port)) as sock:
            with context.wrap_socket(sock, server_hostname='localhost') as ssock:
                tls_version = ssock.version()

        assert tls_version == tls_expected


@pytest.mark.asyncio
@pytest.mark.parametrize('server_tls', ['asgi', 'rsgi', 'wsgi'], indirect=True)
@pytest.mark.parametrize('runtime_mode', ['mt', 'st'])
async def test_http_scope(server_tls, runtime_mode):
    async with server_tls(runtime_mode, ws=False) as port:
        res = httpx.get(f'https://localhost:{port}/info?test=true', verify=False)

    assert res.status_code == 200
    data = res.json()
    assert data['scheme'] == 'https'


@pytest.mark.asyncio
@pytest.mark.parametrize('runtime_mode', ['mt', 'st'])
async def test_asgi_ws_scope(asgi_server, runtime_mode):
    ssl_context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    localhost_pem = pathlib.Path.cwd() / 'tests' / 'fixtures' / 'tls' / 'cert.pem'
    ssl_context.load_verify_locations(str(localhost_pem))

    async with asgi_server(runtime_mode, tls=True) as port:
        async with websockets.connect(f'wss://localhost:{port}/ws_info?test=true', ssl=ssl_context) as ws:
            res = await ws.recv()

    data = json.loads(res)
    assert data['scheme'] == 'wss'


@pytest.mark.asyncio
@pytest.mark.parametrize('runtime_mode', ['mt', 'st'])
async def test_rsgi_ws_scope(rsgi_server, runtime_mode):
    ssl_context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    localhost_pem = pathlib.Path.cwd() / 'tests' / 'fixtures' / 'tls' / 'cert.pem'
    ssl_context.load_verify_locations(str(localhost_pem))

    async with rsgi_server(runtime_mode, tls=True) as port:
        async with websockets.connect(f'wss://localhost:{port}/ws_info?test=true', ssl=ssl_context) as ws:
            res = await ws.recv()

    data = json.loads(res)
    assert data['scheme'] == 'https'


@pytest.mark.asyncio
async def test_tls_encrypted_key(rsgi_server):
    async with rsgi_server('st', ws=False, tls='private') as port:
        res = httpx.get(f'https://localhost:{port}/info?test=true', verify=False)

    assert res.status_code == 200
    data = res.json()
    assert data['scheme'] == 'https'
