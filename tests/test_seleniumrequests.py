import concurrent.futures
import email.utils
import http.cookies
import http.server
import json
import logging
import socket
import time
import types

import pytest
import requests
from selenium import webdriver
from selenium.common.exceptions import TimeoutException
from selenium.webdriver.chrome.service import Service as ChromeService
from selenium.webdriver.common.utils import free_port
from seleniumrequests import Chrome, Firefox
from seleniumrequests import request as request_module
from seleniumrequests.request import run_http_server
from smart_webdriver_manager import ChromeDriverManager

logger = logging.getLogger(__name__)

WEBDRIVER_CLASSES = [(Chrome, [95, 100, 106, 113]), (Firefox, ['*'])]


@pytest.fixture
def dummy_server(request):
    class DummyRequestHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b'<html></html>')

        def log_message(self, format, *args):
            pass
    dummy_server = run_http_server(DummyRequestHandler)
    return dummy_server


@pytest.fixture
def echo_header_server(request):
    class EchoHeaderRequestHandler(http.server.BaseHTTPRequestHandler):
        """Server returns header with echo=data
        """
        def do_GET(self):
            data = json.dumps(dict(self.headers))
            self.send_response(200)
            self.send_header('echo', data)
            self.end_headers()
            self.wfile.write(b'<html></html>')

        def log_message(self, format, *args):
            http.server.BaseHTTPRequestHandler.log_message(self, format, *args)
    echo_header_server = run_http_server(EchoHeaderRequestHandler)
    return echo_header_server


@pytest.fixture
def set_cookie_server(request):
    class SetCookieRequestHandler(http.server.BaseHTTPRequestHandler):
        """Server returns some=cookie cookie in the response
        """
        def do_GET(self):
            self.send_response(200)
            if 'set-cookie' in self.headers:
                self.send_header('set-cookie', 'some=cookie')
            self.end_headers()
            self.wfile.write(b'<html></html>')

        def log_message(self, format, *args):
            pass
    set_cookie_server = run_http_server(SetCookieRequestHandler)
    return set_cookie_server


def instantiate_webdriver(webdriver_class, version):
    logger.info(f'Instanting {webdriver_class}')
    if webdriver_class == Chrome:
        cdm = ChromeDriverManager(version)
        options = webdriver.ChromeOptions()
        options.binary_location = cdm.get_browser()
        options.add_argument('--headless')
        options.add_argument(f'--user-data-dir={cdm.get_browser_user_data()}')
        service = ChromeService(executable_path=cdm.get_driver())
        return webdriver_class(service=service, options=options)
    if webdriver_class == Firefox:
        try:
            options = webdriver.FirefoxOptions()
            options.add_argument('--headless')
            return webdriver_class(options=options)
        except Exception as exc:
            pytest.skip('WebDriver not available')


def make_window_handling_test(webdriver_class, version):
    def test_window_handling(dummy_server):
        """Test that on making a request we remain on original window handle
        """
        logger.info(f"Running 'make_window_handling_test' for {webdriver_class}:{version}")
        webdriver = instantiate_webdriver(webdriver_class, version)

        webdriver.get(dummy_server)
        original_window_handle = webdriver.current_window_handle
        webdriver.execute_script(f"window.open('{dummy_server}', '_blank');")
        logger.info(f'Opened blank window {dummy_server}')

        original_window_handles = set(webdriver.window_handles)
        webdriver.request('GET', 'https://www.google.com/')

        assert webdriver.current_window_handle == original_window_handle
        assert set(webdriver.window_handles) == original_window_handles  # no additional windows opened

        webdriver.quit()
        logger.info('Quit webdriver')

    return test_window_handling


def make_headers_test(webdriver_class, version):
    def test_headers(echo_header_server):
        logger.info(f"Running 'make_headers_test' for {webdriver_class}:{version}")

        webdriver = instantiate_webdriver(webdriver_class, version)
        # TODO: Add more cookie examples with additional fields, such as
        # expires, path, comment, max-age, secure, version, httponly
        cookies = (
            {'domain': '127.0.0.1', 'name': 'hello', 'value': 'world'},
            {'domain': '127.0.0.1', 'name': 'another', 'value': 'cookie'},
        )
        webdriver.get(echo_header_server)  # open page prior to setting cookies
        for cookie in cookies:
            logger.info(f'Added {cookie}')
            webdriver.add_cookie(cookie)
        logger.info(f'Requesting {echo_header_server} with extra cookies')
        response = webdriver.request('GET', echo_header_server, headers={'extra': 'header'}, cookies={'extra': 'cookie'})
        logger.info('Got response')
        sent_headers = requests.structures.CaseInsensitiveDict(json.loads(response.headers['echo']))

        # Simply assert that the User-Agent isn't requests' default one, which
        # means that it and the rest of the headers must have been overwritten
        assert sent_headers['user-agent'] != requests.utils.default_user_agent()
        # Check if the additional header was sent as well
        assert 'extra' in sent_headers
        assert sent_headers['extra'] == 'header'
        cookies = http.cookies.SimpleCookie()
        cookies.load(sent_headers['cookie'])
        assert 'hello' in cookies
        assert cookies['hello'].value == 'world'
        assert 'another' in cookies
        assert cookies['another'].value == 'cookie'
        # Check if the additional cookie was sent as well
        assert 'extra' in cookies
        assert cookies['extra'].value == 'cookie'

        webdriver.quit()

    return test_headers


def make_cookie_test(webdriver_class, version):
    def test_cookies(set_cookie_server):
        logger.info(f"Running 'make_cookie_test' for {webdriver_class}:{version}")

        webdriver = instantiate_webdriver(webdriver_class, version)
        # Make sure that the WebDriver itself doesn't receive the Set-Cookie
        # header, instead the requests request should receive it and set it
        # manually within the WebDriver instance.
        webdriver.request('GET', set_cookie_server, headers={'set-cookie': ''})
        # Open the URL so that we can actually get the cookies
        webdriver.get(set_cookie_server)

        cookie = webdriver.get_cookies()[0]
        assert cookie['name'] == 'some'
        assert cookie['value'] == 'cookie'
        # TODO: Improve this
        # Ensure that the Requests session cookies were cleared and only
        # cookies directly taken from the WebDriver instance are used
        assert not webdriver.requests_session.cookies

        webdriver.quit()

    return test_cookies


@pytest.fixture
def blocking_chrome():
    """Headless Chrome with its popup blocker on."""
    options = webdriver.ChromeOptions()
    options.add_argument('--headless=new')
    options.add_experimental_option('excludeSwitches', ['disable-popup-blocking'])
    driver = Chrome(options=options)
    yield driver
    driver.quit()


COOKIE_EXPIRES_EPOCH = int(time.time()) + 30 * 86400
COOKIE_EXPIRES = email.utils.formatdate(COOKIE_EXPIRES_EPOCH, usegmt=True)


@pytest.fixture
def recording_server():
    """Address and request-path list of a server whose /set-cookie path
    sets cookie some=cookie with Path=/sub and COOKIE_EXPIRES.
    """
    paths = []

    class RecordingRequestHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            paths.append(self.path)
            self.send_response(200)
            if self.path == '/set-cookie':
                self.send_header(
                    'set-cookie', f'some=cookie; Path=/sub; Expires={COOKIE_EXPIRES}')
            self.end_headers()
            self.wfile.write(b'<html></html>')

        def log_message(self, format, *args):
            pass

    return run_http_server(RecordingRequestHandler), paths


def test_chrome_request_with_popup_blocker(blocking_chrome, echo_header_server):
    """Verify request() sends the page's headers under Chrome's popup blocker.

    Mutation: script window.open() in place of new_window('tab'), or the
      capture server recording the /favicon.ico request.
    Oracle: requests' default User-Agent; Sec-Fetch-Dest 'document', which
      Chrome sends for a page and not an icon; the one original window.
    """
    original_window_handle = blocking_chrome.current_window_handle
    executor = concurrent.futures.ThreadPoolExecutor(max_workers=1)
    future = executor.submit(blocking_chrome.request, 'GET', echo_header_server)
    # Without this, the executor's exit waits on a hung request().
    executor.shutdown(wait=False)
    response = future.result(timeout=60)
    sent_headers = requests.structures.CaseInsensitiveDict(
        json.loads(response.headers['echo']))

    assert sent_headers['user-agent'] != requests.utils.default_user_agent()
    assert sent_headers['sec-fetch-dest'] == 'document'
    assert blocking_chrome.window_handles == [original_window_handle]
    assert blocking_chrome.current_window_handle == original_window_handle


def test_chrome_request_reuses_window_on_domain(blocking_chrome, recording_server):
    """Verify request() reuses a background window on the URL's domain.

    Mutation: the domain predicate never matching, so a new tab loads '/'.
    Oracle: the server's path log, which holds only the request's own path
      besides Chrome's late favicon fetch.
    """
    address, paths = recording_server
    blocking_chrome.get(address)
    blocking_chrome.switch_to.new_window('tab')
    blocking_chrome.get(address.replace('127.0.0.1', 'localhost'))
    paths.clear()

    blocking_chrome.request('GET', f'{address}/api')

    assert [path for path in paths if path != '/favicon.ico'] == ['/api']


def test_chrome_request_cookie_kwarg_overrides_browser(
    blocking_chrome, echo_header_server):
    """Verify a cookies= value beats a browser cookie of the same name.

    Mutation: browser cookies merged over the cookies= argument.
    Oracle: the cookie header the echo server received.
    """
    blocking_chrome.get(echo_header_server)
    blocking_chrome.add_cookie({'name': 'shared', 'value': 'browser'})

    response = blocking_chrome.request(
        'GET', echo_header_server, cookies={'shared': 'kwarg'})
    sent_headers = requests.structures.CaseInsensitiveDict(
        json.loads(response.headers['echo']))
    sent_cookies = http.cookies.SimpleCookie()
    sent_cookies.load(sent_headers['cookie'])

    assert sent_cookies['shared'].value == 'kwarg'


def test_chrome_request_copies_cookie_expiry_and_path(
    blocking_chrome, recording_server):
    """Verify a response cookie reaches the browser with its expiry and path.

    Mutation: the expiry or the path dropped from the copied cookie.
    Oracle: COOKIE_EXPIRES_EPOCH, 30 days out, inside Chrome's 400-day
      cookie cap, and the Path=/sub the server sent.
    """
    address, paths = recording_server

    blocking_chrome.request('GET', f'{address}/set-cookie')
    blocking_chrome.get(f'{address}/sub/page')
    cookie = blocking_chrome.get_cookie('some')

    assert cookie['expiry'] == COOKIE_EXPIRES_EPOCH
    assert cookie['path'] == '/sub'


def test_chrome_request_captures_headers_once(
    blocking_chrome, echo_header_server, monkeypatch):
    """Verify request() captures the browser's headers on the first call only.

    Mutation: the captured-headers flag never set, so each call reopens
      the capture tab.
    Oracle: a wrapper that records each call to the capture function.
    """
    capture_calls = []
    real_capture = request_module.get_webdriver_request_headers

    def recording_capture(webdriver):
        capture_calls.append(webdriver)
        return real_capture(webdriver)

    monkeypatch.setattr(
        request_module, 'get_webdriver_request_headers', recording_capture)

    blocking_chrome.request('GET', echo_header_server)
    blocking_chrome.request('GET', echo_header_server)

    assert len(capture_calls) == 1


def test_chrome_request_failure_restores_window(blocking_chrome):
    """Verify a failed request closes the tab request() opened.

    Mutation: no try/finally around the request and cookie copy.
    Oracle: the one original window, current, after requests raises for
      port 9, where nothing listens.
    """
    original_window_handle = blocking_chrome.current_window_handle

    with pytest.raises(requests.ConnectionError):
        blocking_chrome.request('GET', 'http://localhost:9/')

    assert blocking_chrome.window_handles == [original_window_handle]
    assert blocking_chrome.current_window_handle == original_window_handle


def test_header_capture_timeout_raises(monkeypatch):
    """Verify header capture raises when no request reaches its server, even
    after a stray request to an earlier capture server.

    Mutation: the wait() result ignored, or the capture signal not reset
      per capture, so the stray request's headers return instead.
    Oracle: a driver stub whose get() never requests the page.
    """
    monkeypatch.setattr(request_module, 'HEADERS_TIMEOUT_SECONDS', 0.1)
    requests.get(run_http_server(request_module._HTTPRequestHandler))
    silent_driver = types.SimpleNamespace(
        current_window_handle='original',
        switch_to=types.SimpleNamespace(
            new_window=lambda kind: None, window=lambda handle: None),
        get=lambda url: None,
        close=lambda: None)

    with pytest.raises(request_module.SeleniumRequestsException):
        request_module.get_webdriver_request_headers(silent_driver)


def test_header_capture_failure_restores_window():
    """Verify a failed header-capture load closes its tab and switches back.

    Mutation: no try/finally around the capture tab's get().
    Oracle: a driver stub whose get() raises and which records its calls.
    """
    calls = []

    def failing_get(url):
        raise TimeoutException('page load')

    failing_driver = types.SimpleNamespace(
        current_window_handle='original',
        switch_to=types.SimpleNamespace(
            new_window=lambda kind: calls.append('new_window'),
            window=lambda handle: calls.append(('window', handle))),
        get=failing_get,
        close=lambda: calls.append('close'))

    with pytest.raises(TimeoutException):
        request_module.get_webdriver_request_headers(failing_driver)

    assert calls == ['new_window', 'close', ('window', 'original')]


def test_capture_server_listens_on_loopback_only():
    """Verify the capture server refuses a connection to another address.

    Mutation: binding '' (all interfaces) in place of '127.0.0.1'.
    Oracle: 127.0.0.2, a Linux loopback address the server must refuse.
    """
    address = run_http_server(request_module._HTTPRequestHandler)

    with pytest.raises(requests.ConnectionError):
        requests.get(address.replace('127.0.0.1', '127.0.0.2'), timeout=5)


def test_capture_server_skips_a_held_port(monkeypatch):
    """Verify run_http_server retries past a port another socket listens on.

    Mutation: SO_REUSEADDR left on, which on Windows binds the held port.
    Oracle: a listening SO_REUSEADDR socket, as http.server sets, on the
      first port free_port() offers. Windows shares a port only when both
      sockets set it, and Linux refuses either way, so only Windows catches
      the mutation.
    """
    with socket.socket() as holder:
        holder.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        holder.bind(('127.0.0.1', 0))
        holder.listen()
        held_port = holder.getsockname()[1]
        offered_ports = iter([held_port, free_port()])
        monkeypatch.setattr(request_module, 'free_port', lambda: next(offered_ports))
        address = run_http_server(request_module._HTTPRequestHandler)

    assert not address.endswith(f':{held_port}')


for webdriver_class, versions in WEBDRIVER_CLASSES:
    for version in versions:
        name = webdriver_class.__name__.lower()
        globals()[f'test_{name}_{version}_window_handling'] = make_window_handling_test(webdriver_class, version)
        globals()[f'test_{name}_{version}_set_cookie'] = make_cookie_test(webdriver_class, version)
        globals()[f'test_{name}_{version}_headers'] = make_headers_test(webdriver_class, version)
