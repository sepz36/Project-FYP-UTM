"""
Pengekstrakan 30 ciri URL untuk model phishing.

Ciri-ciri dan pengekodan nilainya mengikut dataset Kaggle "Phishing Website Detector"
(phishing.csv, asal daripada UCI Phishing Websites - Mohammad, Thabtah & McCluskey):
     1 = ciri legit,   0 = mencurigakan,   -1 = ciri phishing
(kecuali WebsiteForwarding yang dalam dataset hanya ada nilai 0 dan 1).

Susunan 30 ciri MESTI sama dengan susunan lajur dalam phishing.csv kerana model
(pickle/model.pkl) dilatih mengikut susunan tersebut.

Nota servis luaran:
- Alexa (WebsiteTraffic) dan checkpagerank.net (PageRank) sudah tidak beroperasi.
  Diganti dengan Tranco (https://tranco-list.eu), senarai ranking laman web yang
  digunakan secara meluas dalam penyelidikan sebagai pengganti Alexa.
- WHOIS (port 43) sering disekat oleh rangkaian, jadi RDAP (WHOIS melalui HTTPS,
  https://rdap.org) digunakan sebagai sandaran.
"""

import ipaddress
import logging
import re
import socket
import ssl
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import date, datetime, timezone
from urllib.parse import urlparse, urljoin

import requests
import tldextract
import whois
from bs4 import BeautifulSoup
from dateutil.parser import parse as date_parse

# Guna senarai public suffix yang dibundel bersama tldextract (tiada muat turun semasa runtime).
# include_psl_private_domains: subdomain pengguna di platform hosting (cth. abc.github.io,
# x.vercel.app) dinilai sebagai domain tersendiri, bukan mewarisi reputasi github.io/vercel.app.
_tld = tldextract.TLDExtract(suffix_list_urls=(), include_psl_private_domains=True)

# Platform hosting percuma yang tiada dalam senarai PSL private - layan dengan cara yang sama
FREE_HOSTS = {'weebly.com', 'weeblysite.com', 'godaddysites.com', '000webhostapp.com',
              'jimdosite.com', 'mystrikingly.com', 'yolasite.com', 'site123.me', 'webnode.page'}

# python-whois mencetak ralat socket ke konsol setiap kali WHOIS disekat; senyapkan
for _name in ('whois', 'whois.whois'):
    logging.getLogger(_name).setLevel(logging.CRITICAL)

# Executor berasingan untuk WHOIS supaya carian yang tergantung tidak melambatkan imbasan
_whois_pool = ThreadPoolExecutor(max_workers=4)

HTTP_TIMEOUT = 10        # saat - had masa muat turun halaman
LOOKUP_TIMEOUT = 8       # saat - had masa WHOIS / RDAP / Tranco
HEADERS = {'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 '
                         '(KHTML, like Gecko) Chrome/120.0 Safari/537.36'}

SHORTENERS = {
    'bit.ly', 'goo.gl', 'shorte.st', 'go2l.ink', 'x.co', 'ow.ly', 't.co', 'tinyurl.com', 'tr.im',
    'is.gd', 'cli.gs', 'yfrog.com', 'migre.me', 'ff.im', 'tiny.cc', 'url4.eu', 'twit.ac', 'su.pr',
    'twurl.nl', 'snipurl.com', 'short.to', 'budurl.com', 'ping.fm', 'post.ly', 'just.as', 'bkite.com',
    'snipr.com', 'fic.kr', 'loopt.us', 'doiop.com', 'short.ie', 'kl.am', 'wp.me', 'rubyurl.com',
    'om.ly', 'to.ly', 'bit.do', 'lnkd.in', 'db.tt', 'qr.ae', 'adf.ly', 'bitly.com', 'cur.lv',
    'ity.im', 'q.gs', 'po.st', 'bc.vc', 'twitthis.com', 'u.to', 'j.mp', 'buzurl.com', 'cutt.us',
    'u.bb', 'yourls.org', 'prettylinkpro.com', 'scrnch.me', 'filoops.info', 'vzturl.com', 'qr.net',
    '1url.com', 'tweez.me', 'v.gd', 'link.zip.net', 'rb.gy', 'cutt.ly', 'shorturl.at', 's.id',
}

SUSPICIOUS_HOSTS = re.compile(
    r'at\.ua|usa\.cc|baltazarpresentes\.com\.br|pe\.hu|esy\.es|hol\.es|sweddy\.com|myjino\.ru|96\.lt|ow\.ly')

SUSPICIOUS_IPS = {
    '146.112.61.108', '213.174.157.151', '121.50.168.88', '192.185.217.116', '78.46.211.158',
    '181.174.165.13', '46.242.145.103', '121.50.168.40', '83.125.22.219', '46.242.145.98',
    '107.151.148.44', '107.151.148.107', '64.70.19.203', '199.184.144.27', '107.151.148.108',
    '107.151.148.109', '119.28.52.61', '54.83.43.69', '52.69.166.231', '216.58.192.225',
    '118.184.25.86', '67.208.74.71', '23.253.126.58', '104.239.157.210', '175.126.123.219',
    '141.8.224.221', '10.10.10.10', '43.229.108.32', '103.232.215.140', '69.172.201.153',
    '216.218.185.162', '54.225.104.146', '103.243.24.98', '199.59.243.120', '31.170.160.61',
    '213.19.128.77', '62.113.226.131', '208.100.26.234', '195.16.127.102', '195.16.127.157',
    '34.196.13.28', '103.224.212.222', '172.217.4.225', '54.72.9.51', '192.64.147.141',
    '198.200.56.183', '23.253.164.103', '52.48.191.26', '52.214.197.72', '87.98.255.18',
    '209.99.17.27', '216.38.62.18', '104.130.124.96', '47.89.58.141', '54.86.225.156',
    '54.82.156.19', '37.157.192.102', '204.11.56.48', '110.34.231.42',
}


# ----------------------------------------------------------------------
# SSRF guard: pengimbas berjalan di pelayan, jadi ia TIDAK boleh digunakan untuk
# mencapai alamat dalaman (localhost, rangkaian peribadi, metadata awan 169.254.x.x).
# ----------------------------------------------------------------------
MAX_REDIRECTS = 5
MAX_HTML_BYTES = 2 * 1024 * 1024     # 2 MB - elak kehabisan memori (OOM) oleh halaman besar
REDIRECT_CODES = {301, 302, 303, 307, 308}
RESTRICTED_SUFFIXES = ('.localhost', '.local', '.internal', '.localdomain', '.home.arpa', '.lan', '.intranet')


def is_public_ip(ip):
    """True jika alamat IP boleh dicapai secara awam (bukan peribadi/loopback/link-local/dsb.)."""
    try:
        addr = ipaddress.ip_address(str(ip).split('%', 1)[0])
    except ValueError:
        return False
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped:
        addr = addr.ipv4_mapped
    return addr.is_global and not addr.is_multicast


def is_restricted_hostname(host):
    """True jika nama hos jelas menghala ke rangkaian dalaman: localhost, .local/.internal,
    literal IP bukan awam, atau IP dalam bentuk hex/perpuluhan/oktal (cth. 0x7f000001, 2130706433)."""
    host = (host or '').strip().strip('[]').rstrip('.').lower()
    if not host:
        return True
    if host == 'localhost' or host.endswith(RESTRICTED_SUFFIXES):
        return True
    # WAJIB sahkan ia literal IP dahulu - nama domain biasa (cth. google.com) bukan IP
    try:
        ipaddress.ip_address(host.split('%', 1)[0])
    except ValueError:
        pass
    else:
        return not is_public_ip(host)
    # Bentuk IP kabur yang diterima oleh inet_aton: nombor perpuluhan, hex atau oktal
    if re.fullmatch(r'(0x[0-9a-f]+|[0-9]+)(\.(0x[0-9a-f]+|[0-9]+)){0,3}', host):
        return True
    return False


def is_safe_fetch_url(url, allow_unresolved=False):
    """True jika URL http/https menghala HANYA ke alamat IP awam.
    Semua alamat daripada getaddrinfo() diperiksa (elak hos yang ada rekod awam + peribadi).
    allow_unresolved=True: hos yang tidak dapat di-resolve tidak dianggap berbahaya
    (ia memang tidak boleh dicapai); digunakan oleh pengimbas supaya laman mati
    dilaporkan sebagai 'Unverified', bukan 'rangkaian dalaman'."""
    try:
        parsed = urlparse(url)
    except ValueError:
        return False
    if parsed.scheme not in ('http', 'https') or not parsed.hostname:
        return False
    host = parsed.hostname
    if is_restricted_hostname(host):
        return False
    try:
        port = parsed.port or (443 if parsed.scheme == 'https' else 80)
        infos = socket.getaddrinfo(host, port, proto=socket.IPPROTO_TCP)
    except (socket.gaierror, UnicodeError, ValueError, OSError):
        return allow_unresolved
    if not infos:
        return allow_unresolved
    return all(is_public_ip(info[4][0]) for info in infos)


def host_exists(url):
    """True jika nama hos URL wujud dalam DNS (boleh di-resolve).
    False bermakna domain itu tidak wujud (atau DNS gagal buat sementara) - bukan phishing."""
    try:
        host = urlparse(url).hostname
    except ValueError:
        return False
    if not host:
        return False
    try:
        return bool(socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP))
    except (socket.gaierror, UnicodeError, ValueError, OSError):
        return False


def _safe_get(url, verify=True, timeout=None):
    """requests.get yang selamat:
    - redirect diikuti secara manual (maks MAX_REDIRECTS) dan SETIAP lompatan disemak SSRF
    - kandungan distrim dan dihadkan kepada MAX_HTML_BYTES
    Pulangkan objek Response (dengan .history) atau None jika disekat."""
    history = []
    current = url
    for _ in range(MAX_REDIRECTS + 1):
        if not is_safe_fetch_url(current):
            return None
        r = requests.get(current, headers=HEADERS, timeout=timeout or HTTP_TIMEOUT, verify=verify,
                         allow_redirects=False, stream=True)
        location = r.headers.get('Location')
        if r.status_code in REDIRECT_CODES and location:
            r.close()
            history.append(r)
            current = urljoin(current, location)
            continue
        body = bytearray()
        try:
            for chunk in r.iter_content(chunk_size=65536):
                body.extend(chunk)
                if len(body) >= MAX_HTML_BYTES:
                    del body[MAX_HTML_BYTES:]
                    break
        finally:
            r.close()
        r._content = bytes(body)
        r._content_consumed = True
        r.history = history
        return r
    return None    # terlalu banyak redirect


# ----------------------------------------------------------------------
# Cache TTL (thread-safe) untuk carian luaran yang perlahan: Tranco & tarikh pendaftaran domain
# ----------------------------------------------------------------------
CACHE_TTL = 24 * 60 * 60     # 24 jam
CACHE_MAX_ENTRIES = 2000


class _TTLCache:
    def __init__(self, ttl=CACHE_TTL, max_entries=CACHE_MAX_ENTRIES):
        self.ttl = ttl
        self.max_entries = max_entries
        self._data = {}
        self._lock = threading.Lock()

    def get(self, key):
        with self._lock:
            item = self._data.get(key)
            if item is None:
                return None
            expires, value = item
            if expires < time.monotonic():
                del self._data[key]
                return None
            return value

    def set(self, key, value):
        with self._lock:
            if len(self._data) >= self.max_entries:
                now = time.monotonic()
                for k in [k for k, (exp, _) in self._data.items() if exp < now]:
                    del self._data[k]
                while len(self._data) >= self.max_entries:
                    self._data.pop(next(iter(self._data)))
            self._data[key] = (time.monotonic() + self.ttl, value)

    def clear(self):
        with self._lock:
            self._data.clear()


_tranco_cache = _TTLCache()
_reg_cache = _TTLCache()


def _first(value):
    """WHOIS kadang-kadang pulangkan senarai tarikh; ambil yang pertama."""
    if isinstance(value, (list, tuple)):
        return value[0] if value else None
    return value


def _naive(dt):
    if dt is not None and dt.tzinfo is not None:
        return dt.astimezone(timezone.utc).replace(tzinfo=None)
    return dt


def _months_between(start, end):
    return (end.year - start.year) * 12 + (end.month - start.month)


class FeatureExtraction:

    def __init__(self, url):
        self.features = []
        self.url = url
        self.urlparse = urlparse(url)
        self.hostname = (self.urlparse.hostname or '').lower()
        self.domain = self.urlparse.netloc.lower()   # termasuk port jika ada
        ext = _tld(self.hostname)
        self.registered_domain = ext.top_domain_under_public_suffix or self.hostname
        self.on_free_host = False
        if self.registered_domain in FREE_HOSTS and ext.subdomain and ext.subdomain != 'www':
            self.registered_domain = ext.subdomain.split('.')[-1] + '.' + self.registered_domain
            self.on_free_host = True
        self.subdomain = ext.subdomain
        self.suffix = ext.suffix

        self.response = None
        self.page_ok = False      # True jika HTML halaman berjaya dimuat turun
        self.tls_status = None    # 'valid' / 'invalid' / None (tiada HTTPS) - semakan terus jika halaman gagal
        self.html = ''
        self.soup = BeautifulSoup('', 'html.parser')
        self.ssl_invalid = False
        self.ip_address = None
        self.creation_date = None
        self.expiration_date = None
        self.whois_domain = None
        self.whois_available = False
        self.tranco_rank = None
        self.tranco_available = False

        # Jalankan semua carian rangkaian serentak supaya imbasan lebih pantas
        with ThreadPoolExecutor(max_workers=4) as pool:
            jobs = [pool.submit(self._fetch_page), pool.submit(self._resolve_dns),
                    pool.submit(self._lookup_registration), pool.submit(self._lookup_tranco)]
            for job in jobs:
                try:
                    job.result()
                except Exception:
                    pass

        self.features = [
            self.UsingIp(),             # 1
            self.longUrl(),             # 2
            self.shortUrl(),            # 3
            self.symbol(),              # 4
            self.redirecting(),         # 5
            self.prefixSuffix(),        # 6
            self.SubDomains(),          # 7
            self.Hppts(),               # 8
            self.DomainRegLen(),        # 9
            self.Favicon(),             # 10
            self.NonStdPort(),          # 11
            self.HTTPSDomainURL(),      # 12
            self.RequestURL(),          # 13
            self.AnchorURL(),           # 14
            self.LinksInScriptTags(),   # 15
            self.ServerFormHandler(),   # 16
            self.InfoEmail(),           # 17
            self.AbnormalURL(),         # 18
            self.WebsiteForwarding(),   # 19
            self.StatusBarCust(),       # 20
            self.DisableRightClick(),   # 21
            self.UsingPopupWindow(),    # 22
            self.IframeRedirection(),   # 23
            self.AgeofDomain(),         # 24
            self.DNSRecording(),        # 25
            self.WebsiteTraffic(),      # 26
            self.PageRank(),            # 27
            self.GoogleIndex(),         # 28
            self.LinksPointingToPage(), # 29
            self.StatsReport(),         # 30
        ]

    # ------------------------------------------------------------------
    # Carian rangkaian
    # ------------------------------------------------------------------
    def _fetch_page(self):
        """Muat turun halaman. Jika sijil SSL tidak sah, cuba lagi tanpa verifikasi
        (supaya HTML masih boleh dianalisis) dan tandakan ssl_invalid.
        Jika 'https://' gagal sepenuhnya (cth. laman hanya ada HTTP, atau timeout),
        cuba sekali lagi dengan 'http://' supaya laman tanpa HTTPS masih dapat dianalisis
        dan tidak terus dianggap phishing hanya kerana halaman tidak dapat dimuat."""
        try:
            self.response = _safe_get(self.url)
        except requests.exceptions.SSLError:
            self.ssl_invalid = True
            try:
                requests.packages.urllib3.disable_warnings()
                self.response = _safe_get(self.url, verify=False)
            except Exception:
                self.response = None
        except Exception:
            self.response = None

        if self.response is None and self.urlparse.scheme == 'https':
            try:
                self.response = _safe_get('http://' + self.url[len('https://'):])
            except Exception:
                self.response = None

        if self.response is not None:
            self.page_ok = True
            self.html = self.response.text or ''
            self.soup = BeautifulSoup(self.html, 'html.parser')
        else:
            # Banyak laman besar (cth. bank) menyekat permintaan automatik. Semak sijil HTTPS
            # secara terus supaya laman sah tidak dianggap 'tiada HTTPS'.
            self._check_tls()

    def _check_tls(self):
        if not self.hostname or not is_safe_fetch_url(f'https://{self.hostname}'):
            return
        try:
            ctx = ssl.create_default_context()
            with socket.create_connection((self.hostname, 443), timeout=LOOKUP_TIMEOUT) as sock:
                with ctx.wrap_socket(sock, server_hostname=self.hostname):
                    self.tls_status = 'valid'
        except ssl.SSLError:
            self.tls_status = 'invalid'
        except Exception:
            self.tls_status = None

    def _resolve_dns(self):
        if self.hostname:
            self.ip_address = socket.gethostbyname(self.hostname)

    def _lookup_registration(self):
        """Dapatkan tarikh daftar/tamat domain: cuba WHOIS dahulu, kemudian RDAP."""
        if not self.registered_domain or self._host_is_ip():
            return
        cached = _reg_cache.get(self.registered_domain)
        if cached is not None:
            self.creation_date, self.expiration_date, self.whois_domain = cached
            self.whois_available = self.creation_date is not None or self.whois_domain is not None
            return
        try:
            w = _whois_pool.submit(whois.whois, self.registered_domain).result(timeout=LOOKUP_TIMEOUT)
            self.creation_date = _naive(_first(w.creation_date))
            self.expiration_date = _naive(_first(w.expiration_date))
            self.whois_domain = (_first(w.domain_name) or '').lower() or None
        except Exception:
            pass

        if self.creation_date is None:
            try:
                r = requests.get(f'https://rdap.org/domain/{self.registered_domain}',
                                 headers=HEADERS, timeout=LOOKUP_TIMEOUT)
                if r.status_code == 200:
                    data = r.json()
                    for ev in data.get('events', []):
                        action = ev.get('eventAction', '')
                        if action == 'registration':
                            self.creation_date = _naive(date_parse(ev['eventDate']))
                        elif action == 'expiration':
                            self.expiration_date = _naive(date_parse(ev['eventDate']))
                    self.whois_domain = (data.get('ldhName') or '').lower() or None
            except Exception:
                pass

        self.whois_available = self.creation_date is not None or self.whois_domain is not None
        if self.whois_available:
            _reg_cache.set(self.registered_domain,
                           (self.creation_date, self.expiration_date, self.whois_domain))

    def _lookup_tranco(self):
        """Ranking trafik laman (Tranco, pengganti Alexa). Rank None = tiada dalam top 1 juta."""
        if not self.registered_domain or self._host_is_ip():
            return
        cached = _tranco_cache.get(self.registered_domain)
        if cached is not None:
            self.tranco_rank = cached[0]
            self.tranco_available = True
            return
        api = f'https://tranco-list.eu/api/ranks/domain/{self.registered_domain}'
        r = requests.get(api, headers=HEADERS, timeout=LOOKUP_TIMEOUT)
        if r.status_code == 429:          # had API: 1 permintaan sesaat
            time.sleep(1.2)
            r = requests.get(api, headers=HEADERS, timeout=LOOKUP_TIMEOUT)
        if r.status_code == 200:
            ranks = r.json().get('ranks') or []
            self.tranco_rank = ranks[0]['rank'] if ranks else None
            self.tranco_available = True
            _tranco_cache.set(self.registered_domain, (self.tranco_rank,))

    # ------------------------------------------------------------------
    # Fungsi bantuan
    # ------------------------------------------------------------------
    def _host_is_ip(self):
        try:
            ipaddress.ip_address(self.hostname)
            return True
        except ValueError:
            # IP dalam bentuk heksadesimal, cth. 0x7f.0x0.0x0.0x1
            return bool(re.fullmatch(r'(0x[0-9a-f]+\.?){1,4}', self.hostname))

    def _is_external(self, link):
        """True jika pautan menghala ke domain berdaftar lain. Pautan relatif dianggap dalaman."""
        if not link:
            return False
        absolute = urljoin(self.response.url if self.response is not None else self.url, link.strip())
        host = (urlparse(absolute).hostname or '').lower()
        if not host:
            return False
        return not (host == self.registered_domain or host.endswith('.' + self.registered_domain))

    def is_reachable(self):
        """True jika laman dapat dihubungi (HTML dimuat turun, atau pelayan HTTPS hidup).
        Jika False, kebanyakan ciri menjadi -1 hanya kerana TIADA DATA (timeout, rangkaian
        lambat, domain mati) - bukan bukti phishing. Keputusan model dalam keadaan ini
        tidak boleh dipercayai."""
        return self.page_ok or self.tls_status == 'valid'

    def _content_blocked(self):
        """Halaman gagal dimuat turun TETAPI pelayan hidup dengan sijil HTTPS sah - biasanya
        laman besar yang menyekat bot (cth. bank). Ciri kandungan diberi nilai neutral.
        Jika laman mati / tiada HTTPS, ciri kandungan kekal -1 (seperti pengekodan asal)."""
        return not self.page_ok and self.tls_status == 'valid'

    @staticmethod
    def _ratio_class(count, total, low, high, empty=1):
        if total == 0:
            return empty
        pct = count / total * 100
        if pct < low:
            return 1
        if pct < high:
            return 0
        return -1

    # ------------------------------------------------------------------
    # 30 ciri (susunan sama dengan phishing.csv)
    # ------------------------------------------------------------------

    # 1. UsingIP - hostname ialah alamat IP
    def UsingIp(self):
        return -1 if self._host_is_ip() else 1

    # 2. LongURL - panjang URL
    def longUrl(self):
        n = len(self.url)
        if n < 54:
            return 1
        if n <= 75:
            return 0
        return -1

    # 3. ShortURL - guna servis pemendek URL (padanan pada hostname, bukan teks URL,
    #    supaya 'microsoft.com' tidak tersalah padan dengan 't.co')
    def shortUrl(self):
        host = self.hostname[4:] if self.hostname.startswith('www.') else self.hostname
        return -1 if host in SHORTENERS or self.registered_domain in SHORTENERS else 1

    # 4. Symbol@ - simbol '@' dalam URL
    def symbol(self):
        return -1 if '@' in self.url else 1

    # 5. Redirecting// - '//' muncul selepas skema
    def redirecting(self):
        return -1 if self.url.rfind('//') > 7 else 1

    # 6. PrefixSuffix- - tanda '-' dalam nama domain
    def prefixSuffix(self):
        return -1 if '-' in self.hostname else 1

    # 7. SubDomains - bilangan titik dalam hostname (selepas buang 'www.' dan ccTLD)
    def SubDomains(self):
        host = self.hostname[4:] if self.hostname.startswith('www.') else self.hostname
        last = self.suffix.split('.')[-1] if self.suffix else ''
        if len(last) == 2 and host.endswith('.' + last):   # ccTLD, cth. .my
            host = host[: -(len(last) + 1)]
        dots = host.count('.')
        if dots <= 1:
            return 1
        if dots == 2:
            return 0
        return -1

    # 8. HTTPS - guna HTTPS dengan sijil sah
    def Hppts(self):
        if self.response is None:
            # Halaman disekat/gagal: guna keputusan semakan TLS terus
            return {'valid': 1, 'invalid': 0}.get(self.tls_status, -1)
        if urlparse(self.response.url).scheme != 'https':
            return -1
        return 0 if self.ssl_invalid else 1

    # 9. DomainRegLen - tempoh pendaftaran domain > 1 tahun
    def DomainRegLen(self):
        if self.creation_date is None or self.expiration_date is None:
            return -1
        return 1 if _months_between(self.creation_date, self.expiration_date) > 12 else -1

    # 10. Favicon - favicon dimuat dari domain luar
    def Favicon(self):
        for link in self.soup.find_all('link', href=True):
            rel = ' '.join(link.get('rel') or []).lower()
            if 'icon' in rel:
                return -1 if self._is_external(link['href']) else 1
        return 1

    # 11. NonStdPort - port bukan standard
    def NonStdPort(self):
        try:
            port = self.urlparse.port
        except ValueError:
            return -1
        return 1 if port in (None, 80, 443) else -1

    # 12. HTTPSDomainURL - perkataan 'https' dalam nama domain
    def HTTPSDomainURL(self):
        return -1 if 'https' in self.hostname else 1

    # 13. RequestURL - % objek (img/audio/embed/iframe) dari domain luar
    #     (dataset hanya ada nilai 1 dan -1)
    def RequestURL(self):
        if not self.page_ok:
            return 1 if self._content_blocked() else -1
        srcs = [t.get('src') for t in self.soup.find_all(['img', 'audio', 'embed', 'iframe'], src=True)]
        if not srcs:
            return 1
        external = sum(1 for s in srcs if self._is_external(s))
        return 1 if external / len(srcs) * 100 < 22 else -1

    # 14. AnchorURL - % pautan <a> yang kosong/'#'/javascript/mailto atau ke domain luar
    def AnchorURL(self):
        if not self.page_ok:
            return 0 if self._content_blocked() else -1
        anchors = [a['href'].strip() for a in self.soup.find_all('a', href=True)]
        unsafe = 0
        for href in anchors:
            low = href.lower()
            if (low in ('', '#', '#content', '#skip') or low.startswith('javascript')
                    or low.startswith('mailto') or self._is_external(href)):
                unsafe += 1
        return self._ratio_class(unsafe, len(anchors), 31, 67, empty=0)

    # 15. LinksInScriptTags - % pautan <link>/<script> dari domain luar
    def LinksInScriptTags(self):
        if not self.page_ok:
            return 0 if self._content_blocked() else -1
        links = [t['href'] for t in self.soup.find_all('link', href=True)]
        links += [t['src'] for t in self.soup.find_all('script', src=True)]
        external = sum(1 for l in links if self._is_external(l))
        return self._ratio_class(external, len(links), 17, 81, empty=0)

    # 16. ServerFormHandler - destinasi borang kosong / about:blank / domain luar
    def ServerFormHandler(self):
        if not self.page_ok:
            return 0 if self._content_blocked() else -1
        forms = self.soup.find_all('form')
        if not forms:
            return 1
        result = 1
        for form in forms:
            action = (form.get('action') or '').strip().lower()
            if action in ('', 'about:blank'):
                return -1
            if self._is_external(action):
                result = 0
        return result

    # 17. InfoEmail - halaman hantar maklumat ke email (mailto: / mail())
    def InfoEmail(self):
        if not self.page_ok:
            return 1 if self._content_blocked() else -1
        return -1 if re.search(r'mailto:|\bmail\s*\(', self.html, re.I) else 1

    # 18. AbnormalURL - identiti dalam rekod WHOIS tidak sepadan dengan hostname URL
    def AbnormalURL(self):
        if not self.whois_domain:
            return 1 if self.ip_address else -1
        return 1 if self.whois_domain.rstrip('.') == self.registered_domain else -1

    # 19. WebsiteForwarding - bilangan redirect (dataset: 0 = <=1 redirect, 1 = lebih)
    def WebsiteForwarding(self):
        if self.response is None:
            return 0
        return 0 if len(self.response.history) <= 1 else 1

    # 20. StatusBarCust - onmouseover mengubah status bar
    def StatusBarCust(self):
        if re.search(r'onmouseover\s*=\s*["\'][^"\']*window\.status', self.html, re.I):
            return -1
        return 1

    # 21. DisableRightClick - klik kanan dimatikan
    def DisableRightClick(self):
        if re.search(r'event\.button\s*===?\s*2|oncontextmenu\s*=\s*["\']?\s*return\s+false', self.html, re.I):
            return -1
        return 1

    # 22. UsingPopupWindow - pop-up yang meminta input pengguna
    def UsingPopupWindow(self):
        return -1 if re.search(r'\bprompt\s*\(', self.html) else 1

    # 23. IframeRedirection - iframe tersembunyi (tanpa sempadan / saiz 0 / display:none)
    def IframeRedirection(self):
        for iframe in self.soup.find_all('iframe'):
            style = (iframe.get('style') or '').replace(' ', '').lower()
            if (str(iframe.get('width')) == '0' or str(iframe.get('height')) == '0'
                    or 'display:none' in style or 'visibility:hidden' in style):
                return -1
        return 1

    # 24. AgeofDomain - umur domain >= 6 bulan
    def AgeofDomain(self):
        if self.creation_date is None:
            return -1
        return 1 if _months_between(self.creation_date, datetime.now()) >= 6 else -1

    # 25. DNSRecording - domain ada rekod DNS
    def DNSRecording(self):
        return 1 if self.ip_address else -1

    # 26. WebsiteTraffic - ranking trafik (Tranco): <100k legit, ada rank mencurigakan, tiada rank phishing
    def WebsiteTraffic(self):
        if not self.tranco_available:
            return 0          # servis tidak dapat dihubungi: neutral
        if self.tranco_rank is None:
            return -1
        return 1 if self.tranco_rank < 100000 else 0

    # 27. PageRank - checkpagerank.net sudah tiada; guna ranking Tranco sebagai anggaran populariti
    def PageRank(self):
        return 1 if (self.tranco_rank is not None and self.tranco_rank < 100000) else -1

    # 28. GoogleIndex - carian Google automatik disekat oleh Google; anggap diindeks jika
    #     domain ada dalam senarai Tranco top 1 juta atau halaman berjaya dimuat turun
    def GoogleIndex(self):
        if self.tranco_rank is not None:
            return 1
        return 1 if self.response is not None and self.response.ok else -1

    # 29. LinksPointingToPage - bilangan backlink; data backlink tidak tersedia secara percuma,
    #     jadi guna ranking Tranco sebagai anggaran (laman popular mempunyai banyak backlink)
    def LinksPointingToPage(self):
        if self.tranco_rank is not None:
            return 1
        return 0

    # 30. StatsReport - host/IP dalam senarai laporan phishing (PhishTank/StopBadware)
    def StatsReport(self):
        if SUSPICIOUS_HOSTS.search(self.hostname):
            return -1
        if self.ip_address in SUSPICIOUS_IPS:
            return -1
        return 1

    def getFeaturesList(self):
        return self.features
