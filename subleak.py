import requests
import dns.resolver
import dns.exception
import dns.reversename
import dns.query
import dns.zone
import dns.tsigkeyring
from bs4 import BeautifulSoup
from concurrent.futures import ThreadPoolExecutor, as_completed
from colorama import Fore, Style, init
import sys
import time
import json
import csv
import socket
import ssl
import urllib3
import re
import hashlib
from datetime import datetime
from collections import Counter

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
init(autoreset=True)

HEADERS = {
    'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36'
}

# ---------- Takeover fingerprint database ----------
CLOUD_SERVICES = {
    'herokuapp.com':        'Heroku',
    'github.io':            'GitHub Pages',
    'amazonaws.com':        'AWS',
    'azurewebsites.net':    'Azure',
    'cloudapp.azure.com':   'Azure',
    'shopify.com':          'Shopify',
    'cloudfront.net':       'CloudFront',
    'fastly.net':           'Fastly',
    'pantheonsite.io':      'Pantheon',
    'zendesk.com':          'Zendesk',
    'ghost.io':             'Ghost',
    'netlify.app':          'Netlify',
    'vercel.app':           'Vercel',
    'surge.sh':             'Surge',
    'bitbucket.io':         'Bitbucket',
    'readthedocs.io':       'ReadTheDocs',
    'wordpress.com':        'WordPress',
    'tumblr.com':           'Tumblr',
    's3.amazonaws.com':     'AWS S3',
    'storage.googleapis.com': 'Google Cloud Storage',
    'trafficmanager.net':   'Azure Traffic Manager',
    'cloudflare.net':       'Cloudflare',
    'pages.dev':            'Cloudflare Pages',
    'workers.dev':          'Cloudflare Workers',
    'fly.dev':              'Fly.io',
    'onrender.com':         'Render',
    'railway.app':          'Railway',
    'glitch.me':            'Glitch',
    'now.sh':               'Vercel (legacy)',
    'azureedge.net':        'Azure CDN',
    'digitaloceanspaces.com': 'DigitalOcean Spaces',
    'backblazeb2.com':      'Backblaze B2',
    'firebaseapp.com':      'Firebase',
    'web.app':              'Firebase Hosting',
    'appspot.com':          'Google App Engine',
    'cloudfunctions.net':   'Google Cloud Functions',
    'cloudrun.app':         'Google Cloud Run',
}

TAKEOVER_BODY_SIGNS = [
    "NoSuchBucket", "The specified bucket does not exist",
    "Repository not found", "There isn't a GitHub Pages site here",
    "No such app", "Heroku | No such app",
    "project not found", "This site is not configured",
    "Domain is not configured", "Fastly error: unknown domain",
    "The specified host is unknown", "unknown domain",
    "Welcome to nginx!", "Not Found",
    "404 Not Found", "Page not found",
    "This domain is not configured", "Unconfigured",
    "No configuration found", "site not found",
]

TECH_SIGNS = {
    'WordPress':     [r'wp-content', r'wp-includes', r'/wp-json/'],
    'Drupal':        [r'Drupal', r'sites/default/files'],
    'Joomla':        [r'/media/system/js/', r'Joomla!'],
    'React':         [r'react', r'__REACT_DEVTOOLS'],
    'Angular':       [r'ng-version', r'ng-app'],
    'Vue.js':        [r'__vue__', r'vue\.js'],
    'jQuery':        [r'jquery'],
    'Bootstrap':     [r'bootstrap'],
    'Cloudflare':    [r'cloudflare'],
    'Nginx':         [r'nginx'],
    'Apache':        [r'apache'],
    'IIS':           [r'Microsoft-IIS'],
    'PHP':           [r'PHP/', r'PHPSESSID'],
    'Next.js':       [r'__NEXT_DATA__', r'/_next/'],
    'Node.js':       [r'Express', r'X-Powered-By: Express'],
    'Django':        [r'csrfmiddlewaretoken'],
    'Flask':         [r'Werkzeug'],
    'Laravel':       [r'laravel_session'],
    'Ruby on Rails': [r'csrf-token', r'X-Runtime'],
    'Spring':        [r'Whitelabel Error Page', r'Spring'],
    'ASP.NET':       [r'__VIEWSTATE', r'ASP.NET'],
    'GraphQL':       [r'graphql'],
    'Swagger':       [r'swagger', r'openapi'],
    'GitLab':        [r'gitlab'],
    'Jenkins':       [r'jenkins'],
    'Grafana':       [r'grafana'],
    'Kibana':        [r'kibana'],
}

SECURITY_HEADERS = [
    'Strict-Transport-Security',
    'Content-Security-Policy',
    'X-Frame-Options',
    'X-Content-Type-Options',
    'Referrer-Policy',
    'Permissions-Policy',
    'X-XSS-Protection',
]

# ---------- CDN / WAF fingerprint database ----------
# Order matters: first match wins (more specific first).
CDN_HEADER_SIGNS = [
    # (header, regex, provider)
    ('server',            r'cloudflare',                 'Cloudflare'),
    ('cf-ray',            r'.',                          'Cloudflare'),
    ('cf-cache-status',   r'.',                          'Cloudflare'),
    ('server',            r'cloudfront',                 'Amazon CloudFront'),
    ('x-amz-cf-id',       r'.',                          'Amazon CloudFront'),
    ('x-amz-cf-pop',      r'.',                          'Amazon CloudFront'),
    ('x-cache',           r'cloudfront',                 'Amazon CloudFront'),
    ('via',               r'cloudfront',                 'Amazon CloudFront'),
    ('server',            r'fastly',                     'Fastly'),
    ('x-served-by',       r'cache-',                     'Fastly'),
    ('x-fastly-request-id', r'.',                        'Fastly'),
    ('fastly-debug-digest', r'.',                        'Fastly'),
    ('x-cache',           r'fastly',                     'Fastly'),
    ('via',               r'varnish',                    'Varnish / Fastly'),
    ('x-akamai-transformed', r'.',                       'Akamai'),
    ('x-akamai-request-id',  r'.',                       'Akamai'),
    ('server',            r'akamaighost',                'Akamai'),
    ('x-cdn',             r'akamai',                     'Akamai'),
    ('server',            r'ecs \(dca\)',                'Akamai'),
    ('x-azure-ref',       r'.',                          'Azure Front Door'),
    ('x-fd-healthprobe',  r'.',                          'Azure Front Door'),
    ('x-msedge-ref',      r'.',                          'Azure Front Door'),
    ('server',            r'ecacc',                      'Azure CDN'),
    ('x-cache',           r'azure',                      'Azure CDN'),
    ('x-goog-generation', r'.',                          'Google Cloud CDN'),
    ('via',               r'google',                     'Google Cloud CDN'),
    ('server',            r'gfe',                        'Google Front End'),
    ('server',            r'google frontend',            'Google Front End'),
    ('x-cache',           r'google',                     'Google Cloud CDN'),
    ('x-amz-cf-pop',      r'.',                          'Amazon CloudFront'),
    ('x-cdn',             r'incapsula',                  'Imperva Incapsula'),
    ('x-iinfo',           r'.',                          'Imperva Incapsula'),
    ('x-cdn',             r'sucuri',                     'Sucuri'),
    ('x-sucuri-id',       r'.',                          'Sucuri'),
    ('server',            r'sucuri',                     'Sucuri'),
    ('server',            r'stackpath',                  'StackPath'),
    ('x-sp-cache',        r'.',                          'StackPath'),
    ('server',            r'bunnycdn',                   'BunnyCDN'),
    ('cdn-pullzone',      r'.',                          'BunnyCDN'),
    ('server',            r'keycdn',                     'KeyCDN'),
    ('x-edge-location',   r'.',                          'KeyCDN'),
    ('server',            r'quantil',                    'Quantil'),
    ('x-qcdn-cache',      r'.',                          'Quantil'),
    ('server',            r'limelight',                  'Limelight'),
    ('x-llid',            r'.',                          'Limelight'),
    ('server',            r'edgecast',                   'EdgeCast / Verizon'),
    ('x-ec-custom-error', r'.',                          'EdgeCast / Verizon'),
    ('server',            r'highwinds',                  'Highwinds'),
    ('x-hw',              r'.',                          'Highwinds'),
    ('server',            r'maxcdn',                     'MaxCDN / StackPath'),
    ('x-maxcdn',          r'.',                          'MaxCDN / StackPath'),
    ('x-cdn',             r'cachefly',                   'CacheFly'),
    ('server',            r'cachefly',                   'CacheFly'),
    ('x-cachefly',        r'.',                          'CacheFly'),
    ('server',            r'cdn77',                      'CDN77'),
    ('x-cdn77',           r'.',                          'CDN77'),
    ('server',            r'alicdn',                     'Alibaba Cloud CDN'),
    ('x-cdn',             r'alicdn',                     'Alibaba Cloud CDN'),
    ('server',            r'tencent',                    'Tencent Cloud CDN'),
    ('x-nws-log-uuid',    r'.',                          'Tencent Cloud CDN'),
    ('x-ws-request-id',   r'.',                          'Tencent Cloud CDN'),
    ('server',            r'cdnetworks',                 'CDNetworks'),
    ('x-cdn',             r'cdnetworks',                 'CDNetworks'),
    ('server',            r'kxcdn',                      'KeyCDN'),
    ('server',            r'netscaler',                  'NetScaler'),
    ('x-ns-cache',        r'.',                          'NetScaler'),
]

# Server response body markers for CDN
CDN_BODY_SIGNS = [
    (r'cloudflare',  'Cloudflare'),
    (r'cloudfront',  'Amazon CloudFront'),
    (r'fastly',      'Fastly'),
    (r'akamai',      'Akamai'),
    (r'sucuri',      'Sucuri'),
    (r'incapsula',   'Imperva Incapsula'),
]

RESOLVER = dns.resolver.Resolver()
RESOLVER.timeout = 3
RESOLVER.lifetime = 3

# =========================================================
def print_banner():
    banner = Fore.CYAN + r"""
      _____       _     _                 _    
     / ____|     | |   | |               | |   
    | (___  _   _| |__ | |    ___  __ _  | | __
     \___ \| | | | '_ \| |   / _ \/ _` | | |/ /
     ____) | |_| | |_) | |__|  __/ (_| | |   < 
    |_____/ \__,_|_.__/|_____\___|\__,_| |_|\_\
                                                 
                    """ + Fore.WHITE + """[ Subdomain Reconnaissance Tool — PRO  ROOT DZLAB ]
                    """ + Fore.YELLOW + """[ v5.0 | DNS Zone | CNAME Walk | MX | CDN ]
    """ + Style.RESET_ALL
    print(banner)

def clean_url(url):
    url = url.strip()
    for prefix in ("http://", "https://", "www."):
        if url.startswith(prefix):
            url = url[len(prefix):]
    return url.rstrip("/")

def get_user_input():
    try:
        raw = input(Fore.YELLOW + "[?] Target domain (e.g. example.com): " + Style.RESET_ALL)
        if not raw:
            print(Fore.RED + "[!] No domain entered.")
            sys.exit()
        target = clean_url(raw)
        print(Fore.GREEN + f"[*] Target: {target}")

        t_in = input(Fore.YELLOW + "[?] Thread count (default 20): " + Style.RESET_ALL)
        threads = int(t_in) if t_in.isdigit() and int(t_in) > 0 else 20

        brute_in = input(Fore.YELLOW + "[?] Enable deep bruteforce? (y/n): " + Style.RESET_ALL).lower()
        do_brute = brute_in == 'y'

        zt_in = input(Fore.YELLOW + "[?] Attempt DNS zone transfer (AXFR)? (y/n): " + Style.RESET_ALL).lower()
        do_axfr = zt_in == 'y'

        save = input(Fore.YELLOW + "[?] Save reports? (y/n): " + Style.RESET_ALL).lower()
        return target, threads, save == 'y', do_brute, do_axfr
    except KeyboardInterrupt:
        print(Fore.RED + "\n[!] Exiting.")
        sys.exit()

# =========================================================
# Multi-source subdomain enumeration
# =========================================================
def fetch_crtsh(domain):
    subs = set()
    try:
        r = requests.get(f"https://crt.sh/?q=%.{domain}&output=json",
                         timeout=30, headers=HEADERS)
        if r.status_code == 200:
            for entry in r.json():
                for sub in entry.get('name_value', '').split('\n'):
                    sub = sub.strip().lower()
                    if sub and '*' not in sub and sub.endswith(domain):
                        subs.add(sub)
    except Exception as e:
        print(Fore.RED + f"[!] crt.sh error: {e}")
    return subs

def fetch_hackertarget(domain):
    subs = set()
    try:
        r = requests.get(f"https://api.hackertarget.com/hostsearch/?q={domain}",
                         timeout=20, headers=HEADERS)
        if r.status_code == 200 and 'error' not in r.text.lower():
            for line in r.text.splitlines():
                if ',' in line:
                    sub = line.split(',')[0].strip().lower()
                    if sub.endswith(domain):
                        subs.add(sub)
    except Exception:
        pass
    return subs

def fetch_rapiddns(domain):
    subs = set()
    try:
        r = requests.get(f"https://rapiddns.io/subdomain/{domain}?full=1",
                         timeout=20, headers=HEADERS)
        if r.status_code == 200:
            for m in re.findall(r'([a-zA-Z0-9_.-]+\.[a-zA-Z0-9_.-]+)', r.text):
                m = m.lower().strip('.')
                if m.endswith(domain):
                    subs.add(m)
    except Exception:
        pass
    return subs

def fetch_alienvault(domain):
    subs = set()
    try:
        r = requests.get(f"https://otx.alienvault.com/api/v1/indicators/domain/{domain}/passive_dns",
                         timeout=20, headers=HEADERS)
        if r.status_code == 200:
            for e in r.json().get('passive_dns', []):
                host = e.get('hostname', '').lower()
                if host.endswith(domain):
                    subs.add(host)
    except Exception:
        pass
    return subs

def fetch_wayback(domain):
    subs = set()
    try:
        r = requests.get(f"http://web.archive.org/cdx/search/cdx?url=*.{domain}/*&output=json&fl=original&collapse=urlkey",
                         timeout=25, headers=HEADERS)
        if r.status_code == 200:
            data = r.json()
            for row in data[1:]:
                url = row[0]
                m = re.match(r'https?://([^/]+)', url)
                if m:
                    host = m.group(1).lower().split(':')[0]
                    if host.endswith(domain):
                        subs.add(host)
    except Exception:
        pass
    return subs

def fetch_certspotter(domain):
    subs = set()
    try:
        r = requests.get(f"https://api.certspotter.com/v1/issuances?domain={domain}&include_subdomains=true&expand=dns_names",
                         timeout=25, headers=HEADERS)
        if r.status_code == 200:
            for entry in r.json():
                for name in entry.get('dns_names', []):
                    name = name.lower().strip()
                    if '*' not in name and name.endswith(domain):
                        subs.add(name)
    except Exception:
        pass
    return subs

def fetch_urlscan(domain):
    subs = set()
    try:
        r = requests.get(f"https://urlscan.io/api/v1/search/?q=domain:{domain}&size=1000",
                         timeout=25, headers=HEADERS)
        if r.status_code == 200:
            for entry in r.json().get('results', []):
                page = entry.get('page', {})
                host = page.get('domain', '').lower()
                if host.endswith(domain):
                    subs.add(host)
    except Exception:
        pass
    return subs

def fetch_subdomain_center(domain):
    subs = set()
    try:
        r = requests.get(f"https://api.subdomain.center/?domain={domain}",
                         timeout=25, headers=HEADERS)
        if r.status_code == 200:
            for s in r.json():
                s = str(s).lower().strip()
                if s.endswith(domain):
                    subs.add(s)
    except Exception:
        pass
    return subs

def brute_subdomains(domain, threads=20):
    words = [
        'www', 'mail', 'ftp', 'webmail', 'smtp', 'ns1', 'ns2', 'ns3', 'ns4',
        'dev', 'test', 'staging', 'stage', 'prod', 'production', 'beta',
        'admin', 'administrator', 'api', 'portal', 'app', 'apps', 'mobile',
        'm', 'wap', 'shop', 'store', 'blog', 'news', 'media', 'cdn', 'static',
        'assets', 'img', 'images', 'video', 'videos', 'download', 'downloads',
        'file', 'files', 'docs', 'doc', 'support', 'help', 'status', 'monitor',
        'monitoring', 'dashboard', 'panel', 'cpanel', 'whm', 'webdisk', 'cp',
        'autodiscover', 'autoconfig', 'remote', 'vpn', 'ssh', 'git', 'gitlab',
        'github', 'bitbucket', 'svn', 'ci', 'jenkins', 'travis', 'build',
        'internal', 'intranet', 'extranet', 'corp', 'corporate', 'office',
        'meet', 'chat', 'forum', 'forums', 'community', 'wiki', 'kb',
        'knowledge', 'training', 'edu', 'education', 'learn', 'lms',
        'auth', 'login', 'sso', 'oauth', 'id', 'accounts', 'account',
        'pay', 'payment', 'payments', 'billing', 'invoice', 'invoices',
        'secure', 'security', 'ssl', 'tls', 'mx', 'mx1', 'mx2', 'pop', 'pop3',
        'imap', 'exchange', 'owa', 'activesync', 'rpc', 'ldap', 'ad',
        'dns', 'dns1', 'dns2', 'dns3', 'dns4', 'resolver',
        'old', 'new', 'legacy', 'backup', 'backups', 'archive', 'archives',
        'temp', 'tmp', 'demo', 'sandbox', 'lab', 'labs', 'research',
        'redmine', 'jira', 'confluence', 'trac', 'bugzilla', 'mantis',
        'sonar', 'nexus', 'artifactory', 'docker', 'registry', 'k8s', 'kube',
        'prometheus', 'grafana', 'kibana', 'elastic', 'elasticsearch',
        'log', 'logs', 'logging', 'sentry', 'nagios', 'zabbix', 'icinga',
        'crm', 'erp', 'hr', 'finance', 'sales', 'marketing', 'legal',
        'partners', 'partner', 'affiliate', 'affiliates', 'reseller',
        'clients', 'client', 'customer', 'customers', 'users', 'user',
        'members', 'member', 'staff', 'employees', 'employee',
        'web', 'web1', 'web2', 'web3', 'www1', 'www2', 'www3', 'www4',
        'alpha', 'omega', 'delta', 'gamma', 'beta1', 'beta2', 'rc', 'rc1',
        'preview', 'preview1', 'release', 'stable', 'live', 'online',
        'edge', 'origin', 'proxy', 'lb', 'loadbalancer', 'gateway', 'gw',
        'router', 'switch', 'firewall', 'fw', 'ids', 'ips', 'waf',
        'nms', 'noc', 'ops', 'devops', 'sre', 'infra', 'infrastructure',
        'cloud', 'aws', 'azure', 'gcp', 'rancher', 'openshift',
        'api1', 'api2', 'api3', 'rest', 'graphql', 'grpc', 'ws', 'wss',
        'socket', 'push', 'notify', 'notifications', 'mq', 'rabbit',
        'kafka', 'zookeeper', 'redis', 'cache', 'memcached', 'db', 'db1',
        'db2', 'mysql', 'postgres', 'mongo', 'oracle', 'sqlserver',
        's3', 'storage', 'blob', 'fileserver', 'nas', 'san',
        'vpn1', 'vpn2', 'vpn3', 'pptp', 'l2tp', 'openvpn', 'wireguard',
        'proxy1', 'proxy2', 'socks', 'socks5', 'tor', 'relay',
        'mail1', 'mail2', 'mail3', 'webmail1', 'webmail2',
        'sm', 'erp1', 'erp2', 'sap', 'sap1', 'sap2', 'oracleerp',
        'sharepoint', 'sharepoint1', 'sp', 'sp1', 'teams', 'skype',
        'lync', 'sfb', 'sip', 'voip', 'pbx', 'asterisk', 'freeswitch',
        'rtc', 'meet1', 'meet2', 'zoom', 'webex', 'gotomeeting',
        'unifi', 'ubiquiti', 'meraki', 'mikrotik', 'fortinet', 'paloalto',
        'cisco', 'juniper', 'aruba', 'ruckus',
        'checkout', 'cart', 'order', 'orders', 'track', 'tracking',
        'ship', 'shipping', 'delivery', 'deliver', 'supplier', 'suppliers',
        'vendor', 'vendors', 'inventory', 'warehouse', 'wh', 'wms',
        'pos', 'terminal', 'terminal1', 'kiosk', 'kiosks',
        'mms', 'cms', 'ecm', 'dms', 'bpm', 'workflow', 'forms',
        'survey', 'surveys', 'poll', 'polls', 'vote', 'votes',
        'newsletter', 'newsletters', 'campaign', 'campaigns', 'email',
        'email1', 'email2', 'mailer', 'news', 'press', 'pr',
        'events', 'event', 'conference', 'conf', 'expo', 'trade',
        'tickets', 'ticket', 'support1', 'support2', 'helpdesk', 'helpdesk1',
        'desk', 'servicedesk', 'itsm', 'itil',
        'alerts', 'alert', 'mon', 'mon1', 'mon2', 'stats', 'analytics',
        'bi', 'bi1', 'report', 'reports', 'reporting', 'dw', 'dwh',
        'etl', 'data', 'data1', 'data2', 'datasets', 'ml', 'ai',
        'model', 'models', 'pipeline', 'pipelines', 'workflow1',
        'map', 'maps', 'geo', 'gis', 'location', 'location1',
        'weather', 'time', 'ntp', 'ntp1', 'ntp2', 'clock',
        'sms', 'sms1', 'sms2', 'gateway1', 'gateway2',
        'call', 'callcenter', 'cc', 'ivr', 'acd',
        'legacy1', 'legacy2', 'old1', 'old2', 'v1', 'v2', 'v3',
        'legacyapi', 'oldapi', 'api-old', 'api-new', 'api-dev', 'api-test',
        'api-staging', 'api-prod', 'api-prod1', 'api-prod2', 'api-prod3',
    ]
    found = set()
    def check(word):
        fqdn = f"{word}.{domain}"
        try:
            if RESOLVER.resolve(fqdn, 'A'):
                return fqdn
        except Exception:
            pass
        return None

    print(Fore.BLUE + f"\n[*] Deep bruteforce: {len(words)} words ({threads} threads)...")
    with ThreadPoolExecutor(max_workers=threads) as ex:
        futures = {ex.submit(check, w): w for w in words}
        for fut in as_completed(futures):
            r = fut.result()
            if r:
                found.add(r)
    print(Fore.MAGENTA + f"    [>] Bruteforce results: {len(found)}")
    return found

def get_subdomains(domain, threads=20, do_brute=False):
    print(Fore.BLUE + f"\n[*] Collecting subdomains for {domain}...")
    sources = {
        'crt.sh':       fetch_crtsh,
        'hackerTarget': fetch_hackertarget,
        'rapiddns':     fetch_rapiddns,
        'alienvault':   fetch_alienvault,
        'wayback':      fetch_wayback,
        'certspotter':  fetch_certspotter,
        'urlscan':      fetch_urlscan,
        'subdomainctr': fetch_subdomain_center,
    }
    all_subs = set()
    for name, fn in sources.items():
        t0 = time.time()
        result = fn(domain)
        elapsed = time.time() - t0
        print(Fore.MAGENTA + f"    [>] {name:<13} -> {len(result):>4} results ({elapsed:.1f}s)")
        all_subs |= result

    if do_brute:
        all_subs |= brute_subdomains(domain, threads)

    return sorted(all_subs)

# =========================================================
# Wildcard DNS detection
# =========================================================
def detect_wildcard(domain):
    rnd = f"subleak-{int(time.time())}-{hash(time.time())}.{domain}"
    try:
        answers = RESOLVER.resolve(rnd, 'A')
        ips = [str(a) for a in answers]
        if ips:
            print(Fore.YELLOW + f"[!] Wildcard DNS detected: *.{domain} -> {ips[0]}")
            return ips
    except Exception:
        pass
    return None

# =========================================================
# Deep DNS resolution
# =========================================================
def resolve_all(subdomain):
    out = {}
    for rtype in ('A', 'AAAA', 'CNAME', 'NS', 'MX', 'TXT'):
        try:
            answers = RESOLVER.resolve(subdomain, rtype)
            out[rtype] = [str(a) for a in answers]
        except Exception:
            pass
    return out

def resolve_a(subdomain):
    try:
        return [str(a) for a in RESOLVER.resolve(subdomain, 'A')]
    except Exception:
        return []

def reverse_dns(ip):
    try:
        rev = dns.reversename.from_address(ip)
        return [str(r) for r in RESOLVER.resolve(rev, 'PTR')]
    except Exception:
        return []

# =========================================================
# CNAME chain walking
# =========================================================
def walk_cname_chain(subdomain, max_hops=10):
    """Walk the full CNAME chain until resolution or max hops."""
    chain = []
    current = subdomain
    visited = set()
    for _ in range(max_hops):
        if current in visited:
            break
        visited.add(current)
        try:
            answers = RESOLVER.resolve(current, 'CNAME')
            for rdata in answers:
                target = str(rdata.target).lower().rstrip('.')
                chain.append({'from': current, 'to': target})
                current = target
                break
            else:
                break
        except Exception:
            break
    return chain, current

def check_cname_takeover(subdomain):
    """CNAME-based takeover detection with full chain walk."""
    chain, final = walk_cname_chain(subdomain)
    for hop in chain:
        cname = hop['to']
        for pattern, service in CLOUD_SERVICES.items():
            if pattern in cname:
                return cname, service, chain
    return None, None, chain

# =========================================================
# DNS zone transfer (AXFR) enumeration
# =========================================================
def get_nameservers(domain):
    nss = []
    try:
        answers = RESOLVER.resolve(domain, 'NS')
        nss = [str(a.target).lower().rstrip('.') for a in answers]
    except Exception:
        pass
    return nss

def attempt_axfr(domain, nameservers):
    """
    Attempt DNS zone transfer against each nameserver.
    Returns dict: {ns: {'success': bool, 'records': [...], 'error': str|None}}
    """
    results = {}
    for ns in nameservers:
        res = {'success': False, 'records': [], 'error': None}
        try:
            ns_ips = [str(a) for a in RESOLVER.resolve(ns, 'A')]
        except Exception:
            ns_ips = []
        if not ns_ips:
            res['error'] = 'no A record'
            results[ns] = res
            continue
        for ip in ns_ips:
            try:
                z = dns.zone.from_xfr(dns.query.xfr(ip, domain, lifetime=5))
                if z is not None:
                    res['success'] = True
                    for name, node in z.nodes.items():
                        for rds in node.rdatasets:
                            for rd in rds:
                                res['records'].append({
                                    'name': str(name),
                                    'ttl': rds.ttl,
                                    'type': dns.rdatatype.to_text(rds.rdtype),
                                    'value': rd.to_text(),
                                })
                    break
            except Exception as e:
                res['error'] = f'{type(e).__name__}: {e}'
        results[ns] = res
    return results

# =========================================================
# MX analysis
# =========================================================
def analyze_mx(domain):
    """
    Returns list of MX records sorted by preference, with IPs and PTR.
    """
    mx_list = []
    try:
        answers = RESOLVER.resolve(domain, 'MX')
        for rdata in answers:
            mx_host = str(rdata.exchange).lower().rstrip('.')
            pref = rdata.preference
            ips = []
            try:
                ips = [str(a) for a in RESOLVER.resolve(mx_host, 'A')]
            except Exception:
                pass
            ptrs = {}
            for ip in ips[:2]:
                r = reverse_dns(ip)
                if r:
                    ptrs[ip] = r
            mx_list.append({
                'preference': pref,
                'host': mx_host,
                'ips': ips,
                'ptr': ptrs,
            })
        mx_list.sort(key=lambda x: x['preference'])
    except Exception:
        pass
    return mx_list

# =========================================================
# TXT record extraction (SPF, DMARC, verification, etc.)
# =========================================================
def extract_txt_records(domain):
    """
    Pull TXT records from domain and _dmarc.domain.
    Classifies SPF, DMARC, verification, and other records.
    """
    out = {'spf': [], 'dmarc': [], 'verification': [], 'other': [], 'all': []}

    def pull(name):
        recs = []
        try:
            for a in RESOLVER.resolve(name, 'TXT'):
                val = str(a).strip('"')
                recs.append(val)
        except Exception:
            pass
        return recs

    # Root TXT
    for txt in pull(domain):
        out['all'].append({'name': domain, 'value': txt})
        low = txt.lower()
        if low.startswith('v=spf1'):
            out['spf'].append({'name': domain, 'value': txt})
        elif 'google-site-verification' in low:
            out['verification'].append({'name': domain, 'provider': 'Google', 'value': txt})
        elif 'ms=' in low and 'microsoft' in low or 'msvalidate' in low:
            out['verification'].append({'name': domain, 'provider': 'Microsoft', 'value': txt})
        elif 'facebook-domain-verification' in low:
            out['verification'].append({'name': domain, 'provider': 'Facebook', 'value': txt})
        elif 'atlassian-domain-verification' in low:
            out['verification'].append({'name': domain, 'provider': 'Atlassian', 'value': txt})
        elif 'docusign' in low:
            out['verification'].append({'name': domain, 'provider': 'DocuSign', 'value': txt})
        elif 'apple-domain-verification' in low:
            out['verification'].append({'name': domain, 'provider': 'Apple', 'value': txt})
        elif 'shopify' in low:
            out['verification'].append({'name': domain, 'provider': 'Shopify', 'value': txt})
        elif 'stripe' in low or 'stripe-verification' in low:
            out['verification'].append({'name': domain, 'provider': 'Stripe', 'value': txt})
        elif 'slack' in low:
            out['verification'].append({'name': domain, 'provider': 'Slack', 'value': txt})
        else:
            out['other'].append({'name': domain, 'value': txt})

    # _dmarc TXT
    for txt in pull(f"_dmarc.{domain}"):
        out['all'].append({'name': f"_dmarc.{domain}", 'value': txt})
        if 'v=dmarc1' in txt.lower():
            out['dmarc'].append({'name': f"_dmarc.{domain}", 'value': txt})
        else:
            out['other'].append({'name': f"_dmarc.{domain}", 'value': txt})

    return out

# =========================================================
# CDN detection
# =========================================================
def detect_cdn(res, host):
    """
    Detect CDN/WAF from response headers and body.
    Returns dict: {'provider': str, 'signals': [...], 'is_cdn': bool}
    """
    signals = []
    provider = None
    hdrs = {k.lower(): str(v) for k, v in res.headers.items()}

    for header, regex, prov in CDN_HEADER_SIGNS:
        if header in hdrs and re.search(regex, hdrs[header], re.IGNORECASE):
            if provider is None:
                provider = prov
            signals.append(f"header {header}: {hdrs[header]}")

    # Body markers (only if not already found)
    if provider is None and res.text:
        body = res.text[:5000].lower()
        for regex, prov in CDN_BODY_SIGNS:
            if re.search(regex, body):
                provider = prov
                signals.append(f"body: {prov}")
                break

    # Also infer CDN from CNAME chain
    chain, final = walk_cname_chain(host)
    for hop in chain:
        for pattern, service in CLOUD_SERVICES.items():
            if pattern in hop['to']:
                signals.append(f"cname: {hop['to']} ({service})")
                if provider is None:
                    provider = service
                break

    return {
        'is_cdn': provider is not None,
        'provider': provider,
        'signals': signals,
    }

# =========================================================
# DEEP SSL / TLS / Certificate Dump + Parse
# =========================================================
def dump_certificate(host, port=443):
    info = {'host': host, 'port': port, 'tls': {}, 'cert': {}, 'error': None}
    try:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        with socket.create_connection((host, port), timeout=6) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                info['tls'] = {
                    'version': ssock.version(),
                    'cipher_name': ssock.cipher()[0] if ssock.cipher() else None,
                    'cipher_protocol': ssock.cipher()[1] if ssock.cipher() else None,
                    'cipher_bits': ssock.cipher()[2] if ssock.cipher() else None,
                }
                der = ssock.getpeercert(binary_form=True)
                if der:
                    info['cert']['der_sha256'] = hashlib.sha256(der).hexdigest()
                    info['cert']['der_sha1'] = hashlib.sha1(der).hexdigest()
                    info['cert']['der_md5'] = hashlib.md5(der).hexdigest()
                    info['cert']['der_size'] = len(der)
                cert = ssock.getpeercert()
                if cert:
                    info['cert']['subject'] = {k: v for k, v in cert.get('subject', [])}
                    info['cert']['issuer'] = {k: v for k, v in cert.get('issuer', [])}
                    info['cert']['version'] = cert.get('version')
                    info['cert']['serialNumber'] = cert.get('serialNumber')
                    info['cert']['notBefore'] = cert.get('notBefore')
                    info['cert']['notAfter'] = cert.get('notAfter')
                    info['cert']['subjectAltName'] = cert.get('subjectAltName', [])
                    info['cert']['ocsp'] = cert.get('ocsp')
                    info['cert']['crlDistributionPoints'] = cert.get('crlDistributionPoints')
                    info['cert']['caIssuers'] = cert.get('caIssuers')
                    info['cert']['issuerAltName'] = cert.get('issuerAltName')
                    san = cert.get('subjectAltName', [])
                    info['cert']['san_dns'] = [v for t, v in san if t == 'DNS']
                    info['cert']['san_ip'] = [v for t, v in san if t == 'IP Address']
                    info['cert']['san_email'] = [v for t, v in san if t == 'email']
                    try:
                        not_after = datetime.strptime(cert['notAfter'], '%b %d %H:%M:%S %Y %Z')
                        now = datetime.utcnow()
                        info['cert']['expired'] = not_after < now
                        info['cert']['days_left'] = (not_after - now).days
                    except Exception:
                        info['cert']['expired'] = None
                        info['cert']['days_left'] = None
                    subj = dict(x[0] for x in cert.get('subject', []))
                    issr = dict(x[0] for x in cert.get('issuer', []))
                    info['cert']['common_name'] = subj.get('commonName', '?')
                    info['cert']['org'] = subj.get('organizationName', '?')
                    info['cert']['issuer_cn'] = issr.get('commonName', '?')
                    info['cert']['issuer_org'] = issr.get('organizationName', '?')
    except socket.timeout:
        info['error'] = 'timeout'
    except ssl.SSLError as e:
        info['error'] = f'ssl: {e}'
    except Exception as e:
        info['error'] = f'{type(e).__name__}: {e}'
    return info

def compare_certs(certs):
    if not certs:
        return {}
    issuers, subjects, sans, hashes = {}, {}, {}, {}
    expiries = []
    for c in certs:
        if not c.get('cert'): continue
        icn = c['cert'].get('issuer_cn', '?')
        issuers[icn] = issuers.get(icn, 0) + 1
        scn = c['cert'].get('common_name', '?')
        subjects[scn] = subjects.get(scn, 0) + 1
        for san in c['cert'].get('san_dns', []):
            sans[san] = sans.get(san, 0) + 1
        h = c['cert'].get('der_sha256')
        if h:
            hashes[h] = hashes.get(h, 0) + 1
        d = c['cert'].get('days_left')
        if d is not None:
            expiries.append((c['host'], d))
    duplicates = {h: n for h, n in hashes.items() if n > 1}
    expiries.sort(key=lambda x: x[1])
    return {
        'unique_issuers': issuers,
        'unique_subjects': subjects,
        'all_sans': sorted(sans.keys()),
        'duplicate_hashes': duplicates,
        'soonest_expiry': expiries[:5],
    }

# =========================================================
# Ports / headers
# =========================================================
def scan_ports(host, ports=(80, 443, 8080, 8443, 21, 22, 25, 3306, 5432, 6379, 27017)):
    open_ports = []
    for p in ports:
        try:
            with socket.create_connection((host, p), timeout=2):
                open_ports.append(p)
        except Exception:
            pass
    return open_ports

def audit_security_headers(res):
    present = {}
    for h in SECURITY_HEADERS:
        if h in res.headers:
            present[h] = res.headers[h]
    missing = [h for h in SECURITY_HEADERS if h not in res.headers]
    return {'present': present, 'missing': missing}

# =========================================================
# Tech fingerprinting
# =========================================================
def detect_tech(res):
    found = set()
    text = res.text.lower() if res.text else ''
    headers_blob = ' '.join(f"{k}: {v}" for k, v in res.headers.items()).lower()
    server = res.headers.get('Server', '')
    powered = res.headers.get('X-Powered-By', '')
    if server:   found.add(f"Server: {server}")
    if powered:  found.add(f"X-Powered-By: {powered}")
    for name, patterns in TECH_SIGNS.items():
        for pat in patterns:
            if re.search(pat, text, re.IGNORECASE) or re.search(pat, headers_blob, re.IGNORECASE):
                found.add(name)
                break
    return sorted(found)

def confirm_takeover_by_body(res):
    if not res:
        return None
    body = (res.text or '')[:20000]
    for sign in TAKEOVER_BODY_SIGNS:
        if sign.lower() in body.lower():
            return sign
    return None

# =========================================================
# Core subdomain check
# =========================================================
def check_subdomain(subdomain):
    result = {'subdomain': subdomain, 'valid': False}

    ips = resolve_a(subdomain)
    if not ips:
        return result

    res = None
    scheme_used = None
    for scheme in ("https", "http"):
        try:
            res = requests.get(f"{scheme}://{subdomain}",
                               timeout=6, headers=HEADERS,
                               verify=False, allow_redirects=True)
            scheme_used = scheme
            break
        except requests.exceptions.RequestException:
            continue
    if res is None:
        return result

    try:
        soup = BeautifulSoup(res.text, 'html.parser')
        page_title = soup.title.string.strip() if soup.title and soup.title.string else "No Title"
        if len(page_title) > 40:
            page_title = page_title[:40] + "..."
    except Exception:
        page_title = "No Title"

    status_code = res.status_code
    if status_code == 200:                     color = Fore.GREEN
    elif status_code in (301, 302, 307, 308):  color = Fore.CYAN
    elif status_code in (401, 403):            color = Fore.YELLOW
    else:                                      color = Fore.RED

    ip_str = ','.join(ips[:2])
    output_line = f"[{status_code}] {subdomain} | {ip_str} | {page_title}"
    print(f"{color}[+] {output_line}")

    result.update({
        'valid': True, 'output': output_line, 'status': status_code,
        'ip': ips, 'title': page_title, 'scheme': scheme_used,
    })

    # Reverse DNS
    ptr = {}
    for ip in ips[:2]:
        r = reverse_dns(ip)
        if r:
            ptr[ip] = r
    if ptr:
        result['ptr'] = ptr

    # Deep DNS
    result['dns'] = resolve_all(subdomain)

    # CNAME chain walk
    chain, final = walk_cname_chain(subdomain)
    if chain:
        result['cname_chain'] = chain
        chain_str = ' -> '.join([h['to'] for h in chain])
        chain_line = f"    [N] CNAME chain: {subdomain} -> {chain_str}"
        print(Fore.MAGENTA + chain_line)
        result['cname_chain_line'] = chain_line

    # Tech
    tech = detect_tech(res)
    if tech:
        tech_line = f"    [T] Tech: {', '.join(tech)}"
        print(Fore.CYAN + tech_line)
        result['tech'] = tech
        result['tech_line'] = tech_line

    # CDN detection
    cdn = detect_cdn(res, subdomain)
    result['cdn'] = cdn
    if cdn['is_cdn']:
        cdn_line = f"    [D] CDN: {cdn['provider']}  ({'; '.join(cdn['signals'][:3])})"
        print(Fore.BLUE + cdn_line)
        result['cdn_line'] = cdn_line

    # Security headers
    sec = audit_security_headers(res)
    result['security_headers'] = sec
    if sec['missing']:
        result['missing_headers_line'] = f"    [H] Missing headers: {', '.join(sec['missing'])}"

    # Deep SSL/cert dump
    cert_info = dump_certificate(subdomain)
    result['cert_info'] = cert_info
    if cert_info.get('cert'):
        c = cert_info['cert']
        cert_line = (f"    [C] Cert: CN={c.get('common_name')} | "
                     f"Issuer={c.get('issuer_cn')} | "
                     f"Expires={c.get('notAfter')} ({c.get('days_left')}d)")
        print(Fore.YELLOW + cert_line)
        result['cert_line'] = cert_line
        if c.get('expired'):
            print(Fore.RED + f"    [!] CERTIFICATE EXPIRED: {subdomain}")

    # Ports
    ports = scan_ports(subdomain)
    if ports:
        result['ports'] = ports

    # Takeover (with full CNAME chain)
    cname, service, _chain = check_cname_takeover(subdomain)
    if cname:
        takeover_msg = f"    [!] POTENTIAL TAKEOVER: {subdomain} -> {cname} ({service})"
        print(Fore.MAGENTA + takeover_msg)
        result['cname'] = cname
        result['cname_service'] = service
        result['takeover'] = takeover_msg
        sig = confirm_takeover_by_body(res)
        if sig:
            confirmed = f"    [!!] TAKEOVER CONFIRMED ({sig}) — {subdomain}"
            print(Fore.RED + Style.BRIGHT + confirmed)
            result['takeover_confirmed'] = True
            result['takeover_sig'] = sig
            result['takeover_confirmed_msg'] = confirmed

    return result

# =========================================================
def print_findings_summary(full_records, cert_analysis, mx_list, txt_records, cdn_summary, axfr_results):
    print(Fore.BLUE + "\n" + "=" * 70)
    print(Fore.CYAN + Style.BRIGHT + "  FINDINGS SUMMARY")
    print(Fore.BLUE + "=" * 70)

    active = len(full_records)
    takeover = [r for r in full_records if r.get('takeover')]
    confirmed = [r for r in full_records if r.get('takeover_confirmed')]
    expired = [r for r in full_records if (r.get('cert_info') or {}).get('cert', {}).get('expired')]
    with_ports = [r for r in full_records if r.get('ports')]
    with_cdn = [r for r in full_records if (r.get('cdn') or {}).get('is_cdn')]

    print(Fore.CYAN + f"  Active subdomains:         {active}")
    print(Fore.MAGENTA + f"  Takeover candidates:       {len(takeover)}")
    print(Fore.RED + f"  Takeover confirmed:        {len(confirmed)}")
    print(Fore.RED + f"  Expired certificates:      {len(expired)}")
    print(Fore.YELLOW + f"  Hosts with open ports:     {len(with_ports)}")
    print(Fore.BLUE + f"  CDN-fronted hosts:         {len(with_cdn)}")

    statuses = Counter(r['status'] for r in full_records)
    print(Fore.CYAN + "\n  HTTP status distribution:")
    for code, cnt in sorted(statuses.items()):
        print(Fore.CYAN + f"    - {code}: {cnt}")

    all_tech = Counter()
    for r in full_records:
        for t in r.get('tech', []):
            if not t.startswith('Server:') and not t.startswith('X-Powered-By:'):
                all_tech[t] += 1
    if all_tech:
        print(Fore.CYAN + "\n  Top technologies:")
        for tech, cnt in all_tech.most_common(10):
            print(Fore.CYAN + f"    - {tech}: {cnt}")

    if cert_analysis.get('unique_issuers'):
        print(Fore.CYAN + "\n  Top certificate issuers:")
        for iss, cnt in sorted(cert_analysis['unique_issuers'].items(), key=lambda x: -x[1])[:5]:
            print(Fore.CYAN + f"    - {iss}: {cnt}")

    if cert_analysis.get('soonest_expiry'):
        print(Fore.YELLOW + "\n  Soonest expiring certificates:")
        for host, days in cert_analysis['soonest_expiry']:
            print(Fore.YELLOW + f"    - {host}: {days} days")

    if confirmed:
        print(Fore.RED + Style.BRIGHT + "\n  CONFIRMED TAKEOVERS:")
        for r in confirmed:
            print(Fore.RED + f"    - {r['subdomain']} -> {r.get('cname')} ({r.get('cname_service')})")

    # MX
    if mx_list:
        print(Fore.CYAN + "\n  MX records:")
        for mx in mx_list:
            print(Fore.CYAN + f"    - {mx['preference']:>3}  {mx['host']}  {mx['ips']}")

    # TXT / SPF / DMARC
    print(Fore.CYAN + "\n  TXT / SPF / DMARC:")
    print(Fore.CYAN + f"    SPF:    {len(txt_records['spf'])}")
    print(Fore.CYAN + f"    DMARC:  {len(txt_records['dmarc'])}")
    print(Fore.CYAN + f"    Verif:  {len(txt_records['verification'])}")
    for v in txt_records['verification']:
        print(Fore.CYAN + f"      - {v['provider']}: {v['value'][:60]}")

    # CDN summary
    if cdn_summary:
        print(Fore.BLUE + "\n  CDN provider distribution:")
        for prov, cnt in cdn_summary.most_common():
            print(Fore.BLUE + f"    - {prov}: {cnt}")

    # AXFR
    if axfr_results:
        print(Fore.MAGENTA + "\n  DNS zone transfer (AXFR):")
        for ns, info in axfr_results.items():
            status = "SUCCESS" if info['success'] else f"failed ({info['error']})"
            print(Fore.MAGENTA + f"    - {ns}: {status}")
            if info['success']:
                print(Fore.RED + f"      [!] {len(info['records'])} records leaked via AXFR!")

    print(Fore.BLUE + "=" * 70)

# =========================================================
def main():
    print_banner()
    target_domain, threads, save_output, do_brute, do_axfr = get_user_input()

    # 1. Wildcard DNS
    wildcard_ips = detect_wildcard(target_domain)

    # 2. MX / TXT analysis (domain-level)
    print(Fore.BLUE + f"\n[*] Analyzing MX records for {target_domain}...")
    mx_list = analyze_mx(target_domain)
    print(Fore.CYAN + f"    [>] {len(mx_list)} MX record(s)")
    for mx in mx_list:
        print(Fore.CYAN + f"        {mx['preference']:>3}  {mx['host']}  {mx['ips']}")

    print(Fore.BLUE + f"\n[*] Extracting TXT / SPF / DMARC for {target_domain}...")
    txt_records = extract_txt_records(target_domain)
    print(Fore.CYAN + f"    [>] SPF={len(txt_records['spf'])}  DMARC={len(txt_records['dmarc'])}  "
                      f"Verif={len(txt_records['verification'])}  Other={len(txt_records['other'])}")

    # 3. Zone transfer attempt
    axfr_results = {}
    if do_axfr:
        print(Fore.BLUE + f"\n[*] Attempting DNS zone transfer (AXFR)...")
        nss = get_nameservers(target_domain)
        print(Fore.MAGENTA + f"    [>] Nameservers: {nss}")
        axfr_results = attempt_axfr(target_domain, nss)
        for ns, info in axfr_results.items():
            if info['success']:
                print(Fore.RED + f"    [!!] AXFR SUCCESS from {ns}: {len(info['records'])} records!")
            else:
                print(Fore.YELLOW + f"    [>] {ns}: {info['error']}")

    # 4. Subdomain enumeration
    found_subs = get_subdomains(target_domain, threads=threads, do_brute=do_brute)

    # 4a. Add any AXFR-discovered hosts into the pool
    if axfr_results:
        for info in axfr_results.values():
            if not info['success']:
                continue
            for rec in info['records']:
                name = rec['name'].lower()
                if rec['type'] == 'A' and name.endswith(target_domain):
                    found_subs.append(name)
                if rec['type'] == 'CNAME' and name.endswith(target_domain):
                    found_subs.append(name)

    clean_subs = [s for s in found_subs if s.endswith(target_domain)]

    # 5. Wildcard filter
    if wildcard_ips:
        wildcard_set = set(wildcard_ips)
        filtered = []
        for s in clean_subs:
            try:
                ips = [str(a) for a in RESOLVER.resolve(s, 'A')]
                if set(ips) == wildcard_set:
                    continue
            except Exception:
                pass
            filtered.append(s)
        clean_subs = filtered

    clean_subs = sorted(set(clean_subs))

    if not clean_subs:
        print(Fore.RED + f"[!] No subdomains found for {target_domain}.")
        return

    print(Fore.CYAN + f"\n[*] Total {len(clean_subs)} unique subdomains found. Starting scan...\n")
    time.sleep(0.4)

    valid_results = []
    full_records = []

    with ThreadPoolExecutor(max_workers=threads) as ex:
        futures = {ex.submit(check_subdomain, s): s for s in clean_subs}
        for fut in as_completed(futures):
            r = fut.result()
            if r and r.get('valid'):
                valid_results.append(r.get('output', ''))
                full_records.append(r)
                if r.get('cname_chain_line'):        valid_results.append(r['cname_chain_line'])
                if r.get('tech_line'):               valid_results.append(r['tech_line'])
                if r.get('cdn_line'):                valid_results.append(r['cdn_line'])
                if r.get('missing_headers_line'):    valid_results.append(r['missing_headers_line'])
                if r.get('cert_line'):               valid_results.append(r['cert_line'])
                if r.get('takeover'):                valid_results.append(r['takeover'])
                if r.get('takeover_confirmed_msg'):  valid_results.append(r['takeover_confirmed_msg'])

    active = len(full_records)
    takeover_count = sum(1 for r in full_records if r.get('takeover'))
    confirmed = sum(1 for r in full_records if r.get('takeover_confirmed'))

    # Cert comparison
    print(Fore.BLUE + "\n[*] Certificate comparison & analysis...")
    certs_for_compare = [r['cert_info'] for r in full_records if r.get('cert_info')]
    cert_analysis = compare_certs(certs_for_compare)

    # CDN summary
    cdn_summary = Counter()
    for r in full_records:
        c = r.get('cdn') or {}
        if c.get('is_cdn') and c.get('provider'):
            cdn_summary[c['provider']] += 1

    # Findings summary
    print_findings_summary(full_records, cert_analysis, mx_list, txt_records, cdn_summary, axfr_results)

    if save_output:
        base = target_domain.replace('.', '_')

        # TXT
        txt = f"{base}_report.txt"
        with open(txt, "w", encoding="utf-8") as f:
            f.write("SubLeak Pro v5.0 Scan Report\n")
            f.write(f"Target: {target_domain}\n")
            f.write(f"Date:   {time.strftime('%Y-%m-%d %H:%M:%S')}\n")
            f.write("=" * 70 + "\n\n")
            for line in valid_results:
                f.write(line + "\n")
            f.write("\n\n=== MX RECORDS ===\n")
            f.write(json.dumps(mx_list, indent=2, default=str))
            f.write("\n\n=== TXT / SPF / DMARC ===\n")
            f.write(json.dumps(txt_records, indent=2, default=str))
            f.write("\n\n=== CERT ANALYSIS ===\n")
            f.write(json.dumps(cert_analysis, indent=2, default=str))
            f.write("\n\n=== AXFR RESULTS ===\n")
            f.write(json.dumps(axfr_results, indent=2, default=str))

        # JSON
        js = f"{base}_report.json"
        with open(js, "w", encoding="utf-8") as f:
            json.dump({
                'target': target_domain,
                'date': time.strftime('%Y-%m-%d %H:%M:%S'),
                'total_scanned': len(clean_subs),
                'active': active,
                'takeover_candidates': takeover_count,
                'takeover_confirmed': confirmed,
                'mx': mx_list,
                'txt': txt_records,
                'axfr': axfr_results,
                'cdn_summary': dict(cdn_summary),
                'cert_analysis': cert_analysis,
                'results': full_records,
            }, f, indent=2, default=str)

        # Certs dump
        certs_file = f"{base}_certs.json"
        with open(certs_file, "w", encoding="utf-8") as f:
            json.dump(certs_for_compare, f, indent=2, default=str)

        # CSV
        csv_file = f"{base}_report.csv"
        with open(csv_file, "w", newline="", encoding="utf-8") as f:
            w = csv.writer(f)
            w.writerow(['subdomain', 'status', 'ip', 'scheme', 'title',
                        'cdn_provider', 'tech', 'ports',
                        'takeover', 'takeover_confirmed',
                        'cname', 'cname_service',
                        'cert_cn', 'cert_issuer', 'cert_expires',
                        'cert_days_left', 'cert_expired'])
            for r in full_records:
                c = (r.get('cert_info') or {}).get('cert', {})
                cdn = (r.get('cdn') or {}).get('provider', '')
                w.writerow([
                    r['subdomain'], r.get('status'), ','.join(r.get('ip', [])),
                    r.get('scheme'), r.get('title', ''),
                    cdn or '',
                    '|'.join(r.get('tech', [])),
                    ','.join(str(p) for p in r.get('ports', [])),
                    'YES' if r.get('takeover') else '',
                    'YES' if r.get('takeover_confirmed') else '',
                    r.get('cname', ''), r.get('cname_service', ''),
                    c.get('common_name', ''), c.get('issuer_cn', ''),
                    c.get('notAfter', ''), c.get('days_left', ''),
                    'YES' if c.get('expired') else '',
                ])

        print(Fore.BLUE + f"\n[*] Reports saved:")
        print(Fore.BLUE + f"    TXT   -> {txt}")
        print(Fore.BLUE + f"    JSON  -> {js}")
        print(Fore.BLUE + f"    CERTS -> {certs_file}")
        print(Fore.BLUE + f"    CSV   -> {csv_file}")

    print(Fore.BLUE + "\n[*] Scan complete!")

if __name__ == "__main__":
    main()
