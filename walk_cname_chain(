import requests
import dns.resolver
import dns.exception
import dns.reversename
import dns.query
import dns.rcode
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
    # ---- AWS ----
    's3.amazonaws.com':        'AWS S3',
    'elasticbeanstalk.com':    'AWS Elastic Beanstalk',
    'amplifyapp.com':          'AWS Amplify',
    'cloudfront.net':          'CloudFront',
    'awsglobalaccelerator.com': 'AWS Global Accelerator',
    'amazonaws.com':           'AWS',

    # ---- Azure ----
    'azurewebsites.net':       'Azure',
    'cloudapp.azure.com':      'Azure',
    'cloudapp.net':            'Azure Cloud App',
    'trafficmanager.net':      'Azure Traffic Manager',
    'azureedge.net':           'Azure CDN',
    'azurestaticapps.net':     'Azure Static Web Apps',
    'azure-api.net':           'Azure API Management',
    'azurehdinsight.net':      'Azure HDInsight',
    'blob.core.windows.net':   'Azure Blob Storage',
    'azurecr.io':              'Azure Container Registry',

    # ---- Google ----
    'storage.googleapis.com':  'Google Cloud Storage',
    'firebaseapp.com':         'Firebase',
    'web.app':                 'Firebase Hosting',
    'appspot.com':             'Google App Engine',
    'cloudfunctions.net':      'Google Cloud Functions',
    'run.app':                 'Google Cloud Run',
    'cloudrun.app':            'Google Cloud Run',

    # ---- Cloudflare ----
    'cloudflare.net':          'Cloudflare',
    'pages.dev':               'Cloudflare Pages',
    'workers.dev':             'Cloudflare Workers',

    # ---- PaaS / hosting ----
    'herokuapp.com':           'Heroku',
    'herokudns.com':           'Heroku',
    'herokussl.com':           'Heroku',
    'onrender.com':            'Render',
    'railway.app':             'Railway',
    'fly.dev':                 'Fly.io',
    'glitch.me':               'Glitch',
    'netlify.app':             'Netlify',
    'netlify.com':             'Netlify',
    'vercel.app':              'Vercel',
    'now.sh':                  'Vercel (legacy)',
    'surge.sh':                'Surge',
    'github.io':               'GitHub Pages',
    'gitlab.io':               'GitLab Pages',
    'bitbucket.io':            'Bitbucket',
    'readthedocs.io':          'ReadTheDocs',
    'readme.io':               'ReadMe',
    'pantheonsite.io':         'Pantheon',
    'kinsta.com':              'Kinsta',
    'wpengine.com':            'WP Engine',
    'wordpress.com':           'WordPress',
    'ghost.io':                'Ghost',
    'tumblr.com':              'Tumblr',
    'fastly.net':              'Fastly',
    'fastlylb.net':            'Fastly',
    'digitaloceanspaces.com':  'DigitalOcean Spaces',
    'backblazeb2.com':         'Backblaze B2',

    # ---- E-commerce / site builders ----
    'shopify.com':             'Shopify',
    'myshopify.com':           'Shopify',
    'squarespace.com':         'Squarespace',
    'wix.com':                 'Wix',
    'weebly.com':              'Weebly',
    'strikingly.com':          'Strikingly',
    'jimdo.com':               'Jimdo',
    'webflow.io':              'Webflow',
    'blogspot.com':            'Blogger',
    'cargocollective.com':     'Cargo',
    'smugmug.com':             'SmugMug',
    'bigcartel.com':           'Big Cartel',
    'sellfy.com':              'Sellfy',
    'gumroad.com':             'Gumroad',

    # ---- SaaS with custom-domain support ----
    'zendesk.com':             'Zendesk',
    'statuspage.io':           'Statuspage',
    'uservoice.com':           'UserVoice',
    'helpscout.net':           'Help Scout',
    'helpscoutdocs.com':       'Help Scout Docs',
    'intercom.io':             'Intercom',
    'intercom.help':           'Intercom',
    'freshdesk.com':           'Freshdesk',
    'unbounce.com':            'Unbounce',
    'instapage.com':           'Instapage',
    'leadpages.net':           'Leadpages',
    'launchrock.com':          'LaunchRock',
    'surveygizmo.com':         'SurveyGizmo',
    'wufoo.com':               'Wufoo',
    'formstack.com':           'Formstack',
    'pingdom.com':             'Pingdom',
    'uptimerobot.com':         'UptimeRobot',
    'tave.com':                'Tave',
    'kajabi.com':              'Kajabi',
    'thinkific.com':           'Thinkific',
    'teachable.com':           'Teachable',
    'discourse.org':           'Discourse',
    'nationbuilder.com':       'NationBuilder',
    'hubspot.com':             'HubSpot',
    'marketo.com':             'Marketo',
    'pardot.com':              'Pardot',
    'eloqua.com':              'Eloqua',
    'salesforce.com':          'Salesforce',
    'force.com':               'Salesforce',
    'createsend.com':          'Campaign Monitor',
    'campaignmonitor.com':     'Campaign Monitor',
    'mailchimp.com':           'Mailchimp',
    'podbean.com':             'Podbean',
    'libsyn.com':              'Libsyn',
    'soundcloud.com':          'SoundCloud',

    # ---- Tunnels / dev ----
    'ngrok.io':                'ngrok',
    'ngrok-free.app':          'ngrok',
    'localtunnel.me':          'localtunnel',
    'serveo.net':              'Serveo',
    'tunnelto.dev':            'Tunnelto',
    'pagekite.me':             'Pagekite',
    'jetbrains.space':         'JetBrains Space',
    'myjetbrains.com':         'JetBrains',
    'feedpress.me':            'Feedpress',
    'sitecorecloud.io':        'Sitecore',
}


def match_cloud_service(hostname):
    """
    Match a hostname against CLOUD_SERVICES using suffix semantics.

    Substring matching produced false positives (e.g. 'notdesk.com'
    matching 'desk.com'), so we require the hostname to equal the pattern
    or end with '.<pattern>'. The most specific (longest) pattern wins, so
    's3.amazonaws.com' is preferred over 'amazonaws.com'.

    Returns (pattern, service) or (None, None).
    """
    if not hostname:
        return None, None
    host = hostname.lower().rstrip('.')
    best_pattern = None
    best_service = None
    for pattern, service in CLOUD_SERVICES.items():
        p = pattern.lower()
        if host == p or host.endswith('.' + p):
            if best_pattern is None or len(p) > len(best_pattern):
                best_pattern = pattern
                best_service = service
    return best_pattern, best_service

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

# ---------- Provider-specific error strings (pro) ----------
PROVIDER_ERROR_SIGNS = {
    'Amazon S3':        ["NoSuchBucket", "The specified bucket does not exist"],
    'GitHub Pages':     ["There isn't a GitHub Pages site here", "Repository not found"],
    'Heroku':           ["Heroku | No such app", "No such app"],
    'Azure':            ["404 Web Site not found", "Error 404 - Web app not found"],
    'Netlify':          ["Not Found - Request ID"],
    'Vercel':           ["DEPLOYMENT_NOT_FOUND", "The deployment could not be found"],
    'Shopify':          ["Sorry, this shop is currently unavailable"],
    'Fastly':           ["Fastly error: unknown domain"],
    'Cloudflare Pages': ["Nothing is here yet"],
    'Render':           ["Not Found"],
    'Fly.io':           ["404 Not Found"],
    'Surge':            ["project not found"],
    'Pantheon':         ["The gods are wise"],
    'Tumblr':           ["Whatever you were looking for doesn't currently exist"],
}

# ---------- Verification TXT markers (pro: verification inheritance) ----------
VERIFICATION_PREFIXES = {
    'Google':      ['google-site-verification', 'google-site-verification='],
    'Microsoft':   ['ms=', 'msvalidate.01', 'microsoft'],
    'Facebook':    ['facebook-domain-verification'],
    'Atlassian':   ['atlassian-domain-verification'],
    'DocuSign':    ['docusign'],
    'Apple':       ['apple-domain-verification'],
    'Shopify':     ['shopify'],
    'Stripe':      ['stripe-verification'],
    'Slack':       ['slack-domain-verification'],
    'Zoom':        ['zoom-verification'],
    'Dropbox':     ['dropbox-domain-verification'],
    'Adobe':       ['adobe-idp-site-verification'],
    'Amazon':      ['amazonses', 'amazon-domain-verification'],
    'SendGrid':    ['sg-domain-verification'],
    'Mailgun':     ['mailgun'],
    'Braze':       ['braze'],
    'Onelogin':    ['onelogin-domain-verification'],
    'Datadog':     ['datadog-domain-verification'],
    'PagerDuty':   ['pagerduty'],
    'Zendesk':     ['zendesk'],
}

# ---------- Parked domain patterns (pro) ----------
PARKED_PATTERNS = [
    r'this domain is for sale', r'buy this domain', r'domain is parked',
    r'domain for sale', r'parked by', r'sedo', r'dan\.com', r'hugedomains',
    r'namecheap parking', r'godaddy parked', r'coming soon',
]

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
CDN_HEADER_SIGNS = [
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
                                                 
                    """ + Fore.WHITE + """[ Subdomain Reconnaissance Tool — PRO ]
                    """ + Fore.YELLOW + """[ v6.0 | Takeover Pro | NS/MX/TXT | Deep DNS ]
    """ + Style.RESET_ALL
    print(banner)


# =========================================================
# Sniper / bullet ASCII animation
# =========================================================
def _sniper_frames():
    """Build the frame sequence for the sniper-scope animation."""
    CY, RD, YL, GN, WH = Fore.CYAN, Fore.RED, Fore.YELLOW, Fore.GREEN, Fore.WHITE
    DIM, BR = Style.DIM, Style.BRIGHT

    def scope(center='+', center_color=None, dim=False, shake=0):
        base = (DIM + CY) if dim else CY
        cc = center_color or base
        pad = ' ' * shake
        return [
            [(base, pad + r'                     .-"""""-.')],
            [(base, pad + r"                   .'         '.")],
            [(base, pad + '                  /             \\')],
            [(base, pad + '                 |       |       |')],
            [(cc,   pad + f'                 |------{center}------|')],
            [(base, pad + '                 |       |       |')],
            [(base, pad + '                  \\             /')],
            [(base, pad + r"                   '.         '.")],
            [(base, pad + r"                     '-.....-'")],
        ]

    def tracer(pos=None, flash=False, impact=False):
        segs = [(GN, '  [ muzzle ]')]
        if flash:
            segs.append((YL + BR, '***'))
        elif pos is not None:
            segs.append((RD + DIM, '=' * pos))
            segs.append((WH + BR, 'X') if impact else (YL + BR, '=>'))
        return segs

    def status(text, color=WH):
        return [(color + BR, f'  {text}')]

    frames = [
        scope(dim=True, center_color=DIM + CY) + [tracer(), status('[ booting optic ]', DIM + CY)],
        scope() + [tracer(), status('[ calibrating windage ]', CY)],
        scope(center='+', center_color=YL + BR) + [tracer(), status('[ acquiring target ]', YL)],
        scope(center='X', center_color=RD + BR) + [tracer(), status('[ TARGET LOCKED ]', RD)],
        scope(center='+', center_color=RD + BR) + [tracer(), status('[ holding breath ]', YL)],
        scope(center='X', center_color=RD + BR, shake=1) + [tracer(flash=True), status('[ FIRING ]', YL + BR)],
    ]

    for i, pos in enumerate((4, 12, 20, 28, 36, 44, 52)):
        frames.append(
            scope(center='X', center_color=RD + BR, shake=(i % 2))
            + [tracer(pos=pos), status('[ round in flight ]', RD)]
        )

    frames.append(
        scope(center='X', center_color=WH + BR, shake=2)
        + [tracer(pos=60, impact=True), status('[ HEADSHOT ]', RD + BR)]
    )
    frames.append(
        scope(center='+', center_color=GN + BR)
        + [tracer(pos=60, impact=True), status('[ TARGET NEUTRALIZED ]', GN + BR)]
    )
    return frames


def sniper_animation(delay=0.09):
    """Play the sniper/bullet ASCII animation. Skipped when stdout is not a TTY."""
    if not sys.stdout.isatty():
        return
    frames = _sniper_frames()
    height = len(frames[0])
    sys.stdout.write('\033[?25l')          # hide cursor
    try:
        for idx, frame in enumerate(frames):
            if idx:
                sys.stdout.write(f'\033[{height}A')   # move back to frame top
            for line in frame:
                rendered = ''.join(f'{color}{text}' for color, text in line)
                sys.stdout.write('\033[2K' + rendered + Style.RESET_ALL + '\n')
            sys.stdout.flush()
            time.sleep(delay)
    except KeyboardInterrupt:
        pass
    finally:
        sys.stdout.write('\033[?25h')      # restore cursor
        sys.stdout.flush()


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
import secrets
import string

def _random_label(prefix="subleak", length=10):
    """Generate a cryptographically-random DNS label (no collisions with real labels)."""
    alphabet = string.ascii_lowercase + string.digits
    return f"{prefix}-{''.join(secrets.choice(alphabet) for _ in range(length))}"

def detect_wildcard(domain, probes=3):
    """
    Pro wildcard DNS detection.

    - Sends `probes` random labels under `domain` (default 3) to avoid
      single-query false positives (e.g. DNS load-balancer quirks).
    - Detects wildcard A, AAAA and CNAME.
    - Captures TTL.
    - Cross-checks with a public recursive resolver (1.1.1.1) to confirm
      the wildcard is globally visible, not a local resolver artifact.
    - Returns a structured dict (or None if no wildcard).

    Return shape:
        {
          'type':     'A' | 'AAAA' | 'CNAME' | 'A+CNAME' | 'AAAA+CNAME',
          'ips':      [...],          # A/AAAA results
          'cnames':   [...],          # CNAME targets if any
          'ttl':      int | None,
          'probes':   int,            # how many probes matched
          'confirmed': bool,          # confirmed via public resolver
          'sample':   str,            # the random hostname that matched
        }
    """
    matched = []
    wildcard_ips   = set()
    wildcard_aaaa  = set()
    wildcard_cname = set()
    ttls = []
    sample_host = None

    for _ in range(probes):
        rnd = f"{_random_label()}.{domain}"
        try:
            ans = RESOLVER.resolve(rnd, 'A')
            ips = [str(a) for a in ans]
            if ips:
                wildcard_ips.update(ips)
                ttls.append(getattr(ans, 'ttl', None) or getattr(ans.rrset, 'ttl', None))
                if sample_host is None:
                    sample_host = rnd
                matched.append(('A', rnd))
        except Exception:
            pass

        # AAAA (silent — many domains have A but not AAAA wildcard)
        try:
            ans = RESOLVER.resolve(rnd, 'AAAA')
            aaaa = [str(a) for a in ans]
            if aaaa:
                wildcard_aaaa.update(aaaa)
                matched.append(('AAAA', rnd))
        except Exception:
            pass

        # CNAME wildcard (rare but real — e.g. *.domain -> *.cloudfront.net)
        try:
            ans = RESOLVER.resolve(rnd, 'CNAME')
            for rd in ans:
                wildcard_cname.add(str(rd.target).lower().rstrip('.'))
                matched.append(('CNAME', rnd))
        except Exception:
            pass

    if not matched:
        return None  # no wildcard at all

    # ---- Classify type ----
    types = {m[0] for m in matched}
    if 'A' in types and 'CNAME' in types:      wtype = 'A+CNAME'
    elif 'AAAA' in types and 'CNAME' in types: wtype = 'AAAA+CNAME'
    elif 'A' in types:                         wtype = 'A'
    elif 'AAAA' in types:                      wtype = 'AAAA'
    else:                                      wtype = 'CNAME'

    # ---- TTL (first non-None) ----
    ttl = next((t for t in ttls if t is not None), None)

    # ---- Cross-check via public recursive resolver ----
    confirmed = False
    if sample_host:
        try:
            pub = dns.resolver.Resolver()
            pub.nameservers = ['1.1.1.1', '8.8.8.8']
            pub.timeout = 3
            pub.lifetime = 3
            try:
                pub_ips = {str(a) for a in pub.resolve(sample_host, 'A')}
                if pub_ips & wildcard_ips:
                    confirmed = True
            except Exception:
                pass
            if not confirmed:
                try:
                    pub_cn = {str(rd.target).lower().rstrip('.')
                              for rd in pub.resolve(sample_host, 'CNAME')}
                    if pub_cn & wildcard_cname:
                        confirmed = True
                except Exception:
                    pass
        except Exception:
            pass

    result = {
        'type':      wtype,
        'ips':       sorted(wildcard_ips),
        'aaaa':      sorted(wildcard_aaaa),
        'cnames':    sorted(wildcard_cname),
        'ttl':       ttl,
        'probes':    len(matched),
        'confirmed': confirmed,
        'sample':    sample_host,
    }

    # ---- Pretty log ----
    color = Fore.RED if confirmed else Fore.YELLOW
    ip_preview = result['ips'][:2] or result['aaaa'][:2] or result['cnames'][:2]
    prefix = "CONFIRMED" if confirmed else "POSSIBLE"
    print(color + f"[!] Wildcard DNS ({prefix}): *.{domain} "
                  f"[{wtype}] -> {ip_preview} "
                  f"TTL={ttl} hits={result['probes']}/{probes}")
    if confirmed:
        print(Fore.RED + f"    [!!] Wildcard confirmed via public resolvers (1.1.1.1/8.8.8.8)")
    if wildcard_cname:
        print(Fore.MAGENTA + f"    [!] Wildcard CNAME: {', '.join(sorted(wildcard_cname))}")

    return result

# =========================================================
# Deep DNS resolution
# =========================================================
import dns.rdatatype
import dns.resolver

def resolve_all(subdomain, include_extra=True):
    """
    Pro deep-DNS resolver.

    Resolves:
      Core   : A, AAAA, CNAME, NS, MX, TXT
      Extra  : SOA, CAA, SRV, NAPTR, PTR, DS  (when include_extra=True)

    Returns a structured dict:
      {
        'records': {
            'A':    [{'value': '1.2.3.4', 'ttl': 300}, ...],
            'MX':   [{'value': 'mail.example.com.', 'preference': 10, 'ttl': 300}, ...],
            'TXT':  [{'value': 'v=spf1 ...', 'ttl': 300}, ...],
            'CAA':  [{'flags': 0, 'tag': 'issue', 'value': 'letsencrypt.org', 'ttl': 300}, ...],
            ...
        },
        'summary': {
            'A': 2, 'AAAA': 0, 'CNAME': 1, ...
        },
        'ttl_min': 300,
        'ttl_max': 3600,
      }

    Backwards compatibility:
      - `out['A']` etc. still return a flat list of strings (legacy shape),
        kept for any caller that does `out[rtype]`.
      - `out['records']` and `out['summary']` are the new rich shapes.
    """

    CORE_TYPES  = ['A', 'AAAA', 'CNAME', 'NS', 'MX', 'TXT']
    EXTRA_TYPES = ['SOA', 'CAA', 'SRV', 'NAPTR', 'PTR', 'DS']

    all_types = CORE_TYPES + (EXTRA_TYPES if include_extra else [])

    out = {
        # Legacy flat lists (backwards-compatible)
        # e.g. out['A'] == ['1.2.3.4', '5.6.7.8']
        'records': {},
        'summary': {},
        'ttl_min': None,
        'ttl_max': None,
    }

    ttls = []

    for rtype in all_types:
        try:
            answers = RESOLVER.resolve(subdomain, rtype)
        except (
            dns.resolver.NXDOMAIN,
            dns.resolver.NoAnswer,
            dns.resolver.NoNameservers,
            dns.resolver.LifetimeTimeout,
            dns.exception.Timeout,
        ):
            continue
        except Exception:
            continue

        entries = []

        for rdata in answers:
            # ---- TTL capture ----
            try:
                ttl = int(answers.rrset.ttl)
                ttls.append(ttl)
            except Exception:
                ttl = None

            # ---- Per-type parsing ----
            if rtype == 'MX':
                entries.append({
                    'value':      str(rdata.exchange).lower().rstrip('.'),
                    'preference': int(rdata.preference),
                    'ttl':        ttl,
                })

            elif rtype == 'CAA':
                # rdata.flags, rdata.tag (bytes), rdata.value (bytes)
                try:
                    tag   = rdata.tag.decode()   if isinstance(rdata.tag, bytes)   else str(rdata.tag)
                    value = rdata.value.decode() if isinstance(rdata.value, bytes) else str(rdata.value)
                    entries.append({
                        'flags': int(rdata.flags),
                        'tag':   tag,
                        'value': value,
                        'ttl':   ttl,
                    })
                except Exception:
                    entries.append({'value': str(rdata), 'ttl': ttl})

            elif rtype == 'SOA':
                try:
                    entries.append({
                        'mname':   str(rdata.mname).lower().rstrip('.'),
                        'rname':   str(rdata.rname).lower().rstrip('.'),
                        'serial':  int(rdata.serial),
                        'refresh': int(rdata.refresh),
                        'retry':   int(rdata.retry),
                        'expire':  int(rdata.expire),
                        'minimum': int(rdata.minimum),
                        'ttl':     ttl,
                    })
                except Exception:
                    entries.append({'value': str(rdata), 'ttl': ttl})

            elif rtype == 'SRV':
                try:
                    entries.append({
                        'priority': int(rdata.priority),
                        'weight':   int(rdata.weight),
                        'port':     int(rdata.port),
                        'target':   str(rdata.target).lower().rstrip('.'),
                        'ttl':      ttl,
                    })
                except Exception:
                    entries.append({'value': str(rdata), 'ttl': ttl})

            elif rtype == 'NAPTR':
                try:
                    entries.append({
                        'order':       int(rdata.order),
                        'preference':  int(rdata.preference),
                        'flags':       rdata.flags.decode() if isinstance(rdata.flags, bytes) else str(rdata.flags),
                        'service':     rdata.service.decode() if isinstance(rdata.service, bytes) else str(rdata.service),
                        'regexp':      rdata.regexp.decode() if isinstance(rdata.regexp, bytes) else str(rdata.regexp),
                        'replacement': str(rdata.replacement).lower().rstrip('.'),
                        'ttl':         ttl,
                    })
                except Exception:
                    entries.append({'value': str(rdata), 'ttl': ttl})

            elif rtype == 'TXT':
                # Each TXT rdata may contain multiple character-strings — join them.
                try:
                    if hasattr(rdata, 'strings'):
                        val = b''.join(rdata.strings).decode('utf-8', errors='replace')
                    else:
                        val = str(rdata).strip('"')
                except Exception:
                    val = str(rdata).strip('"')
                entries.append({'value': val, 'ttl': ttl})

            elif rtype in ('CNAME', 'NS', 'PTR'):
                entries.append({
                    'value': str(rdata).lower().rstrip('.'),
                    'ttl':   ttl,
                })

            elif rtype == 'DS':
                try:
                    entries.append({
                        'key_tag':     int(rdata.key_tag),
                        'algorithm':   int(rdata.algorithm),
                        'digest_type': int(rdata.digest_type),
                        'digest':      rdata.digest.hex() if hasattr(rdata.digest, 'hex') else str(rdata.digest),
                        'ttl':         ttl,
                    })
                except Exception:
                    entries.append({'value': str(rdata), 'ttl': ttl})

            else:
                # A / AAAA / fallback
                entries.append({'value': str(rdata), 'ttl': ttl})

        if entries:
            out['records'][rtype] = entries
            out['summary'][rtype] = len(entries)

    # ---- Legacy flat lists so `out[rtype]` keeps working ----
    for rtype, entries in out['records'].items():
        out[rtype] = [
            e['value'] if isinstance(e, dict) else str(e)
            for e in entries
        ]

    # ---- TTL summary ----
    if ttls:
        out['ttl_min'] = min(ttls)
        out['ttl_max'] = max(ttls)

    return out

import dns.resolver
import dns.reversename
import dns.exception
import ipaddress

# ---------- Resolver pool (primary + public fallbacks) ----------
_FALLBACK_RESOLVERS = ['1.1.1.1', '8.8.8.8', '9.9.9.9']

# ---------- Lightweight in-memory caches ----------
_A_CACHE = {}          # subdomain -> {'ips': [...], 'ttl': int|None, 'via': str}
_PTR_CACHE = {}        # ip -> {'ptrs': [...], 'hostnames': [...], 'ttl': int|None, 'via': str}

def _make_resolver(nameservers=None):
    r = dns.resolver.Resolver(configure=(nameservers is None))
    if nameservers is not None:
        r.nameservers = nameservers
    r.timeout = 3
    r.lifetime = 3
    return r

def resolve_a(subdomain, use_cache=True, include_aaaa=False):
    """
    Pro forward resolver.

    - Uses the default RESOLVER first; on NXDOMAIN / NoAnswer / timeout,
      retries against public fallbacks (1.1.1.1, 8.8.8.8, 9.9.9.9) so a
      flaky local resolver doesn't hide a live host.
    - Captures TTL.
    - Optional AAAA fallback when A is absent (useful for IPv6-only hosts).
    - Caches results per subdomain for the duration of the scan.
    - Returns a list of IP strings (legacy shape) when `include_aaaa=False`,
      or a structured dict when `include_aaaa=True`.

    Legacy shape (default):
        ['1.2.3.4', '5.6.7.8']   or   []
    Structured shape:
        {
          'ips':    [...],        # A records
          'aaaa':   [...],        # AAAA records (if requested)
          'ttl':    int | None,
          'via':    'default' | '1.1.1.1' | ...
          'error':  None | str,
        }
    """
    if use_cache and subdomain in _A_CACHE and not include_aaaa:
        return _A_CACHE[subdomain]['ips']

    result = {
        'ips':   [],
        'aaaa':  [],
        'ttl':   None,
        'via':   None,
        'error': None,
    }

    # ---- Try default RESOLVER first ----
    try:
        ans = RESOLVER.resolve(subdomain, 'A')
        result['ips'] = [str(a) for a in ans]
        try:
            result['ttl'] = int(ans.rrset.ttl)
        except Exception:
            pass
        result['via'] = 'default'
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer,
            dns.resolver.NoNameservers, dns.exception.Timeout,
            dns.resolver.LifetimeTimeout) as e:
        result['error'] = type(e).__name__
    except Exception as e:
        result['error'] = f'{type(e).__name__}: {e}'

    # ---- Fallback to public resolvers if default didn't return IPs ----
    if not result['ips']:
        for ns in _FALLBACK_RESOLVERS:
            try:
                r = _make_resolver([ns])
                ans = r.resolve(subdomain, 'A')
                result['ips'] = [str(a) for a in ans]
                try:
                    result['ttl'] = int(ans.rrset.ttl)
                except Exception:
                    pass
                result['via'] = ns
                result['error'] = None
                break
            except Exception:
                continue

    # ---- Optional AAAA fallback ----
    if include_aaaa and not result['ips']:
        try:
            ans = RESOLVER.resolve(subdomain, 'AAAA')
            result['aaaa'] = [str(a) for a in ans]
            if result['aaaa']:
                result['via'] = result['via'] or 'default'
                result['error'] = None
        except Exception:
            pass

    # ---- Cache ----
    if use_cache and (result['ips'] or result['aaaa']):
        _A_CACHE[subdomain] = result

    return result if include_aaaa else result['ips']


def reverse_dns(ip, use_cache=True):
    """
    Pro reverse-DNS resolver.

    - Validates IP (IPv4/IPv6) before querying.
    - Falls back to public resolvers (1.1.1.1, 8.8.8.8, 9.9.9.9) if the
      default resolver doesn't return a PTR.
    - Captures TTL.
    - Returns a list of PTR hostnames (legacy shape) by default.
    - With `use_cache=True`, caches per IP across the scan.

    Return shape (legacy):
        ['host.example.com', ...]   or   []
    """
    if use_cache and ip in _PTR_CACHE:
        return _PTR_CACHE[ip]['ptrs']

    # ---- Validate IP ----
    try:
        ipaddress.ip_address(ip)
    except ValueError:
        return []

    ptrs = []
    ttl = None
    via = None

    try:
        rev = dns.reversename.from_address(ip)
    except Exception:
        return []

    # ---- Try default RESOLVER ----
    try:
        ans = RESOLVER.resolve(rev, 'PTR')
        ptrs = [str(r).lower().rstrip('.') for r in ans]
        try:
            ttl = int(ans.rrset.ttl)
        except Exception:
            pass
        via = 'default'
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer,
            dns.resolver.NoNameservers, dns.exception.Timeout,
            dns.resolver.LifetimeTimeout):
        pass
    except Exception:
        pass

    # ---- Fallback to public resolvers ----
    if not ptrs:
        for ns in _FALLBACK_RESOLVERS:
            try:
                r = _make_resolver([ns])
                ans = r.resolve(rev, 'PTR')
                ptrs = [str(x).lower().rstrip('.') for x in ans]
                try:
                    ttl = int(ans.rrset.ttl)
                except Exception:
                    pass
                via = ns
                break
            except Exception:
                continue

    if use_cache:
        _PTR_CACHE[ip] = {'ptrs': ptrs, 'ttl': ttl, 'via': via}

    return ptrs

# =========================================================
# Pro helpers: punycode / normalization / parked
# =========================================================
def normalize_host(host):
    """Lowercase, strip trailing dot, punycode-decode if needed."""
    h = host.lower().rstrip('.')
    try:
        h = h.encode('ascii').decode('idna')
    except Exception:
        pass
    return h

def is_parked_domain(res):
    """Detect parked / for-sale domain pages."""
    if not res or not res.text:
        return None
    body = res.text[:8000].lower()
    for pat in PARKED_PATTERNS:
        if re.search(pat, body):
            return pat
    return None

def resolve_a_with_info(subdomain):
    resolve_a(subdomain)                 # populate cache
    return _A_CACHE.get(subdomain, {})

# =========================================================
# CNAME chain walking (pro)
# =========================================================
import dns.resolver
import dns.exception

# Reuse the public fallback list from resolve_a's module section
_CNAME_FALLBACK_RESOLVERS = ['1.1.1.1', '8.8.8.8', '9.9.9.9']

def _cname_resolve_once(host, resolver=None):
    """
    Resolve one CNAME hop.
    Returns (target_str, ttl, via) or (None, None, None).
    Tries the given resolver first, then public fallbacks.
    """
    def _try(r, via_label):
        try:
            ans = r.resolve(host, 'CNAME')
            for rdata in ans:
                ttl = None
                try:
                    ttl = int(ans.rrset.ttl)
                except Exception:
                    pass
                return normalize_host(str(rdata.target)), ttl, via_label
        except Exception:
            return None, None, None
        return None, None, None

    primary = resolver or RESOLVER
    target, ttl, via = _try(primary, 'default')
    if target:
        return target, ttl, via

    # Fallback resolvers — catches transient/edge cases where the local
    # resolver returns NXDOMAIN but the authoritative still has the CNAME.
    for ns in _CNAME_FALLBACK_RESOLVERS:
        try:
            r = dns.resolver.Resolver(configure=False)
            r.nameservers = [ns]
            r.timeout = 3
            r.lifetime = 3
            target, ttl, _ = _try(r, ns)
            if target:
                return target, ttl, ns
        except Exception:
            continue
    return None, None, None


def _is_dangling_target(host):
    """
    Heuristic — is this hop target dangling (no A, no AAAA, no SOA)?
    Uses both default and public resolvers so we don't flag a target as
    dangling just because the local resolver is flaky.
    """
    def _has_any(r):
        for rt in ('A', 'AAAA', 'SOA'):
            try:
                if r.resolve(host, rt):
                    return True
            except Exception:
                continue
        return False

    if _has_any(RESOLVER):
        return False
    for ns in _CNAME_FALLBACK_RESOLVERS:
        try:
            r = dns.resolver.Resolver(configure=False)
            r.nameservers = [ns]
            r.timeout = 3
            r.lifetime = 3
            if _has_any(r):
                return False
        except Exception:
            continue
    return True


def walk_cname_chain(subdomain, max_hops=10, check_dangling=True):
    """
    Pro CNAME chain walker.

    Improvements over the original:
      - Resolver fallback on every hop (default → 1.1.1.1 → 8.8.8.8 → 9.9.9.9).
      - Explicit cycle detection — a CNAME that loops back is flagged, not
        silently truncated.
      - Per-hop TTL capture.
      - Per-hop "resolved via" tag (default / public resolver) — so you can
        see when the local resolver is lying about a dangling target.
      - Optional dangling-target detection: if a hop target has no A/AAAA/SOA
        on ANY resolver, it's flagged as dangling (high-value takeover signal).
      - Safe when max_hops is hit — final target returned with a truncation flag.
      - Returns a structured dict (backwards-compatible tuple also provided).

    Returns:
        (chain, final_host, meta)

      chain      : list of dicts
                   [{'from': 'a.example.com',
                     'to':   'b.cloud.net',
                     'ttl':  300,
                     'via':  'default',
                     'dangling': False}, ...]
      final_host : last resolved hostname (or original if no CNAME at all)
      meta       : {
                      'hops':       int,
                      'cycle':      bool,
                      'truncated':  bool,
                      'dangling':   [...],   # list of dangling targets in the chain
                      'final_dangling': bool,
                      'final_registrable': dict | None,
                   }
    """

    chain = []
    current = normalize_host(subdomain)
    visited = set()
    cycle = False
    truncated = False
    dangling_hits = []

    for hop_idx in range(max_hops):
        if current in visited:
            cycle = True
            break
        visited.add(current)

        target, ttl, via = _cname_resolve_once(current)

        # No further CNAME — end of chain
        if not target:
            break

        # Self-CNAME (broken config) — treat as cycle
        if target == current:
            cycle = True
            chain.append({
                'from':     current,
                'to':       target,
                'ttl':      ttl,
                'via':      via,
                'dangling': False,
                'note':     'self-cname (cycle)',
            })
            break

        # Per-hop dangling check (optional — off makes the walk faster)
        dangling = False
        if check_dangling:
            dangling = _is_dangling_target(target)
            if dangling:
                dangling_hits.append(target)

        chain.append({
            'from':     current,
            'to':       target,
            'ttl':      ttl,
            'via':      via,
            'dangling': dangling,
        })

        # Next hop
        current = target

    else:
        # for-else: loop ran full `max_hops` without breaking → truncated
        truncated = True

    # ---- Final target dangling check ----
    final_dangling = False
    final_registrable = None
    if check_dangling and current:
        final_dangling = _is_dangling_target(current)
        if final_dangling and current not in dangling_hits:
            dangling_hits.append(current)
        # Registrable check is optional — only call it if we found something
        if final_dangling:
            try:
                final_registrable = check_registrable(current)
            except Exception:
                final_registrable = None

    meta = {
        'hops':             len(chain),
        'cycle':            cycle,
        'truncated':        truncated,
        'dangling':         dangling_hits,
        'final_dangling':   final_dangling,
        'final_registrable': final_registrable,
    }

    # ---- Pretty log ----
    if chain:
        path = ' -> '.join([h['to'] for h in chain])
        print(Fore.MAGENTA + f"    [N] CNAME chain ({len(chain)} hop): {subdomain} -> {path}")
        for h in chain:
            if h.get('dangling'):
                print(Fore.RED + f"        [!] dangling at hop: {h['to']}")
            if h.get('via') and h['via'] != 'default':
                print(Fore.YELLOW + f"        [~] hop resolved via fallback: {h['via']}")
        if cycle:
            print(Fore.RED + f"        [!] CNAME cycle detected in chain")
        if truncated:
            print(Fore.YELLOW + f"        [~] chain truncated at {max_hops} hops")

    return chain, current, meta
                            
def check_cname_takeover(subdomain):
    chain, final, _meta = walk_cname_chain(subdomain)
    for hop in chain:
        cname = hop['to']
        _pattern, service = match_cloud_service(cname)
        if service:
            return cname, service, chain
    return None, None, chain

# =========================================================
# Pro: CNAME chain registrability check
# =========================================================
def check_registrable(host, use_fallback=True):
    """
    Pro registrability / dangling check.

    A host is considered DANGLING when it has no A, AAAA, SOA, MX, TXT and
    no usable NS — i.e. the registrant/owner has effectively abandoned the
    name. A host is considered REGISTERED-but-empty when SOA exists but no
    A/AAAA (the zone is live, just has no service). A host is LIVE when A
    or AAAA resolves.

    Improvements over the original:
      - Public resolver fallback (1.1.1.1 / 8.8.8.8 / 9.9.9.9) so a flaky
        local resolver doesn't produce false "dangling" positives.
      - AAAA coverage (IPv6-only hosts).
      - MX, TXT, CNAME coverage — many dangling checks ignore MX/TXT which
        can keep a zone "live" for email.
      - Explicit classification: 'live' | 'registered' | 'dangling' |
        'nxdomain' | 'error'.
      - Records TTL for A / SOA.
      - Distinguishes "no answer" (empty zone) from "NXDOMAIN"
        (domain doesn't exist at all — strongest dangling signal).

    Returns:
        {
          'host':         str,
          'classification': 'live' | 'registered' | 'dangling' | 'nxdomain' | 'error',
          'dangling':     bool,
          'a':            [...],
          'aaaa':         [...],
          'ns':           [...],
          'soa':          bool,
          'mx':           [...],
          'txt':          [...],
          'cname':        [...],
          'ttl_a':        int | None,
          'ttl_soa':      int | None,
          'via':          'default' | '1.1.1.1' | ...,   # which resolver answered
          'errors':       [...],                          # per-record error strings
        }
    """

    out = {
        'host':           host,
        'classification': 'unknown',
        'dangling':       True,
        'a':              [],
        'aaaa':           [],
        'ns':             [],
        'soa':            False,
        'mx':             [],
        'txt':            [],
        'cname':          [],
        'ttl_a':          None,
        'ttl_soa':        None,
        'via':            None,
        'errors':         [],
    }

    def _query(resolver, via_label):
        """Query all relevant types against one resolver. Fills out + returns True if anything resolved."""
        any_answer = False
        nxdomain = False

        # ---- A ----
        try:
            ans = resolver.resolve(host, 'A')
            out['a'] = [str(x) for x in ans]
            try:
                out['ttl_a'] = int(ans.rrset.ttl)
            except Exception:
                pass
            any_answer = True
        except dns.resolver.NXDOMAIN:
            nxdomain = True
        except (dns.resolver.NoAnswer, dns.resolver.NoNameservers,
                dns.exception.Timeout, dns.resolver.LifetimeTimeout):
            pass
        except Exception as e:
            out['errors'].append(f'A: {type(e).__name__}')

        # ---- AAAA ----
        try:
            ans = resolver.resolve(host, 'AAAA')
            out['aaaa'] = [str(x) for x in ans]
            any_answer = True
        except dns.resolver.NXDOMAIN:
            nxdomain = True
        except Exception:
            pass

        # ---- CNAME (chain target — cheap but useful) ----
        try:
            ans = resolver.resolve(host, 'CNAME')
            out['cname'] = [str(x).lower().rstrip('.') for x in ans]
            any_answer = True
        except dns.resolver.NXDOMAIN:
            nxdomain = True
        except Exception:
            pass

        # ---- NS ----
        try:
            ans = resolver.resolve(host, 'NS')
            out['ns'] = [str(x).lower().rstrip('.') for x in ans]
            any_answer = True
        except dns.resolver.NXDOMAIN:
            nxdomain = True
        except Exception:
            pass

        # ---- SOA ----
        try:
            ans = resolver.resolve(host, 'SOA')
            out['soa'] = True
            try:
                out['ttl_soa'] = int(ans.rrset.ttl)
            except Exception:
                pass
            any_answer = True
        except dns.resolver.NXDOMAIN:
            nxdomain = True
        except Exception:
            pass

        # ---- MX ----
        try:
            ans = resolver.resolve(host, 'MX')
            out['mx'] = [str(x.exchange).lower().rstrip('.') for x in ans]
            any_answer = True
        except dns.resolver.NXDOMAIN:
            nxdomain = True
        except Exception:
            pass

        # ---- TXT ----
        try:
            ans = resolver.resolve(host, 'TXT')
            out['txt'] = [str(x).strip('"') for x in ans]
            any_answer = True
        except dns.resolver.NXDOMAIN:
            nxdomain = True
        except Exception:
            pass

        return any_answer, nxdomain

    # ---- Try default resolver first ----
    any_answer, nxdomain = _query(RESOLVER, 'default')
    if any_answer:
        out['via'] = 'default'

    # ---- Fallback to public resolvers if nothing answered or NXDOMAIN ----
    if not any_answer and use_fallback:
        for ns in _FALLBACK_RESOLVERS:
            try:
                r = _make_resolver([ns])
                any_answer, nxdomain = _query(r, ns)
                if any_answer:
                    out['via'] = ns
                    break
            except Exception:
                continue

    # ---- Classification ----
    if out['a'] or out['aaaa']:
        out['classification'] = 'live'
        out['dangling'] = False
    elif out['cname']:
        # Has a CNAME but no IP — target may be dangling (caller walks chain)
        out['classification'] = 'registered'
        out['dangling'] = False
    elif out['soa'] or out['ns'] or out['mx'] or out['txt']:
        # Zone exists but no A/AAAA — registered, not live
        out['classification'] = 'registered'
        out['dangling'] = False
    elif any_answer:
        # Something resolved, but none of the above — treat as registered
        out['classification'] = 'registered'
        out['dangling'] = False
    elif nxdomain:
        # Domain literally does not exist → strongest dangling signal
        out['classification'] = 'nxdomain'
        out['dangling'] = True
    elif out['errors']:
        # Couldn't determine — treat as dangling conservatively
        out['classification'] = 'error'
        out['dangling'] = True
    else:
        # No answer from any resolver → dangling
        out['classification'] = 'dangling'
        out['dangling'] = True

    return out


# =========================================================
# Pro: parent walking with root detection
# =========================================================
def find_registrable_root(host):
    """
    Find the registrable domain (eTLD+1) for a host.

    Uses the public-suffix-style heuristic: try progressively shorter
    suffixes until one has an SOA/NS answer — that's the closest zone root.
    Falls back to the last 2 labels if nothing answers.

    Examples:
      'a.b.example.com'  -> 'example.com'
      'x.y.example.co.uk' -> 'example.co.uk'
      'mail.example.org' -> 'example.org'
    """
    if not host:
        return host
    labels = host.rstrip('.').split('.')
    if len(labels) <= 2:
        return host

    # Walk from longest possible root down to 2 labels
    for i in range(1, len(labels) - 1):
        candidate = '.'.join(labels[i:])
        # A real zone root will have SOA or NS
        try:
            RESOLVER.resolve(candidate, 'SOA')
            return candidate
        except Exception:
            pass
        try:
            RESOLVER.resolve(candidate, 'NS')
            return candidate
        except Exception:
            pass

    # Fallback — last 2 labels
    return '.'.join(labels[-2:])


def walk_up_parents(host, domain=None, max_levels=5, include_root=True):
    """
    Pro parent-zone walker.

    Walks up the label hierarchy from `host` toward `domain` (or the
    auto-detected registrable root) checking each intermediate zone for
    dangling status.

    Improvements over the original:
      - `domain` is optional — auto-detects registrable root if not passed.
      - Only walks within the target domain (never touches unrelated zones).
      - Records full per-parent metadata including the classification
        (live / registered / dangling / nxdomain) and the resolver used.
      - Distinguishes "dangling" from "NXDOMAIN" for higher-signal findings.
      - Optional `include_root=True` includes the final domain itself
        (useful — root is often the most interesting).

    Returns a list of dicts sorted from closest-parent → root:
        [
          {
            'parent':         'b.example.com',
            'classification': 'dangling' | 'nxdomain' | 'live' | 'registered',
            'dangling':       True | False,
            'status':         { ...full check_registrable dict... },
          },
          ...
        ]
    """
    if not host:
        return []

    host = host.lower().rstrip('.')
    if domain is None:
        domain = find_registrable_root(host)
    else:
        domain = domain.lower().rstrip('.')

    labels = host.split('.')
    domain_labels = domain.split('.')

    results = []

    # Host must be a subdomain of domain
    if not host.endswith(domain):
        return results
    if len(labels) <= len(domain_labels):
        return results

    # How many levels ABOVE host can we go before hitting domain?
    steps = len(labels) - len(domain_labels)

    for i in range(1, steps + 1):
        parent = '.'.join(labels[i:])

        # Never walk above the domain
        if parent == domain:
            # Root itself
            if include_root:
                r = check_registrable(parent)
                if r['dangling']:
                    results.append({
                        'parent':         parent,
                        'classification': r['classification'],
                        'dangling':       True,
                        'status':         r,
                        'is_root':        True,
                    })
            break

        if not parent.endswith('.' + domain):
            break

        r = check_registrable(parent)
        if r['dangling']:
            results.append({
                'parent':         parent,
                'classification': r['classification'],
                'dangling':       True,
                'status':         r,
                'is_root':        False,
            })

        if len(results) >= max_levels:
            break

    return results
                          
# =========================================================
# Pro: NS delegation takeover
# =========================================================
def check_ns_delegation(subdomain, use_fallback=True):
    """
    Pro NS-delegation takeover check.

    A subdomain that has its OWN NS records is delegated to a separate
    nameserver set. If any of those NS hosts no longer resolve (NXDOMAIN,
    no A/AAAA, no CNAME, no SOA), the delegated zone is effectively
    unclaimed — anyone who registers that NS host controls the subdomain's
    entire DNS (including its A, MX, TXT, CAA …).

    Improvements over the original:
      - Public resolver fallback for BOTH the NS query and each NS host
        check — catches transient flakiness that would produce false
        dangling positives/negatives.
      - A + AAAA + CNAME coverage per NS host — an NS pointing at a
        CNAME-only host is still live (some registrars allow it).
      - Per-NS classification (live / dangling / nxdomain / error).
      - Registrability confirmation: for each dangling NS, verifies the
        host is actually registrable (not just temporarily unreachable).
      - Nameserver IP capture (informational).
      - Returns structured dict with both the flat 'dangling' list
        (backwards-compatible) AND the rich per-NS details.

    Returns:
        {
          'nameservers': [...],           # raw NS hostnames
          'dangling':    [...],           # legacy: list of dangling NS hosts
          'nxdomain':    [...],           # subset: NS hosts that NXDOMAIN
          'details': [                    # per-NS enrichment
              {'ns': 'ns1.old.com',
               'classification': 'nxdomain' | 'dangling' | 'live' | 'error',
               'dangling': True | False,
               'a': [...], 'aaaa': [...], 'cname': [...],
               'ips': [...], 'ptr': {...},
               'registrable': {...} | None,
               'via': 'default' | '1.1.1.1' | ...},
              ...
          ],
          'via': 'default' | '1.1.1.1' | ...,   # which resolver answered NS
        }

    Returns None if the subdomain has no NS records (no delegation).
    """
    if not subdomain:
        return None

    # ---- Step 1: get NS records (default → fallback) ----
    nss = []
    via = None
    try:
        nss = [normalize_host(str(a.target)) for a in RESOLVER.resolve(subdomain, 'NS')]
        via = 'default'
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        pass
    except Exception:
        pass

    if not nss and use_fallback:
        for ns_resolver in _FALLBACK_RESOLVERS:
            try:
                r = _make_resolver([ns_resolver])
                nss = [normalize_host(str(a.target)) for a in r.resolve(subdomain, 'NS')]
                via = ns_resolver
                break
            except Exception:
                continue

    if not nss:
        return None  # no NS delegation

    # ---- Step 2: check each NS host ----
    def _classify_ns(ns_host):
        detail = {
            'ns':             ns_host,
            'classification': 'unknown',
            'dangling':       True,
            'a':              [],
            'aaaa':           [],
            'cname':          [],
            'ips':            [],
            'ptr':            {},
            'registrable':    None,
            'via':            None,
            'error':          None,
        }

        def _try_query(resolver, via_label):
            """Query A, AAAA, CNAME for the NS host. Fills detail."""
            any_answer = False
            nxdomain = False

            # A
            try:
                ans = resolver.resolve(ns_host, 'A')
                detail['a'] = [str(x) for x in ans]
                detail['ips'] = detail['a'][:]
                any_answer = True
            except dns.resolver.NXDOMAIN:
                nxdomain = True
            except Exception:
                pass

            # AAAA
            try:
                ans = resolver.resolve(ns_host, 'AAAA')
                detail['aaaa'] = [str(x) for x in ans]
                if not detail['ips']:
                    detail['ips'] = detail['aaaa'][:]
                any_answer = True
            except dns.resolver.NXDOMAIN:
                nxdomain = True
            except Exception:
                pass

            # CNAME (some NS hosts are CNAMEs — still live)
            try:
                ans = resolver.resolve(ns_host, 'CNAME')
                detail['cname'] = [str(x).lower().rstrip('.') for x in ans]
                any_answer = True
            except dns.resolver.NXDOMAIN:
                nxdomain = True
            except Exception:
                pass

            return any_answer, nxdomain

        # Try default
        any_answer, nxdomain = _try_query(RESOLVER, 'default')
        if any_answer:
            detail['via'] = 'default'

        # Fallback
        if not any_answer and use_fallback:
            for ns_resolver in _FALLBACK_RESOLVERS:
                try:
                    r = _make_resolver([ns_resolver])
                    any_answer, nxdomain = _try_query(r, ns_resolver)
                    if any_answer:
                        detail['via'] = ns_resolver
                        break
                except Exception:
                    continue

        # Classify
        if detail['a'] or detail['aaaa'] or detail['cname']:
            detail['classification'] = 'live'
            detail['dangling'] = False
        elif nxdomain:
            detail['classification'] = 'nxdomain'
            detail['dangling'] = True
        elif any_answer:
            detail['classification'] = 'live'
            detail['dangling'] = False
        else:
            detail['classification'] = 'dangling'
            detail['dangling'] = True

        # PTR enrichment for live NS
        if detail['ips']:
            for ip in detail['ips'][:2]:
                ptr = reverse_dns(ip)
                if ptr:
                    detail['ptr'][ip] = ptr

        # Registrability confirmation for dangling NS
        if detail['dangling']:
            try:
                detail['registrable'] = check_registrable(ns_host)
            except Exception:
                detail['registrable'] = None

        return detail

    details = []
    dangling_list = []
    nxdomain_list = []

    for ns_host in nss:
        d = _classify_ns(ns_host)
        details.append(d)
        if d['dangling']:
            dangling_list.append(ns_host)
            if d['classification'] == 'nxdomain':
                nxdomain_list.append(ns_host)

    return {
        'nameservers': nss,
        'dangling':    dangling_list,          # legacy field
        'nxdomain':    nxdomain_list,
        'details':     details,
        'via':         via,
    }


# =========================================================
# Pro: MX takeover
# =========================================================
def check_mx_takeover(subdomain, use_fallback=True):
    """
    Pro MX takeover check.

    If a subdomain has MX records pointing at hosts that no longer resolve,
    anyone who registers those hosts can **receive all email** for the
    subdomain — password resets, contact-form submissions, notifications,
    SPF/DMARC reports. Often higher impact than web takeover.

    Improvements over the original:
      - Public resolver fallback for both MX query and per-MX host check.
      - A + AAAA + CNAME coverage per MX host.
      - Per-MX classification (live / dangling / nxdomain / error).
      - MX preference + IP + PTR enrichment.
      - Registrability confirmation for dangling MX hosts.
      - Structured return: legacy flat list `hits` PLUS rich details.

    Returns:
        [
          {
            'mx':             'mx1.old.com',
            'preference':     10,
            'classification': 'nxdomain' | 'dangling' | 'live' | 'error',
            'dangling':       True | False,
            'a':              [...],
            'aaaa':           [...],
            'cname':          [...],
            'ips':            [...],
            'ptr':            {...},
            'registrable':    {...} | None,
            'via':            'default' | '1.1.1.1' | ...,
          },
          ...
        ]

    Note: returns ONLY dangling hits (matching legacy behavior).
    For full enrichment of every MX (including live), use `check_mx_full()`.
    Returns None when there are no dangling MX hosts (or no MX records at all).
    """
    if not subdomain:
        return None

    # ---- Step 1: get MX records (default → fallback) ----
    mx_records = []
    try:
        answers = RESOLVER.resolve(subdomain, 'MX')
        for rdata in answers:
            mx_records.append({
                'host':       normalize_host(str(rdata.exchange)),
                'preference': int(rdata.preference),
            })
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        pass
    except Exception:
        pass

    if not mx_records and use_fallback:
        for ns_resolver in _FALLBACK_RESOLVERS:
            try:
                r = _make_resolver([ns_resolver])
                answers = r.resolve(subdomain, 'MX')
                for rdata in answers:
                    mx_records.append({
                        'host':       normalize_host(str(rdata.exchange)),
                        'preference': int(rdata.preference),
                    })
                if mx_records:
                    break
            except Exception:
                continue

    if not mx_records:
        return None

    # Sort by preference (lower = higher priority)
    mx_records.sort(key=lambda x: x['preference'])

    # ---- Step 2: check each MX host ----
    def _classify_mx(mx):
        detail = {
            'mx':             mx['host'],
            'preference':     mx['preference'],
            'classification': 'unknown',
            'dangling':       True,
            'a':              [],
            'aaaa':           [],
            'cname':          [],
            'ips':            [],
            'ptr':            {},
            'registrable':    None,
            'via':            None,
        }

        def _try_query(resolver, via_label):
            any_answer = False
            nxdomain = False

            # A
            try:
                ans = resolver.resolve(mx['host'], 'A')
                detail['a'] = [str(x) for x in ans]
                detail['ips'] = detail['a'][:]
                any_answer = True
            except dns.resolver.NXDOMAIN:
                nxdomain = True
            except Exception:
                pass

            # AAAA
            try:
                ans = resolver.resolve(mx['host'], 'AAAA')
                detail['aaaa'] = [str(x) for x in ans]
                if not detail['ips']:
                    detail['ips'] = detail['aaaa'][:]
                any_answer = True
            except dns.resolver.NXDOMAIN:
                nxdomain = True
            except Exception:
                pass

            # CNAME (MX CNAMEs are technically illegal per RFC 2181 but exist)
            try:
                ans = resolver.resolve(mx['host'], 'CNAME')
                detail['cname'] = [str(x).lower().rstrip('.') for x in ans]
                any_answer = True
            except dns.resolver.NXDOMAIN:
                nxdomain = True
            except Exception:
                pass

            return any_answer, nxdomain

        # Try default
        any_answer, nxdomain = _try_query(RESOLVER, 'default')
        if any_answer:
            detail['via'] = 'default'

        # Fallback
        if not any_answer and use_fallback:
            for ns_resolver in _FALLBACK_RESOLVERS:
                try:
                    r = _make_resolver([ns_resolver])
                    any_answer, nxdomain = _try_query(r, ns_resolver)
                    if any_answer:
                        detail['via'] = ns_resolver
                        break
                except Exception:
                    continue

        # Classify
        if detail['a'] or detail['aaaa'] or detail['cname']:
            detail['classification'] = 'live'
            detail['dangling'] = False
        elif nxdomain:
            detail['classification'] = 'nxdomain'
            detail['dangling'] = True
        elif any_answer:
            detail['classification'] = 'live'
            detail['dangling'] = False
        else:
            detail['classification'] = 'dangling'
            detail['dangling'] = True

        # PTR enrichment for live MX
        if detail['ips']:
            for ip in detail['ips'][:2]:
                ptr = reverse_dns(ip)
                if ptr:
                    detail['ptr'][ip] = ptr

        # Registrability confirmation for dangling MX
        if detail['dangling']:
            try:
                detail['registrable'] = check_registrable(mx['host'])
            except Exception:
                detail['registrable'] = None

        return detail

    dangling_details = []
    for mx in mx_records:
        d = _classify_mx(mx)
        if d['dangling']:
            dangling_details.append(d)

    return dangling_details or None


# =========================================================
# Pro: full MX inventory (all MX, live + dangling)
# =========================================================
def check_mx_full(subdomain, use_fallback=True):
    """
    Full MX inventory — returns every MX host with full enrichment,
    regardless of dangling status.

    Useful for the report's per-subdomain MX section (with IPs, PTRs,
    classifications) instead of just a dangling-hits list.

    Returns: list of enriched MX detail dicts (same shape as
    check_mx_takeover's per-MX entries). Empty list if no MX records.
    """
    if not subdomain:
        return []

    mx_records = []
    try:
        answers = RESOLVER.resolve(subdomain, 'MX')
        for rdata in answers:
            mx_records.append({
                'host':       normalize_host(str(rdata.exchange)),
                'preference': int(rdata.preference),
            })
    except Exception:
        pass

    if not mx_records and use_fallback:
        for ns_resolver in _FALLBACK_RESOLVERS:
            try:
                r = _make_resolver([ns_resolver])
                answers = r.resolve(subdomain, 'MX')
                for rdata in answers:
                    mx_records.append({
                        'host':       normalize_host(str(rdata.exchange)),
                        'preference': int(rdata.preference),
                    })
                if mx_records:
                    break
            except Exception:
                continue

    if not mx_records:
        return []

    mx_records.sort(key=lambda x: x['preference'])

    results = []
    for mx in mx_records:
        detail = {
            'mx':             mx['host'],
            'preference':     mx['preference'],
            'classification': 'unknown',
            'dangling':       False,
            'a':              [],
            'aaaa':           [],
            'cname':          [],
            'ips':            [],
            'ptr':            {},
            'registrable':    None,
        }
        try:
            ans = RESOLVER.resolve(mx['host'], 'A')
            detail['a'] = [str(x) for x in ans]
            detail['ips'] = detail['a'][:]
            detail['classification'] = 'live'
        except dns.resolver.NXDOMAIN:
            detail['classification'] = 'nxdomain'
            detail['dangling'] = True
        except Exception:
            detail['classification'] = 'dangling'
            detail['dangling'] = True

        if detail['ips']:
            for ip in detail['ips'][:2]:
                ptr = reverse_dns(ip)
                if ptr:
                    detail['ptr'][ip] = ptr

        results.append(detail)
    return results

# =========================================================
# Pro: TXT verification inheritance
# =========================================================
import re as _re

# Provider-specific token extractors — pulls the actual verification token
# from the TXT value so the caller can correlate across assets / domains.
# Every pattern must have exactly one capture group around the token.
_VERIFICATION_TOKEN_EXTRACTORS = {
    # ---- Major platforms ----
    'Google':      r'google-site-verification=([A-Za-z0-9_-]+)',
    'Microsoft':   r'msvalidate\.01=([A-Za-z0-9]+)',
    'Facebook':    r'facebook-domain-verification=([A-Za-z0-9]+)',
    'Atlassian':   r'atlassian-domain-verification=([A-Za-z0-9_/-]+)',
    'DocuSign':    r'docusign=([A-Za-z0-9_-]+)',
    'Apple':       r'apple-domain-verification=([A-Za-z0-9]+)',
    'Shopify':     r'shopify-verification=([A-Za-z0-9]+)',
    'Stripe':      r'stripe-verification=([A-Za-z0-9]+)',
    'Slack':       r'slack-domain-verification=([A-Za-z0-9]+)',
    'Zoom':        r'zoom-verification=([A-Za-z0-9_-]+)',
    'Dropbox':     r'dropbox-domain-verification=([A-Za-z0-9]+)',
    'Adobe':       r'adobe-idp-site-verification=([A-Za-z0-9_-]+)',
    'Amazon':      r'amazonses=([A-Za-z0-9+/=]+)',
    'SendGrid':    r'sg-domain-verification=([A-Za-z0-9_-]+)',
    'Mailgun':     r'mailgun-domain-verification=([A-Za-z0-9_-]+)',
    'Braze':       r'braze-domain-verification=([A-Za-z0-9_-]+)',
    'Onelogin':    r'onelogin-domain-verification=([A-Za-z0-9_-]+)',
    'Datadog':     r'datadog-domain-verification=([A-Za-z0-9_-]+)',
    'PagerDuty':   r'pagerduty-domain-verification=([A-Za-z0-9_-]+)',
    'Zendesk':     r'zendesk-verification=([A-Za-z0-9]+)',

    # ---- CDN / hosting / infrastructure ----
    'Cloudflare':  r'cloudflare-verification=([A-Za-z0-9_-]+)',
    'Fastly':      r'fastly-domain-verification=([A-Za-z0-9_-]+)',
    'Akamai':      r'akamai-verification=([A-Za-z0-9_-]+)',
    'Netlify':     r'netlify-verification=([A-Za-z0-9_-]+)',
    'Vercel':      r'vercel-verification=([A-Za-z0-9_-]+)',
    'Heroku':      r'heroku-domain-verification=([A-Za-z0-9_-]+)',
    'DigitalOcean': r'digitalocean-verification=([A-Za-z0-9_-]+)',
    'Render':      r'render-verification=([A-Za-z0-9_-]+)',
    'Railway':     r'railway-verification=([A-Za-z0-9_-]+)',
    'Fly.io':      r'fly-verification=([A-Za-z0-9_-]+)',
    'GitLab':      r'gitlab-pages-verification-code=([A-Za-z0-9_-]+)',
    'Bitbucket':   r'bitbucket-verification=([A-Za-z0-9_-]+)',
    'ReadTheDocs': r'readthedocs-verification=([A-Za-z0-9_-]+)',
    'Firebase':    r'firebase-verification=([A-Za-z0-9_-]+)',
    'Google Cloud': r'google-cloud-verification=([A-Za-z0-9_-]+)',
    'Azure':       r'azure-verification=([A-Za-z0-9_-]+)',
    'AWS':         r'aws-verification=([A-Za-z0-9_-]+)',
    'CloudFront':  r'cloudfront-verification=([A-Za-z0-9_-]+)',
    'Sucuri':      r'sucuri-verification=([A-Za-z0-9_-]+)',
    'Imperva':     r'imperva-verification=([A-Za-z0-9_-]+)',

    # ---- SaaS / productivity ----
    'HubSpot':     r'hubspot-developer-verification=([A-Za-z0-9_-]+)',
    'Salesforce':  r'salesforce-verification=([A-Za-z0-9_-]+)',
    'Marketo':     r'marketo-verification=([A-Za-z0-9_-]+)',
    'Mailchimp':   r'mailchimp-domain-verification=([A-Za-z0-9_-]+)',
    'Klaviyo':     r'klaviyo-site-verification=([A-Za-z0-9_-]+)',
    'Segment':     r'segment-site-verification=([A-Za-z0-9_-]+)',
    'Intercom':    r'intercom-domain-verification=([A-Za-z0-9_-]+)',
    'Freshdesk':   r'freshdesk-verification=([A-Za-z0-9_-]+)',
    'Statuspage':  r'statuspage-domain-verification=([A-Za-z0-9_-]+)',
    'Unbounce':    r'unbounce-verification=([A-Za-z0-9_-]+)',
    'Wix':         r'wix-site-verification=([A-Za-z0-9_-]+)',
    'Squarespace': r'squarespace-site-verification=([A-Za-z0-9_-]+)',
    'Weebly':      r'weebly-verification=([A-Za-z0-9_-]+)',
    'Webflow':     r'webflow-verification=([A-Za-z0-9_-]+)',
    'Ghost':       r'ghost-verification=([A-Za-z0-9_-]+)',
    'WordPress':   r'wordpress-verification=([A-Za-z0-9_-]+)',
    'Shopify Plus': r'shopify-plus-verification=([A-Za-z0-9_-]+)',
    'BigCommerce': r'bigcommerce-verification=([A-Za-z0-9_-]+)',
    'Magento':     r'magento-verification=([A-Za-z0-9_-]+)',
    'WooCommerce': r'woocommerce-verification=([A-Za-z0-9_-]+)',

    # ---- Communications / email ----
    'Twilio':      r'twilio-domain-verification=([A-Za-z0-9_-]+)',
    'Nexmo':       r'nexmo-verification=([A-Za-z0-9_-]+)',
    'Plivo':       r'plivo-verification=([A-Za-z0-9_-]+)',
    'MessageBird': r'messagebird-verification=([A-Za-z0-9_-]+)',
    'Bandwidth':   r'bandwidth-verification=([A-Za-z0-9_-]+)',
    'Sinch':       r'sinch-verification=([A-Za-z0-9_-]+)',
    'Postmark':    r'postmark-verification=([A-Za-z0-9_-]+)',
    'SparkPost':   r'sparkpost-verification=([A-Za-z0-9_-]+)',
    'Mandrill':    r'mandrill-verification=([A-Za-z0-9_-]+)',
    'Constant Contact': r'constantcontact-verification=([A-Za-z0-9_-]+)',
    'Campaign Monitor': r'createsend-verification=([A-Za-z0-9_-]+)',
    'Mailjet':     r'mailjet-verification=([A-Za-z0-9_-]+)',
    'Brevo':       r'brevo-verification=([A-Za-z0-9_-]+)',
    'Elastic Email': r'elasticemail-verification=([A-Za-z0-9_-]+)',
    'SMTP2GO':     r'smtp2go-verification=([A-Za-z0-9_-]+)',
    'MailerSend':  r'mailersend-verification=([A-Za-z0-9_-]+)',
    'Resend':      r'resend-verification=([A-Za-z0-9_-]+)',
    'ProtonMail':  r'protonmail-verification=([A-Za-z0-9_-]+)',
    'Fastmail':    r'fastmail-verification=([A-Za-z0-9_-]+)',
    'Zoho':        r'zoho-verification=([A-Za-z0-9_-]+)',

    # ---- Social / media ----
    'Twitter':     r'twitter-verification=([A-Za-z0-9_-]+)',
    'TikTok':      r'tiktok-verification=([A-Za-z0-9_-]+)',
    'LinkedIn':    r'linkedin-verification=([A-Za-z0-9_-]+)',
    'Pinterest':   r'pinterest-site-verification=([A-Za-z0-9_-]+)',
    'Snapchat':    r'snapchat-verification=([A-Za-z0-9_-]+)',
    'Reddit':      r'reddit-verification=([A-Za-z0-9_-]+)',
    'Quora':       r'quora-verification=([A-Za-z0-9_-]+)',
    'Medium':      r'medium-verification=([A-Za-z0-9_-]+)',
    'Substack':    r'substack-verification=([A-Za-z0-9_-]+)',
    'Tumblr':      r'tumblr-verification=([A-Za-z0-9_-]+)',
    'Mastodon':    r'mastodon-verification=([A-Za-z0-9_-]+)',
    'Bluesky':     r'bluesky-verification=([A-Za-z0-9_-]+)',
    'Threads':     r'threads-verification=([A-Za-z0-9_-]+)',
    'YouTube':     r'youtube-verification=([A-Za-z0-9_-]+)',
    'Vimeo':       r'vimeo-site-verification=([A-Za-z0-9_-]+)',
    'Twitch':      r'twitch-verification=([A-Za-z0-9_-]+)',
    'Spotify':     r'spotify-verification=([A-Za-z0-9_-]+)',
    'SoundCloud':  r'soundcloud-verification=([A-Za-z0-9_-]+)',
    'Deezer':      r'deezer-verification=([A-Za-z0-9_-]+)',
    'Patreon':     r'patreon-verification=([A-Za-z0-9_-]+)',

    # ---- Security / observability / devtools ----
    'Sentry':      r'sentry-verification=([A-Za-z0-9_-]+)',
    'New Relic':   r'newrelic-verification=([A-Za-z0-9_-]+)',
    'Splunk':      r'splunk-verification=([A-Za-z0-9_-]+)',
    'Sumo Logic':  r'sumologic-verification=([A-Za-z0-9_-]+)',
    'Elastic':     r'elastic-verification=([A-Za-z0-9_-]+)',
    'MongoDB Atlas': r'mongodb-site-verification=([A-Za-z0-9_-]+)',
    'Auth0':       r'auth0-verification=([A-Za-z0-9_-]+)',
    'Okta':        r'okta-verification=([A-Za-z0-9_-]+)',
    'Duo':         r'duo-verification=([A-Za-z0-9_-]+)',
    'Ping Identity': r'ping-verification=([A-Za-z0-9_-]+)',
    'JumpCloud':   r'jumpcloud-verification=([A-Za-z0-9_-]+)',
    'CyberArk':    r'cyberark-verification=([A-Za-z0-9_-]+)',
    'Qualys':      r'qualys-verification=([A-Za-z0-9_-]+)',
    'Rapid7':      r'rapid7-verification=([A-Za-z0-9_-]+)',
    'Tenable':     r'tenable-verification=([A-Za-z0-9_-]+)',
    'CrowdStrike': r'crowdstrike-verification=([A-Za-z0-9_-]+)',
    'Palo Alto':   r'paloalto-verification=([A-Za-z0-9_-]+)',
    'Fortinet':    r'fortinet-verification=([A-Za-z0-9_-]+)',
    'Check Point': r'checkpoint-verification=([A-Za-z0-9_-]+)',
    'Cisco':       r'cisco-verification=([A-Za-z0-9_-]+)',

    # ---- Infrastructure / OS / DevOps ----
    'Juniper':     r'juniper-verification=([A-Za-z0-9_-]+)',
    'F5':          r'f5-verification=([A-Za-z0-9_-]+)',
    'VMware':      r'vmware-verification=([A-Za-z0-9_-]+)',
    'Nutanix':     r'nutanix-verification=([A-Za-z0-9_-]+)',
    'Red Hat':     r'redhat-verification=([A-Za-z0-9_-]+)',
    'Canonical':   r'canonical-verification=([A-Za-z0-9_-]+)',
    'SUSE':        r'suse-verification=([A-Za-z0-9_-]+)',
    'Docker':      r'docker-verification=([A-Za-z0-9_-]+)',
    'Kubernetes':  r'kubernetes-verification=([A-Za-z0-9_-]+)',
    'HashiCorp':   r'hashicorp-verification=([A-Za-z0-9_-]+)',
    'Terraform':   r'terraform-verification=([A-Za-z0-9_-]+)',
    'Ansible':     r'ansible-verification=([A-Za-z0-9_-]+)',
    'Jenkins':     r'jenkins-verification=([A-Za-z0-9_-]+)',
    'CircleCI':    r'circleci-verification=([A-Za-z0-9_-]+)',
    'Travis CI':   r'travis-ci-verification=([A-Za-z0-9_-]+)',
    'SonarQube':   r'sonarqube-verification=([A-Za-z0-9_-]+)',
    'Snyk':        r'snyk-verification=([A-Za-z0-9_-]+)',
    'Veracode':    r'veracode-verification=([A-Za-z0-9_-]+)',
    'Checkmarx':   r'checkmarx-verification=([A-Za-z0-9_-]+)',
    'Bugcrowd':    r'bugcrowd-verification=([A-Za-z0-9_-]+)',

    # ---- Fintech / commerce / bug bounty ----
    'HackerOne':   r'hackerone-verification=([A-Za-z0-9_-]+)',
    'Intigriti':   r'intigriti-verification=([A-Za-z0-9_-]+)',
    'YesWeHack':   r'yeswehack-verification=([A-Za-z0-9_-]+)',
    'Square':      r'square-verification=([A-Za-z0-9_-]+)',
    'PayPal':      r'paypal-verification=([A-Za-z0-9_-]+)',
    'Braintree':   r'braintree-verification=([A-Za-z0-9_-]+)',
    'Adyen':       r'adyen-verification=([A-Za-z0-9_-]+)',
    'Klarna':      r'klarna-verification=([A-Za-z0-9_-]+)',
    'Affirm':      r'affirm-verification=([A-Za-z0-9_-]+)',
    'Afterpay':    r'afterpay-verification=([A-Za-z0-9_-]+)',
    'Coinbase':    r'coinbase-verification=([A-Za-z0-9_-]+)',
    'Binance':     r'binance-verification=([A-Za-z0-9_-]+)',
    'Kraken':      r'kraken-verification=([A-Za-z0-9_-]+)',
    'Gemini':      r'gemini-verification=([A-Za-z0-9_-]+)',
    'Plaid':       r'plaid-verification=([A-Za-z0-9_-]+)',
    'Revolut':     r'revolut-verification=([A-Za-z0-9_-]+)',
    'Wise':        r'wise-verification=([A-Za-z0-9_-]+)',
    'Monzo':       r'monzo-verification=([A-Za-z0-9_-]+)',
    'Robinhood':   r'robinhood-verification=([A-Za-z0-9_-]+)',
    'Betterment':  r'betterment-verification=([A-Za-z0-9_-]+)',

    # ---- More SaaS / collaboration / accounting ----
    'Intuit':      r'intuit-verification=([A-Za-z0-9_-]+)',
    'QuickBooks':  r'quickbooks-verification=([A-Za-z0-9_-]+)',
    'Xero':        r'xero-verification=([A-Za-z0-9_-]+)',
    'FreshBooks':  r'freshbooks-verification=([A-Za-z0-9_-]+)',
    'ServiceNow':  r'servicenow-verification=([A-Za-z0-9_-]+)',
    'Jira':        r'jira-verification=([A-Za-z0-9_-]+)',
    'Confluence':  r'confluence-verification=([A-Za-z0-9_-]+)',
    'Monday.com':  r'monday-verification=([A-Za-z0-9_-]+)',
    'Asana':       r'asana-verification=([A-Za-z0-9_-]+)',
    'Trello':      r'trello-verification=([A-Za-z0-9_-]+)',
    'ClickUp':     r'clickup-verification=([A-Za-z0-9_-]+)',
    'Notion':      r'notion-verification=([A-Za-z0-9_-]+)',
    'Airtable':    r'airtable-verification=([A-Za-z0-9_-]+)',
    'Coda':        r'coda-verification=([A-Za-z0-9_-]+)',
    'Miro':        r'miro-verification=([A-Za-z0-9_-]+)',
    'Figma':       r'figma-verification=([A-Za-z0-9_-]+)',
    'Canva':       r'canva-verification=([A-Za-z0-9_-]+)',
    'Framer':      r'framer-verification=([A-Za-z0-9_-]+)',
    'Loom':        r'loom-verification=([A-Za-z0-9_-]+)',
    'Calendly':    r'calendly-verification=([A-Za-z0-9_-]+)',

    # ---- Forms / chat / regional / storage ----
    'Typeform':    r'typeform-verification=([A-Za-z0-9_-]+)',
    'SurveyMonkey': r'surveymonkey-verification=([A-Za-z0-9_-]+)',
    'Qualtrics':   r'qualtrics-verification=([A-Za-z0-9_-]+)',
    'JotForm':     r'jotform-verification=([A-Za-z0-9_-]+)',
    'Formstack':   r'formstack-verification=([A-Za-z0-9_-]+)',
    'Wufoo':       r'wufoo-verification=([A-Za-z0-9_-]+)',
    'Paperform':   r'paperform-verification=([A-Za-z0-9_-]+)',
    'Tally':       r'tally-verification=([A-Za-z0-9_-]+)',
    'Doodle':      r'doodle-verification=([A-Za-z0-9_-]+)',
    'Mattermost':  r'mattermost-verification=([A-Za-z0-9_-]+)',
    'Rocket.Chat': r'rocketchat-verification=([A-Za-z0-9_-]+)',
    'Zulip':       r'zulip-verification=([A-Za-z0-9_-]+)',
    'Box':         r'box-verification=([A-Za-z0-9_-]+)',
    'Egnyte':      r'egnyte-verification=([A-Za-z0-9_-]+)',
    'Yandex':      r'yandex-verification=([A-Za-z0-9_-]+)',
    'Naver':       r'naver-site-verification=([A-Za-z0-9_-]+)',
    'Baidu':       r'baidu-site-verification=([A-Za-z0-9_-]+)',
    'Mail.ru':     r'mailru-verification=([A-Za-z0-9_-]+)',
    'Adobe Experience': r'adobe-experience-verification=([A-Za-z0-9_-]+)',
    'Salesforce Marketing Cloud': r'exacttarget-verification=([A-Za-z0-9_-]+)',
}


def _extract_verification_token(provider, txt_value):
    """Extract the verification token for a given provider from a TXT value."""
    pattern = _VERIFICATION_TOKEN_EXTRACTORS.get(provider)
    if not pattern:
        return None
    try:
        m = _re.search(pattern, txt_value, _re.IGNORECASE)
        if m:
            return m.group(1)
    except Exception:
        pass
    return None


def _match_verification_provider(txt):
    """Match a TXT value to a provider via prefix markers or token regex."""
    low = txt.lower()
    for provider, markers in VERIFICATION_PREFIXES.items():
        for m in markers:
            if m in low:
                return provider
    for provider, pattern in _VERIFICATION_TOKEN_EXTRACTORS.items():
        try:
            if _re.search(pattern, txt, _re.IGNORECASE):
                return provider
        except Exception:
            continue
    return None


def check_verification_txt(subdomain, use_fallback=True,
                            include_all_txt=False, resolve_related=True):
    """
    Pro verification-TXT inheritance check.

    When a subdomain carries a provider verification TXT record
    (Google / Microsoft / Facebook / Atlassian / DocuSign / Apple /
    Shopify / Stripe / Slack / …), that verification is **inherited** by
    whoever controls the subdomain. Taking over the subdomain therefore
    grants:
      - Google Search Console property ownership
      - Microsoft 365 domain verification
      - Facebook Domain Verification (ad account / pixel)
      - Atlassian / Slack / Zendesk workspace verification
      - Shopify / Stripe business ownership proofs
      - etc.

    Improvements over the original:
      - Public resolver fallback — catches transient DNS quirks.
      - Extracts the actual verification **token** (so you can correlate
        tokens across assets / domains — the same token on a dangling
        subdomain is a strong ownership claim).
      - Also scans _dmarc.<subdomain> and root TXT if `resolve_related=True`
        (verification TXT can live on the root, not just the subdomain).
      - Detects SPF `include:` chains pointing to verification-adjacent
        domains (informational).
      - Multi-marker per provider — matches on prefix OR full token regex.
      - Classification: 'verification' | 'spf' | 'dmarc' | 'other'.
      - Preserves legacy `found` shape (`provider`, `value`) PLUS rich
        fields (`token`, `kind`, `source`, `txn_name`, `via`).
      - Returns None when nothing matched (legacy behavior preserved).

    Returns:
        [
          {
            'provider': 'Google',
            'value':    'google-site-verification=ABC123...',
            'token':    'ABC123...',            # extracted token (may be None)
            'kind':     'verification',         # 'verification' | 'spf' | 'dmarc' | 'other'
            'source':   'subdomain' | '_dmarc' | 'root',   # where the TXT was found
            'txn_name': 'sub.example.com',      # FQDN the TXT lives on
            'via':      'default' | '1.1.1.1' | ...,
          },
          ...
        ]
        or None (no verification TXT found)
    """
    if not subdomain:
        return None

    found = []

    def _pull_txt(name, source, via_label=None):
        """Pull TXT records for a name; try default resolver then fallbacks."""
        recs = []
        used_via = via_label

        # Default resolver
        try:
            ans = RESOLVER.resolve(name, 'TXT')
            for x in ans:
                # Join multi-string TXT rdata properly
                try:
                    if hasattr(x, 'strings'):
                        val = b''.join(x.strings).decode('utf-8', errors='replace')
                    else:
                        val = str(x).strip('"')
                except Exception:
                    val = str(x).strip('"')
                recs.append(val)
            used_via = used_via or 'default'
        except dns.resolver.NXDOMAIN:
            pass
        except (dns.resolver.NoAnswer, dns.resolver.NoNameservers,
                dns.exception.Timeout, dns.resolver.LifetimeTimeout):
            pass
        except Exception:
            pass

        # Fallback
        if not recs and use_fallback:
            for ns_resolver in _FALLBACK_RESOLVERS:
                try:
                    r = _make_resolver([ns_resolver])
                    ans = r.resolve(name, 'TXT')
                    for x in ans:
                        try:
                            if hasattr(x, 'strings'):
                                val = b''.join(x.strings).decode('utf-8', errors='replace')
                            else:
                                val = str(x).strip('"')
                        except Exception:
                            val = str(x).strip('"')
                        recs.append(val)
                    used_via = ns_resolver
                    if recs:
                        break
                except Exception:
                    continue

        return recs, used_via

    def _scan_txt_list(txts, source, txn_name, via):
        """Classify each TXT string and append matches to `found`."""
        for txt in txts:
            low = txt.lower()

            # ---- Provider verification match ----
            matched_provider = _match_verification_provider(txt)

            if matched_provider:
                token = _extract_verification_token(matched_provider, txt)
                found.append({
                    'provider': matched_provider,
                    'value':    txt,
                    'token':    token,
                    'kind':     'verification',
                    'source':   source,
                    'txn_name': txn_name,
                    'via':      via,
                })
                continue

            # ---- SPF ----
            if low.startswith('v=spf1'):
                if include_all_txt:
                    found.append({
                        'provider': 'SPF',
                        'value':    txt,
                        'token':    None,
                        'kind':     'spf',
                        'source':   source,
                        'txn_name': txn_name,
                        'via':      via,
                    })
                continue

            # ---- DMARC ----
            if low.startswith('v=dmarc1'):
                if include_all_txt:
                    found.append({
                        'provider': 'DMARC',
                        'value':    txt,
                        'token':    None,
                        'kind':     'dmarc',
                        'source':   source,
                        'txn_name': txn_name,
                        'via':      via,
                    })
                continue

            # ---- Other (only if include_all_txt) ----
            if include_all_txt:
                found.append({
                    'provider': 'other',
                    'value':    txt,
                    'token':    None,
                    'kind':     'other',
                    'source':   source,
                    'txn_name': txn_name,
                    'via':      via,
                })

    # ---- 1. Subdomain's own TXT ----
    txts, via = _pull_txt(subdomain, 'subdomain')
    _scan_txt_list(txts, 'subdomain', subdomain, via)

    # ---- 2. _dmarc.<subdomain> ----
    if resolve_related:
        dmarc_name = f"_dmarc.{subdomain}"
        dmarc_txts, via_d = _pull_txt(dmarc_name, '_dmarc')
        if dmarc_txts:
            # DMARC TXT is normally 'v=DMARC1; ...' — include_all_txt=True
            # lets us show it, but for inheritance it's usually not a
            # "verification" record. Still useful for enrichment.
            if include_all_txt:
                _scan_txt_list(dmarc_txts, '_dmarc', dmarc_name, via_d)

    # ---- 3. Registrable root TXT (verification often lives on the apex) ----
    if resolve_related:
        try:
            root = find_registrable_root(subdomain)
        except Exception:
            root = None
        if root and root != subdomain:
            root_txts, via_r = _pull_txt(root, 'root')
            if root_txts:
                _scan_txt_list(root_txts, 'root', root, via_r)

    return found or None

# =========================================================
# Pro: CAA audit
# =========================================================
# CAA record tag values per RFC 8659
CAA_TAGS = {'issue', 'issuewild', 'iodef', 'issuemail', 'issuevmc', 'contactemail', 'contactphone'}

# Well-known CAs — used to annotate which policy is active
KNOWN_CAS = {
    'letsencrypt.org':       "Let's Encrypt",
    'pki.goog':              'Google Trust Services',
    'digicert.com':          'DigiCert',
    'comodoca.com':          'Comodo / Sectigo',
    'sectigo.com':           'Sectigo',
    'globalsign.com':        'GlobalSign',
    'amazon.com':            'Amazon Trust Services',
    'amazontrust.com':       'Amazon Trust Services',
    'awstrust.com':          'Amazon Trust Services',
    'entrust.net':           'Entrust',
    'godaddy.com':           'GoDaddy',
    'starfieldtech.com':     'GoDaddy / Starfield',
    'usertrust.com':         'Comodo / Sectigo',
    'trust-provider.com':    'Comodo / Sectigo',
    'buypass.com':           'Buypass',
    'ssl.com':               'SSL.com',
    'cloudflare.com':        'Cloudflare',
    'microsoft.com':         'Microsoft',
    'harica.gr':             'HARICA',
    'actalis.it':            'Actalis',
    'certum.pl':             'Certum',
    'swisssign.com':         'SwissSign',
    'telesec.de':            'TeleSec',
    'd-trust.net':           'D-Trust',
    'quovadisglobal.com':    'QuoVadis',
    'trustwave.com':         'Trustwave',
    'securetrust.com':       'SecureTrust',
    'networkolutions.com':   'Network Solutions',
    'identrust.com':         'IdenTrust',
    'naver.com':             'NAVER',
    'geotrust.com':          'GeoTrust',
    'rapidssl.com':          'RapidSSL',
    'thawte.com':            'Thawte',
    'verisign.com':          'VeriSign',
    'ping.com':              'Ping',
    'vikingcloud.com':       'VikingCloud',
}


def _parse_caa_rdata(rdata):
    """Parse a single CAA rdata into a structured dict."""
    out = {
        'flags':   0,
        'tag':     '?',
        'value':   '',
        'is_critical': False,
    }
    try:
        out['flags'] = int(getattr(rdata, 'flags', 0))
        out['is_critical'] = bool(out['flags'] & 0x80)  # RFC: critical bit = MSB
    except Exception:
        pass
    try:
        tag = getattr(rdata, 'tag', b'')
        out['tag'] = tag.decode() if isinstance(tag, bytes) else str(tag)
    except Exception:
        pass
    try:
        val = getattr(rdata, 'value', b'')
        out['value'] = val.decode() if isinstance(val, bytes) else str(val)
    except Exception:
        pass
    return out


def _annotate_ca(ca_domain):
    """Return a friendly CA name if known, else the raw domain."""
    if not ca_domain:
        return ca_domain
    low = ca_domain.lower().strip().lstrip('.')
    for pattern, name in KNOWN_CAS.items():
        if low.endswith(pattern) or low == pattern:
            return name
    return ca_domain


def _split_ca_and_params(value):
    """Split 'ca.example; param=val' into (ca, params)."""
    if not value:
        return '', {}
    parts = [p.strip() for p in value.split(';')]
    ca = parts[0] if parts else ''
    params = {}
    for p in parts[1:]:
        if '=' in p:
            k, v = p.split('=', 1)
            params[k.strip()] = v.strip()
    return ca, params


def check_caa(subdomain, use_fallback=True,
              walk_parents=True, max_parent_levels=5, as_list=False):
    """
    Pro CAA audit.

    CAA (Certification Authority Authorization) records tell CAs which
    issuers are allowed to issue certificates for a domain. A misconfigured
    CAA can:
      - Accidentally allow *any* CA (empty issue ";").
      - Block your own CA (self-lockout).
      - Leave the policy at the parent — many people think a subdomain
        "has no CAA" when actually it INHERITS the parent's CAA, which
        may allow or forbid different CAs.

    Improvements over the original:
      - Public resolver fallback for the CAA query.
      - Structured parsing: flags, tag, value, is_critical per record.
      - `is_critical` flag — RFC 8659 says a critical flag on an unknown
        tag means CAs MUST refuse issuance (a self-lockout trap).
      - CA annotation — maps common CA domains to friendly names.
      - Inheritance walking — CAA at a subdomain, if absent, is inherited
        from the closest parent that HAS a CAA record.
      - Policy classification.
      - `effective_allows` / `effective_wildcards` / `deny_all`.
      - Preserves legacy `List[str]` return via `as_list=True`.

    Returns a rich dict (or None), or a legacy flat list with as_list=True.
    """
    if not subdomain:
        return None

    subdomain = subdomain.lower().rstrip('.')

    # ---- 1. Query CAA at the subdomain ----
    answers = []
    via = None

    try:
        answers = list(RESOLVER.resolve(subdomain, 'CAA'))
        via = 'default'
    except dns.resolver.NoAnswer:
        answers = []
    except dns.resolver.NXDOMAIN:
        answers = []
    except (dns.resolver.NoNameservers, dns.exception.Timeout,
            dns.resolver.LifetimeTimeout):
        answers = []
    except Exception:
        answers = []

    if not answers and use_fallback:
        for ns_resolver in _FALLBACK_RESOLVERS:
            try:
                r = _make_resolver([ns_resolver])
                answers = list(r.resolve(subdomain, 'CAA'))
                via = ns_resolver
                break
            except Exception:
                continue

    # ---- 2. If none, walk up the parents (CAA is inherited) ----
    found_at = subdomain if answers else None
    inherited_from = None

    if not answers and walk_parents:
        labels = subdomain.split('.')
        for i in range(1, min(max_parent_levels, len(labels)) + 1):
            if len(labels) - i < 2:
                break
            parent = '.'.join(labels[i:])
            try:
                parent_answers = list(RESOLVER.resolve(parent, 'CAA'))
                if parent_answers:
                    answers = parent_answers
                    found_at = parent
                    inherited_from = 'parent_domain'
                    via = via or 'default'
                    break
            except Exception:
                continue

            if use_fallback:
                for ns_resolver in _FALLBACK_RESOLVERS:
                    try:
                        r = _make_resolver([ns_resolver])
                        parent_answers = list(r.resolve(parent, 'CAA'))
                        if parent_answers:
                            answers = parent_answers
                            found_at = parent
                            inherited_from = 'parent_domain'
                            via = ns_resolver
                            break
                    except Exception:
                        continue
                if answers:
                    break

    if not answers:
        return None

    # ---- 3. Parse records ----
    records = []
    for rdata in answers:
        parsed = _parse_caa_rdata(rdata)
        if parsed['tag'] in ('issue', 'issuewild'):
            parsed['ca'], parsed['params'] = _split_ca_and_params(parsed['value'])
        else:
            parsed['ca'], parsed['params'] = '', {}
        parsed['ca_name'] = _annotate_ca(parsed['ca']) if parsed['tag'] in ('issue', 'issuewild') else None
        try:
            parsed['raw'] = str(rdata)
        except Exception:
            parsed['raw'] = f"{parsed['flags']} {parsed['tag']} \"{parsed['value']}\""
        records.append(parsed)

    # ---- 4. Derive policy & effective allows ----
    issue_vals     = [r['value'] for r in records if r['tag'] == 'issue']
    issuewild_vals = [r['value'] for r in records if r['tag'] == 'issuewild']
    iodef_vals     = [r['value'] for r in records if r['tag'] == 'iodef']
    critical_tags  = [r['tag'] for r in records if r['is_critical']]

    # 'deny-all' — RFC 8659: a semicolon-only issue value means "no CA"
    deny_all = any(v.strip() == ';' or v.strip() == '' for v in issue_vals)

    # Normalize allows — filter out ';' from the lists (it's a deny)
    effective_allows = [_split_ca_and_params(v)[0]
                        for v in issue_vals if v.strip() not in ('', ';')]
    effective_wildcards = [_split_ca_and_params(v)[0]
                           for v in issuewild_vals if v.strip() not in ('', ';')]

    # CA parameters (validationmethods, accounturi, …) — useful for spotting
    # CAA pins to a specific account or validation method.
    caa_parameters = {}
    for r in records:
        if r['tag'] in ('issue', 'issuewild') and r.get('params'):
            key = r.get('ca') or r['value']
            caa_parameters.setdefault(key, {}).update(r['params'])

    # Policy classification
    if deny_all:
        policy = 'deny-all'
    elif effective_allows and effective_wildcards:
        policy = 'restricted'
    elif effective_allows:
        policy = 'issue-only'
    elif effective_wildcards:
        policy = 'wildcard-only'
    elif iodef_vals:
        policy = 'iodef-only'
    else:
        policy = 'unknown'

    # Warnings
    warnings = []
    if critical_tags:
        warnings.append(f"critical-tag present: {', '.join(critical_tags)} "
                        f"(RFC 8659: CAs MUST refuse issuance for unknown critical tags)")
    if deny_all:
        warnings.append("issue value is ';' — issuance is DENIED for this domain")
    if not effective_allows and not deny_all:
        warnings.append("no 'issue' record — any CA may issue")
    if inherited_from:
        warnings.append(f"CAA is inherited from parent {found_at} — no CAA at {subdomain}")

    result = {
        'records':             records,
        'found_at':            found_at,
        'inherited_from':      inherited_from,
        'policy':              policy,
        'effective_allows':    effective_allows,
        'effective_wildcards': effective_wildcards,
        'parameters':          caa_parameters,
        'deny_all':            deny_all,
        'iodef':               iodef_vals,
        'critical_tags':       critical_tags,
        'warnings':            warnings,
        'via':                 via,
    }

    if as_list:
        return [r['raw'] for r in records] if records else None
    return result

# =========================================================
# Pro: wildcard CNAME
# =========================================================
def detect_wildcard_cname(domain):
    """Detect *.domain CNAME pointing to a cloud provider (wildcard takeover)."""
    rnd = f"subleak-wc-{int(time.time())}-{hash(time.time())}.{domain}"
    try:
        answers = RESOLVER.resolve(rnd, 'CNAME')
        for rdata in answers:
            target = normalize_host(str(rdata.target))
            _pattern, service = match_cloud_service(target)
            if service:
                return {'target': target, 'service': service}
    except Exception:
        pass
    return None

# =========================================================
# Pro: provider-specific error mapping
# =========================================================
def identify_provider_error(res):
    if not res or not res.text:
        return None
    body = res.text[:30000]
    low = body.lower()
    for provider, signs in PROVIDER_ERROR_SIGNS.items():
        for s in signs:
            if s.lower() in low:
                return {'provider': provider, 'sign': s}
    return None

# =========================================================
# Pro: authoritative vs recursive DNS check
# =========================================================
def check_authoritative(domain):
    """Compare authoritative NS answer vs public recursive resolver for the domain."""
    out = {'authoritative_ns': [], 'authoritative_ips': [], 'recursive_ips': []}
    try:
        out['authoritative_ns'] = [normalize_host(str(a.target)) for a in RESOLVER.resolve(domain, 'NS')]
    except Exception:
        pass
    # Resolve apex via authoritative NS directly
    for ns in out['authoritative_ns']:
        try:
            ns_ip = str(RESOLVER.resolve(ns, 'A')[0])
            ans = dns.resolver.Resolver()
            ans.nameservers = [ns_ip]
            ans.timeout = 3
            ans.lifetime = 3
            ips = [str(x) for x in ans.resolve(domain, 'A')]
            out['authoritative_ips'].extend(ips)
        except Exception:
            pass
    # Public recursive
    try:
        r = dns.resolver.Resolver()
        r.nameservers = ['1.1.1.1', '8.8.8.8']
        r.timeout = 3
        r.lifetime = 3
        out['recursive_ips'] = [str(x) for x in r.resolve(domain, 'A')]
    except Exception:
        pass
    out['mismatch'] = set(out['authoritative_ips']) != set(out['recursive_ips']) if out['authoritative_ips'] and out['recursive_ips'] else False
    return out

# =========================================================
# DNS zone transfer (AXFR)
# =========================================================
def get_zone_apex(domain):
    """Find the closest enclosing zone apex for a domain via SOA probes.

    AXFR must be requested for a zone apex. Querying a subdomain yields
    FORMERR / NOTAUTH from many providers even when they would answer for
    the real zone.
    """
    domain = normalize_host(domain)
    labels = domain.split('.')
    for i in range(0, max(0, len(labels) - 1)):
        candidate = '.'.join(labels[i:])
        try:
            RESOLVER.resolve(candidate, 'SOA')
            return candidate
        except Exception:
            continue
    return domain

def get_nameservers(domain):
    resolvers = [RESOLVER] + [_make_resolver([ns]) for ns in _FALLBACK_RESOLVERS]
    for resolver in resolvers:
        try:
            answers = resolver.resolve(domain, 'NS')
            nss = [normalize_host(str(a.target)) for a in answers]
            if nss:
                return nss
        except Exception:
            continue
    return []

def attempt_axfr(domain, nameservers):
    results = {}
    for ns in nameservers:
        res = {'success': False, 'records': [], 'error': None, 'attempts': []}
        try:
            ns_ips = sorted({str(a) for a in RESOLVER.resolve(ns, 'A')})
        except Exception:
            ns_ips = []
        if not ns_ips:
            res['error'] = 'no A record'
            results[ns] = res
            continue
        for ip in ns_ips:
            try:
                z = dns.zone.from_xfr(dns.query.xfr(ip, domain, lifetime=5, timeout=3))
            except dns.query.TransferError as e:
                try:
                    rcode = dns.rcode.to_text(e.rcode())
                except Exception:
                    rcode = 'TRANSFER-ERROR'
                res['attempts'].append({'ip': ip, 'error': f'AXFR {rcode}'})
                continue
            except Exception as e:
                res['attempts'].append({'ip': ip, 'error': f'{type(e).__name__}: {e}'})
                continue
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
        if not res['success'] and res['attempts']:
            # Prefer a real DNS rcode (REFUSED / NOTAUTH / FORMERR) over timeouts
            rcode_errs = [a['error'] for a in res['attempts'] if a['error'].startswith('AXFR ')]
            res['error'] = (rcode_errs or [a['error'] for a in res['attempts']])[0]
        results[ns] = res
    return results

# =========================================================
# MX analysis
# =========================================================
def analyze_mx(domain):
    mx_list = []
    try:
        answers = RESOLVER.resolve(domain, 'MX')
        for rdata in answers:
            mx_host = normalize_host(str(rdata.exchange))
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
# Pro: TXT record extraction + reasoning / classification
# =========================================================
# --- DKIM selector discovery patterns (selector._domainkey.<domain>) ---
_DKIM_SELECTOR_GUESSES = [
    'default', 'mail', 'dkim', 's1', 's2', 's3',
    'google', 'k1', 'k2', 'k3',
    'selector1', 'selector2',          # Microsoft 365
    '20221208', '20230601',            # Google Workspace rotating selectors
    'protonmail', 'pm',                # ProtonMail
    'zoho', 'zmail',                   # Zoho
    'mg', 'smtp', 'sg',                # SendGrid / Mailgun
    'amazonses',                       # Amazon SES
]

# --- SPF known include targets + friendly names ---
_SPF_INCLUDE_PROVIDERS = {
    'spf.google.com':               'Google Workspace',
    'spf.protection.outlook.com':   'Microsoft 365',
    'mail.zendesk.com':             'Zendesk',
    'sendgrid.net':                 'SendGrid',
    'mailgun.org':                  'Mailgun',
    'amazonses.com':                'Amazon SES',
    'pphosted.com':                 'Proofpoint',
    'mimecast.com':                 'Mimecast',
    'zoho.com':                     'Zoho Mail',
    'spf.mandrillapp.com':          'Mailchimp Mandrill',
    'servers.mcsv.net':             'Mailchimp',
    'spf.constantcontact.com':      'Constant Contact',
    'spf.salesforce.com':           'Salesforce',
    'spf.klaviyo.com':              'Klaviyo',
    'spf.hubspotemail.net':         'HubSpot',
    'spf.mtasv.net':                'Postmark',
    'spf.mailjet.com':              'Mailjet',
    'spf.webhostbox.net':           'Reseller SPF',
    'spf.createsend.com':           'Campaign Monitor',
    'spf.exacttarget.com':          'Salesforce Marketing Cloud',
    'spf.messagelabs.com':          'Symantec MessageLabs',
    '_spf.firebasemail.com':        'Firebase',
    'spf.mailchimp.com':            'Mailchimp',
    'mailspf.zendesk.com':          'Zendesk',
    'spf.tutanota.de':              'Tutanota',
    'mailru.com':                   'Mail.ru',
    'spf.yandex.ru':                'Yandex',
}

# --- DMARC policy interpretations ---
_DMARC_POLICY_DESC = {
    'none':       'monitor only — no enforcement',
    'quarantine': 'quarantined if fails',
    'reject':     'rejected if fails',
}


def _split_txt_strings(rdata):
    """Join multi-string TXT rdata properly (RFC 1035)."""
    try:
        if hasattr(rdata, 'strings'):
            return b''.join(rdata.strings).decode('utf-8', errors='replace')
    except Exception:
        pass
    try:
        return str(rdata).strip('"')
    except Exception:
        return ''


def _pull_txt(resolver, name, use_fallback=True):
    """Query TXT for a name; try the given resolver, then fall back."""
    recs = []
    try:
        ans = resolver.resolve(name, 'TXT')
        for x in ans:
            recs.append(_split_txt_strings(x))
        return recs, 'default', None
    except dns.resolver.NXDOMAIN:
        return [], None, 'NXDOMAIN'
    except dns.resolver.NoAnswer:
        return [], None, 'NoAnswer'
    except (dns.resolver.NoNameservers, dns.exception.Timeout,
            dns.resolver.LifetimeTimeout) as e:
        last_err = type(e).__name__
    except Exception as e:
        last_err = f'{type(e).__name__}: {e}'

    if use_fallback:
        for ns_resolver in _FALLBACK_RESOLVERS:
            try:
                r = _make_resolver([ns_resolver])
                ans = r.resolve(name, 'TXT')
                for x in ans:
                    recs.append(_split_txt_strings(x))
                return recs, ns_resolver, None
            except Exception:
                continue

    return [], None, last_err


# ---------- SPF parsing ----------
def _parse_spf(value):
    """Parse an SPF TXT value into a structured dict with reasoning."""
    out = {
        'raw':          value,
        'mechanisms':   [],
        'includes':     [],
        'include_providers': [],
        'ip4':          [],
        'ip6':          [],
        'a':            [],
        'mx':           [],
        'redirect':     None,
        'exp':          None,
        'all':          None,
        'qualifier':    None,
        'dns_lookups':  0,
        'warnings':     [],
    }
    if not value:
        return out

    # Strip leading/trailing whitespace, split by whitespace
    parts = value.strip().split()
    if not parts or not parts[0].lower().startswith('v=spf1'):
        out['warnings'].append('does not start with v=spf1')
        return out

    for token in parts[1:]:
        low = token.lower()
        out['mechanisms'].append(token)

        if low == 'v=spf1':
            continue
        elif low.startswith('include:'):
            target = token.split(':', 1)[1].lower()
            out['includes'].append(target)
            out['dns_lookups'] += 1
            for pattern, name in _SPF_INCLUDE_PROVIDERS.items():
                if target == pattern or target.endswith('.' + pattern) or pattern in target:
                    out['include_providers'].append({'include': target, 'provider': name})
                    break
        elif low.startswith('ip4:'):
            out['ip4'].append(token.split(':', 1)[1])
        elif low.startswith('ip6:'):
            out['ip6'].append(token.split(':', 1)[1])
        elif low.startswith('redirect='):
            out['redirect'] = token.split('=', 1)[1].lower()
            out['dns_lookups'] += 1
        elif low.startswith('exp='):
            out['exp'] = token.split('=', 1)[1].lower()
        elif low.endswith('all'):
            q = 'neutral'
            if low.startswith('-'):
                q = 'fail'
            elif low.startswith('~'):
                q = 'softfail'
            elif low.startswith('?'):
                q = 'neutral'
            elif low.startswith('+'):
                q = 'pass'
            out['all'] = q
            out['qualifier'] = q
        elif low.startswith('a') or low.startswith('a:') or low.startswith('a='):
            out['a'].append(token)
            out['dns_lookups'] += 1
        elif low.startswith('mx') or low.startswith('mx:') or low.startswith('mx='):
            out['mx'].append(token)
            out['dns_lookups'] += 1
        elif low.startswith('ptr'):
            out['dns_lookups'] += 1
        elif low.startswith('exists:'):
            out['dns_lookups'] += 1

    # ---- Reasoning / warnings ----
    if out['dns_lookups'] > 10:
        out['warnings'].append(f"SPF dns_lookups={out['dns_lookups']} exceeds RFC 7208 limit of 10")
    if out['all'] is None:
        out['warnings'].append("no 'all' mechanism — default is neutral (+all not present)")
    elif out['all'] == 'pass':
        out['warnings'].append("'all' qualifier is +all — allows anyone to spoof")
    elif out['all'] == 'neutral':
        out['warnings'].append("'all' qualifier is ?all — SPF gives no protection")
    if out['includes'] and out['all'] is None:
        out['warnings'].append("SPF uses include: but has no 'all' — unclear policy")
    if len(out['includes']) > 5:
        out['warnings'].append(f"{len(out['includes'])} include: directives — chain may exceed lookup limit")
    if out['redirect'] and out['includes']:
        out['warnings'].append("uses both 'redirect=' and 'include:' — redirect may double-count lookups")

    return out


# ---------- DMARC parsing ----------
def _parse_dmarc(value):
    """Parse a DMARC TXT value into a structured dict with reasoning."""
    out = {
        'raw':       value,
        'v':         None,
        'p':         None,
        'sp':        None,
        'pct':       None,
        'rua':       [],
        'ruf':       [],
        'adkim':     None,
        'aspf':      None,
        'fo':        None,
        'rf':        None,
        'ri':        None,
        'warnings':  [],
    }
    if not value:
        return out

    low = value.lower()
    if not low.startswith('v=dmarc1'):
        out['warnings'].append('does not start with v=DMARC1')
        return out

    # Parse tags as key=value pairs separated by ';'
    for part in value.split(';'):
        if '=' not in part:
            continue
        k, v = part.split('=', 1)
        k = k.strip().lower()
        v = v.strip()
        if k == 'v':
            out['v'] = v
        elif k == 'p':
            out['p'] = v.lower()
        elif k == 'sp':
            out['sp'] = v.lower()
        elif k == 'pct':
            try:
                out['pct'] = int(v)
            except Exception:
                pass
        elif k == 'rua':
            out['rua'] = [x.strip() for x in v.split(',')]
        elif k == 'ruf':
            out['ruf'] = [x.strip() for x in v.split(',')]
        elif k == 'adkim':
            out['adkim'] = v.lower()
        elif k == 'aspf':
            out['aspf'] = v.lower()
        elif k == 'fo':
            out['fo'] = v.lower()
        elif k == 'rf':
            out['rf'] = v.lower()
        elif k == 'ri':
            out['ri'] = v

    # ---- Reasoning / warnings ----
    if not out['p']:
        out['warnings'].append("no p= tag — DMARC policy unspecified (default is none)")
    elif out['p'] == 'none':
        out['warnings'].append("p=none — monitor only, no enforcement (safe to ship, but not protective)")
    elif out['p'] == 'quarantine':
        out['warnings'].append("p=quarantine — failing mail is quarantined")
    elif out['p'] == 'reject':
        out['warnings'].append("p=reject — failing mail is rejected (strongest)")
    else:
        out['warnings'].append(f"unknown p= value: {out['p']}")

    if out['sp'] and out['sp'] != out['p']:
        out['warnings'].append(f"sp={out['sp']} differs from p={out['p']} — subdomains have different policy")

    if out['pct'] is not None and out['pct'] < 100:
        out['warnings'].append(f"pct={out['pct']} — policy applies to only {out['pct']}% of mail")

    if not out['rua'] and not out['ruf']:
        out['warnings'].append("no rua/ruf reporting addresses — reports won't be delivered")

    if out['adkim'] == 'r' and out['aspf'] == 'r':
        pass  # relaxed both — common, valid
    elif out['adkim'] == 's' or out['aspf'] == 's':
        out['warnings'].append("strict alignment (s) — mail must match exact domain; may be too strict")

    return out


def _inspect_dkim(value):
    """Extract tag=value pairs from a DKIM TXT record and check key size."""
    out = {'v': None, 'k': None, 'p': None, 't': None, 's': None, 'h': None,
           'bits': None, 'warnings': []}
    for part in value.split(';'):
        if '=' not in part:
            continue
        k, v = part.split('=', 1)
        k = k.strip().lower()
        v = v.strip()
        if k in out:
            out[k] = v
    if out['p']:
        try:
            # Base64 decode → byte length → key bits (rough)
            import base64 as _b64
            der = _b64.b64decode(out['p'])
            out['bits'] = len(der) * 8
            if out['bits'] < 1024:
                out['warnings'].append(f"DKIM key size is {out['bits']} bits — "
                                       f"minimum recommended is 1024 (2048 preferred)")
        except Exception:
            pass
    return out


# ---------- Main function ----------
def extract_txt_records(domain, use_fallback=True, include_dkim=True,
                         include_bimi=True, resolve_related=True):
    """
    Pro TXT record extraction + reasoning / classification.

    Extracts from `<domain>`, `_dmarc.<domain>`, `_bimi.<domain>`, and (when
    enabled) probes common DKIM selectors.

    Improvements over the original:
      - Public resolver fallback for every TXT query.
      - Proper multi-string TXT joining (RFC 1035).
      - Full SPF semantic parsing + RFC 7208 rule checks.
      - Full DMARC parsing + policy reasoning / warnings.
      - DKIM selector probing (`selector._domainkey.<domain>`).
      - BIMI extraction (`default._bimi.<domain>`).
      - Provider verification token extraction.
      - Structured per-record `kind`, `source`, `provider`, `parsed`,
        `warnings`, `via` — everything traceable.
      - Legacy shape (`spf`, `dmarc`, `verification`, `other`, `all`)
        preserved so existing callers keep working.

    Returns a dict with legacy buckets plus `dkim`, `bimi`, `policies`
    and `warnings`.
    """
    out = {
        'spf':          [],
        'dmarc':        [],
        'verification': [],
        'other':        [],
        'all':          [],
        'dkim':         [],
        'bimi':         [],
        'policies':     {
            'spf_present':            False,
            'spf_all':                None,
            'spf_providers':          [],
            'dmarc_present':          False,
            'dmarc_p':                None,
            'dmarc_pct':              None,
            'dkim_selectors':         [],
            'bimi_present':           False,
            'verification_providers': [],
        },
        'warnings':     [],
    }

    if not domain:
        return out

    domain = normalize_host(domain)

    # ---- Step 1: apex TXT ----
    apex_txts, apex_via, apex_err = _pull_txt(RESOLVER, domain, use_fallback)

    def _classify_txt(txt, source_name, via):
        """Classify one TXT string and append to the appropriate bucket."""
        low = txt.lower()

        # SPF
        if low.startswith('v=spf1'):
            parsed = _parse_spf(txt)
            out['spf'].append({
                'name':   source_name,
                'value':  txt,
                'parsed': parsed,
                'via':    via,
            })
            out['all'].append({'name': source_name, 'value': txt, 'kind': 'spf'})
            out['policies']['spf_present'] = True
            out['policies']['spf_all'] = parsed.get('all')
            for inc in parsed.get('include_providers', []):
                if inc['provider'] not in out['policies']['spf_providers']:
                    out['policies']['spf_providers'].append(inc['provider'])
            for w in parsed.get('warnings', []):
                out['warnings'].append(f"SPF: {w}")
            return

        # DMARC (in case it lives on the apex too — rare but valid)
        if low.startswith('v=dmarc1'):
            parsed = _parse_dmarc(txt)
            out['dmarc'].append({
                'name':   source_name,
                'value':  txt,
                'parsed': parsed,
                'via':    via,
            })
            out['all'].append({'name': source_name, 'value': txt, 'kind': 'dmarc'})
            out['policies']['dmarc_present'] = True
            if parsed.get('p'):
                out['policies']['dmarc_p'] = parsed['p']
            if parsed.get('pct') is not None:
                out['policies']['dmarc_pct'] = parsed['pct']
            for w in parsed.get('warnings', []):
                out['warnings'].append(f"DMARC: {w}")
            return

        # Provider verification
        matched_provider = _match_verification_provider(txt)

        if matched_provider:
            token = _extract_verification_token(matched_provider, txt)
            out['verification'].append({
                'name':     source_name,
                'provider': matched_provider,
                'value':    txt,
                'token':    token,
                'source':   'apex' if source_name == domain else source_name,
                'via':      via,
            })
            out['all'].append({'name': source_name, 'value': txt, 'kind': 'verification'})
            if matched_provider not in out['policies']['verification_providers']:
                out['policies']['verification_providers'].append(matched_provider)
            return

        # Other
        out['other'].append({'name': source_name, 'value': txt, 'via': via})
        out['all'].append({'name': source_name, 'value': txt, 'kind': 'other'})

    for txt in apex_txts:
        _classify_txt(txt, domain, apex_via)

    # ---- Step 2: _dmarc.<domain> ----
    if resolve_related:
        dmarc_name = f"_dmarc.{domain}"
        dmarc_txts, dmarc_via, _ = _pull_txt(RESOLVER, dmarc_name, use_fallback)
        for txt in dmarc_txts:
            low = txt.lower()
            if low.startswith('v=dmarc1'):
                parsed = _parse_dmarc(txt)
                out['dmarc'].append({
                    'name':   dmarc_name,
                    'value':  txt,
                    'parsed': parsed,
                    'via':    dmarc_via,
                })
                out['all'].append({'name': dmarc_name, 'value': txt, 'kind': 'dmarc'})
                out['policies']['dmarc_present'] = True
                if parsed.get('p'):
                    out['policies']['dmarc_p'] = parsed['p']
                if parsed.get('pct') is not None:
                    out['policies']['dmarc_pct'] = parsed['pct']
                for w in parsed.get('warnings', []):
                    out['warnings'].append(f"DMARC: {w}")
            else:
                # _dmarc has TXT but not a DMARC record — misconfig
                out['other'].append({'name': dmarc_name, 'value': txt, 'via': dmarc_via})
                out['all'].append({'name': dmarc_name, 'value': txt, 'kind': 'other'})
                out['warnings'].append(f"_dmarc.{domain} has TXT but does not start with v=DMARC1")

        # ---- Step 2b: BIMI (_bimi.<domain>) ----
        if include_bimi:
            bimi_name = f"default._bimi.{domain}"
            bimi_txts, bimi_via, _ = _pull_txt(RESOLVER, bimi_name, use_fallback)
            for txt in bimi_txts:
                out['bimi'].append({'name': bimi_name, 'value': txt, 'via': bimi_via})
                out['all'].append({'name': bimi_name, 'value': txt, 'kind': 'bimi'})
                out['policies']['bimi_present'] = True

    # ---- Step 3: DKIM selector probing ----
    if include_dkim:
        for selector in _DKIM_SELECTOR_GUESSES:
            dkim_name = f"{selector}._domainkey.{domain}"
            dkim_txts, dkim_via, _ = _pull_txt(RESOLVER, dkim_name, use_fallback)
            for txt in dkim_txts:
                # DKIM TXT should be 'v=DKIM1; ...' or contain 'p=' public key
                low = txt.lower()
                if 'v=dkim1' in low or 'p=' in low or 'k=' in low:
                    parsed = _inspect_dkim(txt)
                    out['dkim'].append({
                        'selector': selector,
                        'name':     dkim_name,
                        'value':    txt,
                        'parsed':   parsed,
                        'via':      dkim_via,
                    })
                    out['all'].append({'name': dkim_name, 'value': txt, 'kind': 'dkim'})
                    if selector not in out['policies']['dkim_selectors']:
                        out['policies']['dkim_selectors'].append(selector)
                    for w in parsed.get('warnings', []):
                        out['warnings'].append(f"DKIM [{selector}]: {w}")

    # ---- Step 4: domain-level roll-up warnings ----
    if not out['policies']['spf_present']:
        out['warnings'].append("no SPF record on apex — mail will not be SPF-protected")
    if not out['policies']['dmarc_present']:
        out['warnings'].append("no DMARC record — receivers will apply default heuristic")
    elif out['policies']['dmarc_p'] == 'none':
        out['warnings'].append("DMARC p=none — monitor-only, no protection")
    if not out['policies']['dkim_selectors'] and include_dkim:
        out['warnings'].append("no DKIM selectors found via common guesses — may exist under non-standard name")

    return out

# =========================================================
# CDN detection
# =========================================================
def detect_cdn(res, host):
    signals = []
    provider = None
    hdrs = {k.lower(): str(v) for k, v in res.headers.items()}

    for header, regex, prov in CDN_HEADER_SIGNS:
        if header in hdrs and re.search(regex, hdrs[header], re.IGNORECASE):
            if provider is None:
                provider = prov
            signals.append(f"header {header}: {hdrs[header]}")

    if provider is None and res.text:
        body = res.text[:5000].lower()
        for regex, prov in CDN_BODY_SIGNS:
            if re.search(regex, body):
                provider = prov
                signals.append(f"body: {prov}")
                break

    chain, final, _meta = walk_cname_chain(host)
                       
    for hop in chain:
        _pattern, service = match_cloud_service(hop['to'])
        if service:
            signals.append(f"cname: {hop['to']} ({service})")
            if provider is None:
                provider = service

    return {'is_cdn': provider is not None, 'provider': provider, 'signals': signals}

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
# =========================================================
# Pro: Port scanner
# =========================================================
import concurrent.futures
import errno

# ---------- Service / banner fingerprints ----------
# Maps port → default expected service (used as hint when no banner read).
_PORT_SERVICE_HINT = {
    21:    'ftp',
    22:    'ssh',
    23:    'telnet',
    25:    'smtp',
    53:    'dns',
    80:    'http',
    110:   'pop3',
    111:   'rpcbind',
    135:   'msrpc',
    137:   'netbios-ns',
    138:   'netbios-dgm',
    139:   'netbios-ssn',
    143:   'imap',
    389:   'ldap',
    443:   'https',
    445:   'smb',
    465:   'smtps',
    587:   'submission',
    631:   'ipp',
    636:   'ldaps',
    873:   'rsync',
    993:   'imaps',
    995:   'pop3s',
    1080:  'socks',
    1433:  'mssql',
    1521:  'oracle',
    2049:  'nfs',
    2181:  'zookeeper',
    2375:  'docker',
    2376:  'docker-tls',
    3000:  'http-alt',
    3306:  'mysql',
    3389:  'rdp',
    4444:  'metasploit',
    5000:  'http-alt',
    5432:  'postgres',
    5672:  'amqp',
    5900:  'vnc',
    5984:  'couchdb',
    6379:  'redis',
    6443:  'kubernetes-api',
    7001:  'weblogic',
    8000:  'http-alt',
    8008:  'http-alt',
    8080:  'http-proxy',
    8081:  'http-alt',
    8088:  'http-alt',
    8443:  'https-alt',
    8888:  'http-alt',
    9000:  'http-alt',
    9042:  'cassandra',
    9090:  'http-alt',
    9200:  'elasticsearch',
    9300:  'elasticsearch-node',
    11211: 'memcached',
    15672: 'rabbitmq-mgmt',
    27017: 'mongodb',
    27018: 'mongodb',
    50000: 'db2',
}

# Banner regex patterns → service name (regardless of port)
_BANNER_PATTERNS = [
    (r'^SSH-([\d.]+)-([^\r\n]+)',                 'ssh'),
    (r'^220[- ]([^\r\n]*?(?:smtp|esmtp|postfix|exchange|sendmail|exim)[^\r\n]*)', 'smtp'),
    (r'^220[- ]([^\r\n]*(?:ftp|vsftpd|proftpd|pure-ftpd|filezilla)[^\r\n]*)',     'ftp'),
    (r'^\+OK',                                     'pop3'),
    (r'^\* OK',                                    'imap'),
    (r'^HTTP/[\d.]+\s+\d{3}',                      'http'),
    (r'Redis',                                     'redis'),
    (r'MySQL',                                     'mysql'),
    (r'PostgreSQL',                                'postgres'),
    (r'RFB\s+(\d{3}\.\d{3})',                      'vnc'),
    (r'\x00\x00\x00\x00',                          'rpc'),
    (r'AMQP',                                      'amqp'),
    (r'Memcached',                                 'memcached'),
    (r'MongoDB',                                   'mongodb'),
    (r'Elasticsearch',                             'elasticsearch'),
    (r'Docker',                                    'docker'),
]

# Ports whose service is TLS-aware (banner must be read via TLS handshake)
_TLS_PORTS = {443, 8443, 465, 993, 995, 636, 2376, 6443, 4433}

# Ports that benefit from an HTTP request (to trigger a banner)
_HTTP_PORTS = {80, 443, 8080, 8081, 8000, 8008, 8443, 8888, 9000, 9090,
               3000, 5000, 15672, 9200}


def _parse_banner(banner_bytes):
    """Try to identify the service from a raw banner."""
    if not banner_bytes:
        return None, None
    try:
        text = banner_bytes.decode('utf-8', errors='replace')
    except Exception:
        text = str(banner_bytes)
    text_stripped = text.strip()
    for pattern, service in _BANNER_PATTERNS:
        try:
            m = re.search(pattern, text_stripped, re.IGNORECASE)
            if m:
                return service, text_stripped[:200]
        except Exception:
            continue
    return None, text_stripped[:200] or None


def _read_banner(host, port, timeout=3.0, is_tls=False, request_http=False):
    """Read a banner / probe response from an open port."""
    banner = b''
    try:
        sock = socket.create_connection((host, port), timeout=timeout)
    except Exception:
        return None

    try:
        sock.settimeout(timeout)

        if is_tls:
            try:
                ctx = ssl.create_default_context()
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
                sock = ctx.wrap_socket(sock, server_hostname=host)
            except Exception:
                try:
                    sock.close()
                except Exception:
                    pass
                return None

        if request_http:
            try:
                req = (f"HEAD / HTTP/1.0\r\n"
                       f"Host: {host}\r\n"
                       f"User-Agent: SubLeak-Pro/6.1\r\n"
                       f"Connection: close\r\n\r\n").encode()
                sock.sendall(req)
            except Exception:
                pass

        # Read up to 2048 bytes; timeout-friendly
        try:
            sock.settimeout(timeout)
            banner = sock.recv(2048)
        except socket.timeout:
            pass
        except Exception:
            pass

    finally:
        try:
            sock.close()
        except Exception:
            pass

    return banner


def _scan_single_port(host, port, timeout=2.0, tls_probe=True,
                       http_probe=True, banner_read=True,
                       retry_on_flaky=True):
    """Scan a single port. Returns a structured result dict."""
    result = {
        'port':         port,
        'open':         False,
        'service':      None,
        'service_hint': _PORT_SERVICE_HINT.get(port),
        'banner':       None,
        'tls':          False,
        'error':        None,
        'via_retry':    False,
    }

    def _try_connect():
        try:
            with socket.create_connection((host, port), timeout=timeout):
                return True, None
        except socket.timeout:
            return False, 'timeout'
        except ConnectionRefusedError:
            return False, 'refused'
        except socket.gaierror as e:
            return False, f'dns: {e}'
        except OSError as e:
            if e.errno in (errno.EHOSTUNREACH, errno.ENETUNREACH):
                return False, 'unreachable'
            return False, f'os: {e}'
        except Exception as e:
            return False, f'{type(e).__name__}: {e}'

    opened, err = _try_connect()

    # Retry once on transient errors (timeouts, refusals on overloaded hosts)
    if not opened and retry_on_flaky and err in ('timeout', 'refused'):
        time.sleep(0.2)
        opened, err = _try_connect()
        if opened:
            result['via_retry'] = True

    result['open'] = opened
    if not opened:
        result['error'] = err
        return result

    # ---- Banner / service probe ----
    if banner_read:
        is_tls = tls_probe and port in _TLS_PORTS
        req_http = http_probe and (port in _HTTP_PORTS or is_tls)

        raw = _read_banner(host, port,
                           timeout=timeout + 1.0,
                           is_tls=is_tls,
                           request_http=req_http)
        if raw:
            svc, text = _parse_banner(raw)
            result['service'] = svc
            result['banner']  = text
            result['tls']     = bool(is_tls)

        # If TLS port but banner read failed, try TLS anyway
        if not raw and is_tls:
            raw_tls = _read_banner(host, port,
                                   timeout=timeout + 1.0,
                                   is_tls=True,
                                   request_http=False)
            if raw_tls:
                svc, text = _parse_banner(raw_tls)
                result['service'] = svc
                result['banner']  = text
                result['tls']     = True

        # If HTTP port and still no banner, try one plain HTTP request
        if not raw and not is_tls and port in _HTTP_PORTS and http_probe:
            raw_http = _read_banner(host, port,
                                    timeout=timeout + 1.0,
                                    is_tls=False,
                                    request_http=True)
            if raw_http:
                svc, text = _parse_banner(raw_http)
                result['service'] = svc
                result['banner']  = text

    # Service fallback: port hint
    if not result['service']:
        result['service'] = result['service_hint']

    return result


def scan_ports(host, ports=None, threads=20, timeout=2.0,
               tls_probe=True, http_probe=True, banner_read=True,
               retry_on_flaky=True, return_details=False,
               include_common=True):
    """
    Pro port scanner.

    Improvements over the original:
      - Threaded scanning (default 20 workers).
      - Banner / service detection (SSH, SMTP, HTTP, TLS, Redis, …).
      - TLS-aware probing on TLS ports.
      - HTTP-trigger probing via `HEAD / HTTP/1.0`.
      - Per-port metadata: service, service_hint, banner, tls, error, via_retry.
      - One retry on transient timeout/refused errors.
      - Configurable port list + extended common port coverage.
      - Legacy behaviour: returns a sorted list of open port numbers by
        default; pass return_details=True for the rich per-port dicts.
    """
    if not host:
        return []

    host = normalize_host(host)

    # Default port set — combines the original 12 with extended coverage
    DEFAULT_PORTS = (
        80, 443, 8080, 8443, 21, 22, 25, 3306, 5432, 6379, 27017,
        # Extended defaults
        23, 53, 110, 143, 389, 445, 465, 587, 636, 993, 995,
        1080, 1433, 1521, 2049, 2181, 2375, 2376,
        3000, 3389, 4444, 5000, 5672, 5900, 5984,
        6443, 7001, 8000, 8008, 8081, 8088, 8888, 9000, 9042, 9090,
        9200, 9300, 11211, 15672, 27018, 50000,
    )
    EXTENDED_PORTS = (
        1, 7, 9, 13, 17, 19, 37, 49, 79, 88, 102, 113, 119, 123,
        179, 199, 211, 264, 389, 427, 444, 497, 514, 543,
        548, 554, 587, 593, 625, 631, 646, 873, 990, 1025, 1026,
        1027, 1028, 1029, 1110, 1433, 1720, 1723, 1755, 1900, 2000,
        2001, 2049, 2121, 2717, 3000, 3128, 3306, 3389, 3986,
        4899, 5000, 5009, 5051, 5060, 5101, 5190, 5357, 5432,
        5631, 5666, 5800, 5900, 6000, 6001, 6646, 7070, 8000, 8008,
        8009, 8080, 8081, 8443, 8888, 9100, 9999, 10000, 32768,
        49152, 49153, 49154, 49155, 49156, 49157,
    )

    if ports is None:
        ports = DEFAULT_PORTS
        if include_common:
            ports = tuple(sorted(set(DEFAULT_PORTS) | set(EXTENDED_PORTS)))
    else:
        ports = tuple(ports)
        if include_common:
            ports = tuple(sorted(set(ports) | set(DEFAULT_PORTS)))

    # Deduplicate and sort
    ports = sorted(set(int(p) for p in ports if 0 < int(p) <= 65535))

    details = []

    # Threaded scanning — each worker scans one port
    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, threads)) as ex:
        future_map = {
            ex.submit(_scan_single_port, host, p, timeout,
                      tls_probe, http_probe, banner_read, retry_on_flaky): p
            for p in ports
        }
        for fut in concurrent.futures.as_completed(future_map):
            try:
                r = fut.result()
                if r:
                    details.append(r)
            except Exception:
                # Never let a single-port failure kill the scan
                continue

    # Sort results by port number for consistent output
    details.sort(key=lambda x: x['port'])

    if return_details:
        return details

    return [r['port'] for r in details if r['open']]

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
# =========================================================
# Pro: Tech fingerprinting — v2
# =========================================================
# Expanded DB with separate buckets so we can produce evidence.
# Structure:
#   name -> {
#     'body':       [regex, ...],
#     'headers':    {header_name: regex, ...},
#     'cookies':    [cookie_name_or_regex, ...],
#     'meta':       {meta_name: regex, ...},        # <meta name="generator" ...>
#     'script_src': [regex, ...],                   # <script src="..."> patterns
#     'version':    regex,                          # optional version extractor
#   }
TECH_DB = {
    'WordPress': {
        'body':       [r'wp-content', r'wp-includes', r'/wp-json/'],
        'headers':    {'x-powered-by': r'wordpress', 'link': r'api\.w\.org'},
        'meta':       {'generator': r'^wordpress\s?([\d.]+)?'},
        'cookies':    [r'^wordpress_'],
        'version':    r'WordPress\s?([\d.]+)',
    },
    'Drupal': {
        'body':       [r'Drupal', r'sites/default/files'],
        'headers':    {'x-generator': r'drupal\s?([\d.]+)?', 'x-drupal-cache': r'.'},
        'meta':       {'generator': r'^drupal\s?([\d.]+)?'},
        'cookies':    [r'^S?SESS'],
        'version':    r'Drupal\s?([\d.]+)',
    },
    'Joomla': {
        'body':       [r'/media/system/js/', r'Joomla!'],
        'meta':       {'generator': r'^joomla!\s?([\d.]+)?'},
        'cookies':    [r'^[0-9a-f]{32}$'],
        'version':    r'Joomla!\s?([\d.]+)',
    },
    'React': {
        'body':       [r'__REACT_DEVTOOLS', r'data-reactroot', r'react\.production\.min'],
        'script_src': [r'react(?:-dom)?(?:\.production)?(?:\.min)?\.js'],
    },
    'Angular': {
        'body':       [r'ng-version="([\d.]+)"', r'ng-app'],
        'headers':    {'x-angular-version': r'([\d.]+)'},
        'script_src': [r'angular(?:\.min)?\.js'],
        'version':    r'ng-version="([\d.]+)"',
    },
    'Vue.js': {
        'body':       [r'__vue__', r'vue\.js'],
        'script_src': [r'vue(?:\.runtime)?(?:\.min)?\.js'],
    },
    'jQuery': {
        'body':       [r'jquery(?:-[\d.]+)?(?:\.min)?\.js'],
        'script_src': [r'jquery(?:-([\d.]+))?(?:\.min)?\.js'],
        'version':    r'jquery[/-]([\d.]+)',
    },
    'Bootstrap': {
        'body':       [r'bootstrap'],
        'script_src': [r'bootstrap(?:-([\d.]+))?(?:\.min)?\.js'],
        'version':    r'bootstrap[/-]([\d.]+)',
    },
    'Cloudflare': {
        'body':       [r'cloudflare'],
        'headers':    {'cf-ray': r'.', 'server': r'cloudflare', 'cf-cache-status': r'.'},
    },
    'Nginx': {
        'headers':    {'server': r'nginx(?:/([\d.]+))?'},
        'version':    r'nginx/([\d.]+)',
    },
    'Apache': {
        'headers':    {'server': r'apache(?:/([\d.]+))?'},
        'version':    r'apache/([\d.]+)',
    },
    'IIS': {
        'headers':    {'server': r'Microsoft-IIS(?:/([\d.]+))?'},
        'version':    r'Microsoft-IIS/([\d.]+)',
    },
    'PHP': {
        'headers':    {'x-powered-by': r'PHP(?:/([\d.]+))?', 'set-cookie': r'PHPSESSID'},
        'body':       [r'PHPSESSID'],
        'version':    r'PHP/([\d.]+)',
    },
    'Next.js': {
        'body':       [r'__NEXT_DATA__', r'/_next/'],
        'headers':    {'x-nextjs-cache': r'.', 'x-powered-by': r'next\.js'},
        'script_src': [r'/_next/static/'],
    },
    'Node.js': {
        'headers':    {'x-powered-by': r'Express'},
        'body':       [r'Express'],
    },
    'Django': {
        'body':       [r'csrfmiddlewaretoken'],
        'cookies':    [r'^csrftoken$', r'^django_language$'],
    },
    'Flask': {
        'headers':    {'server': r'Werkzeug(?:/([\d.]+))?'},
        'body':       [r'Werkzeug'],
        'cookies':    [r'^session$'],
        'version':    r'Werkzeug/([\d.]+)',
    },
    'Laravel': {
        'cookies':    [r'^laravel_session$', r'^XSRF-TOKEN$'],
        'body':       [r'laravel_session'],
    },
    'Ruby on Rails': {
        'headers':    {'x-runtime': r'([\d.]+)', 'x-request-id': r'.'},
        'body':       [r'csrf-token', r'data-remote'],
    },
    'Spring': {
        'body':       [r'Whitelabel Error Page', r'Spring'],
        'headers':    {'x-application-context': r'.'},
    },
    'ASP.NET': {
        'body':       [r'__VIEWSTATE', r'__EVENTVALIDATION', r'ASP\.NET'],
        'cookies':    [r'^ASP\.NET_SessionId$', r'^\.ASPXAUTH$'],
        'headers':    {'x-aspnet-version': r'([\d.]+)', 'x-aspnetmvc-version': r'([\d.]+)'},
        'version':    r'ASP\.NET\s?([\d.]+)',
    },
    'GraphQL': {
        'body':       [r'graphql'],
        'headers':    {'content-type': r'application/graphql'},
    },
    'Swagger': {
        'body':       [r'swagger', r'openapi'],
    },
    'GitLab': {
        'body':       [r'gitlab'],
        'cookies':    [r'^_gitlab_session$'],
        'meta':       {'content': r'GitLab'},
    },
    'Jenkins': {
        'headers':    {'x-jenkins': r'([\d.]+)'},
        'body':       [r'jenkins'],
        'version':    r'Jenkins\s?([\d.]+)',
    },
    'Grafana': {
        'body':       [r'grafana'],
        'cookies':    [r'^grafana_sess$'],
    },
    'Kibana': {
        'body':       [r'kibana'],
        'headers':    {'kbn-name': r'.', 'kbn-version': r'([\d.]+)'},
        'version':    r'kbn-version:\s*([\d.]+)',
    },
    # ---- Newly added ----
    'Magento': {
        'body':       [r'Mage\.Cookies', r'/skin/frontend/', r'mage/cookies'],
        'cookies':    [r'^frontend$', r'^adminhtml$'],
        'headers':    {'x-magento-cache-debug': r'.'},
    },
    'PrestaShop': {
        'meta':       {'generator': r'^prestashop'},
        'body':       [r'prestashop'],
        'cookies':    [r'^PrestaShop-'],
    },
    'WooCommerce': {
        'body':       [r'woocommerce'],
        'cookies':    [r'^woocommerce_'],
    },
    'Shopify': {
        'headers':    {'x-shopify-stage': r'.', 'x-shopid': r'.', 'x-shardid': r'.'},
        'body':       [r'cdn\.shopify\.com'],
    },
    'Ghost': {
        'meta':       {'generator': r'^ghost\s?([\d.]+)?'},
        'body':       [r'ghost-url', r'ghost\.org'],
        'version':    r'Ghost\s?([\d.]+)',
    },
    'Squarespace': {
        'body':       [r'squarespace'],
        'meta':       {'generator': r'^squarespace'},
    },
    'Wix': {
        'body':       [r'wix\.com', r'wixstatic\.com'],
        'meta':       {'generator': r'^wix'},
    },
    'Typecho': {
        'meta':       {'generator': r'^typecho'},
    },
    'Hexo': {
        'meta':       {'generator': r'^hexo'},
    },
    'Hugo': {
        'meta':       {'generator': r'^hugo\s?([\d.]+)?'},
        'version':    r'Hugo\s?([\d.]+)',
    },
    'Tailwind CSS': {
        'body':       [r'tailwind'],
        'script_src': [r'tailwindcss'],
    },
    'Font Awesome': {
        'body':       [r'font-?awesome'],
        'script_src': [r'font-?awesome'],
    },
    'Google Analytics': {
        'body':       [r'gtag\(', r'googletagmanager\.com/gtag/js', r'google-analytics\.com/analytics\.js', r'UA-\d+-\d+', r'G-[A-Z0-9]{8,}'],
    },
    'Google Tag Manager': {
        'body':       [r'googletagmanager\.com/gtm\.js', r'GTM-[A-Z0-9]+'],
    },
    'Facebook Pixel': {
        'body':       [r'connect\.facebook\.net', r'fbq\('],
    },
    'Hotjar': {
        'body':       [r'static\.hotjar\.com'],
    },
    'Sentry': {
        'body':       [r'sentry\.io', r'__SENTRY__'],
    },
}


def detect_tech(res, include_evidence=True, include_confidence=True):
    """
    Pro tech fingerprinting.

    Improvements over the original:
      - Structured DB with SEPARATE buckets for body / headers / cookies /
        meta tags / script-src patterns — every match is traceable to a
        specific signal.
      - Multi-signal confidence scoring: single-source match = 'low',
        two sources = 'medium', three+ sources = 'high'. Helps separate
        genuine detections from guesswork.
      - Version extraction when the fingerprint exposes one
        (e.g. 'Nginx:1.18.0', 'WordPress:6.4.2', 'PHP:8.1').
      - Cookie name matching — many techs reveal themselves only in
        Set-Cookie (Laravel, Django, ASP.NET, etc.).
      - Meta tag detection — <meta name="generator" content="...">
        (WordPress, Drupal, Joomla, Ghost, PrestaShop, Hugo, etc.).
      - Script-src detection — pattern matches inside <script src="...">
        (jQuery version, Bootstrap version, React/Vue bundles).
      - Expands coverage with new techs: Magento, PrestaShop,
        WooCommerce, Shopify, Ghost, Squarespace, Wix, Typecho, Hexo,
        Hugo, Tailwind, Font Awesome, Google Analytics/Tag Manager,
        Facebook Pixel, Hotjar, Sentry.
      - Returns a rich dict when `include_evidence=True` (default) with
        per-tech detail; legacy list-of-strings preserved when
        `include_evidence=False`.

    Returns (default / rich mode):
        {
          'detected':    ['WordPress', 'PHP', 'Nginx', ...],
          'versions':    {'Nginx': '1.18.0', 'PHP': '8.1', ...},
          'evidence':    {
              'WordPress': {
                  'confidence': 'high',
                  'signals': [
                      {'source': 'body',    'match': 'wp-content'},
                      {'source': 'meta',    'match': 'WordPress 6.4.2'},
                      {'source': 'cookie',  'match': 'wordpress_logged_in'},
                  ],
                  'version': '6.4.2',
              },
              ...
          },
          'servers':     {'server': 'nginx/1.18.0', 'x-powered-by': 'PHP/8.1'},
        }

    Returns (legacy mode, include_evidence=False):
        ['Nginx:1.18.0', 'PHP:8.1', 'WordPress:6.4.2', ...]   # sorted
    """
    text = res.text if res.text else ''
    text_low = text.lower() if text else ''
    headers_blob = ' '.join(f"{k}: {v}" for k, v in res.headers.items()).lower()

    # ---- Extract structured signals ----
    server = res.headers.get('Server', '')
    powered = res.headers.get('X-Powered-By', '')

    # Cookies from Set-Cookie (may be multiple)
    cookies = []
    try:
        set_cookie = res.headers.get('Set-Cookie', '')
        if set_cookie:
            # naive split by comma — good enough for fingerprinting
            for chunk in set_cookie.split(','):
                name = chunk.strip().split('=')[0].strip()
                if name:
                    cookies.append(name.lower())
    except Exception:
        pass
    # Also try requests' cookies jar
    try:
        for c in res.cookies:
            cookies.append(c.name.lower())
    except Exception:
        pass
    cookies_blob = ' '.join(cookies)

    # Meta tags — quick parse of <meta name="..." content="...">
    meta_tags = {}
    try:
        soup = BeautifulSoup(text, 'html.parser') if text else None
        if soup:
            for m in soup.find_all('meta'):
                name = (m.get('name') or m.get('property') or '').strip().lower()
                content = (m.get('content') or '').strip()
                if name:
                    meta_tags[name] = content
    except Exception:
        pass

    # Script src URLs
    script_srcs = []
    try:
        soup = BeautifulSoup(text, 'html.parser') if text else None
        if soup:
            for s in soup.find_all('script', src=True):
                src = s.get('src', '').strip()
                if src:
                    script_srcs.append(src)
    except Exception:
        pass
    script_blob = ' '.join(script_srcs).lower()

    # ---- Fingerprint scan ----
    evidence = {}
    versions = {}

    for tech, spec in TECH_DB.items():
        signals = []
        version = None

        # Body patterns
        for pat in spec.get('body', []):
            try:
                if re.search(pat, text_low, re.IGNORECASE):
                    signals.append({'source': 'body', 'match': pat})
                    # Try to pull version from full text
                    if spec.get('version'):
                        vm = re.search(spec['version'], text, re.IGNORECASE)
                        if vm and vm.groups():
                            version = version or vm.group(1)
            except Exception:
                continue

        # Header patterns
        for header_name, pat in spec.get('headers', {}).items():
            hv = res.headers.get(header_name, '')
            if not hv:
                continue
            try:
                if re.search(pat, str(hv), re.IGNORECASE):
                    signals.append({'source': f'header:{header_name}', 'match': str(hv)[:80]})
                    if spec.get('version'):
                        vm = re.search(spec['version'], str(hv), re.IGNORECASE)
                        if vm and vm.groups():
                            version = version or vm.group(1)
            except Exception:
                continue

        # Cookie patterns
        for pat in spec.get('cookies', []):
            try:
                if re.search(pat, cookies_blob, re.IGNORECASE):
                    signals.append({'source': 'cookie', 'match': pat})
            except Exception:
                continue

        # Meta tag patterns
        for meta_name, pat in spec.get('meta', {}).items():
            mv = meta_tags.get(meta_name, '')
            if not mv:
                continue
            try:
                if re.search(pat, mv, re.IGNORECASE):
                    signals.append({'source': f'meta:{meta_name}', 'match': mv[:80]})
                    if spec.get('version'):
                        vm = re.search(spec['version'], mv, re.IGNORECASE)
                        if vm and vm.groups():
                            version = version or vm.group(1)
            except Exception:
                continue

        # Script src patterns
        for pat in spec.get('script_src', []):
            try:
                if re.search(pat, script_blob, re.IGNORECASE):
                    signals.append({'source': 'script', 'match': pat})
                    if spec.get('version'):
                        vm = re.search(spec['version'], script_blob, re.IGNORECASE)
                        if vm and vm.groups():
                            version = version or vm.group(1)
            except Exception:
                continue

        # Deduplicate signals by (source, match)
        if signals:
            seen = set()
            uniq = []
            for s in signals:
                key = (s['source'], s['match'])
                if key not in seen:
                    seen.add(key)
                    uniq.append(s)
            signals = uniq

            # Confidence: source-type diversity
            source_types = {s['source'].split(':')[0] for s in signals}
            if len(source_types) >= 3:
                confidence = 'high'
            elif len(source_types) == 2:
                confidence = 'medium'
            else:
                confidence = 'low'

            entry = {
                'confidence': confidence,
                'signals':    signals,
            }
            if version:
                entry['version'] = version
                versions[tech] = version

            evidence[tech] = entry

    # ---- Server / powered-by breadcrumbs (kept for legacy output) ----
    servers = {}
    if server:  servers['server'] = server
    if powered: servers['x-powered-by'] = powered

    # ---- Build return ----
    detected = sorted(evidence.keys())

    if not include_evidence:
        # Legacy: flat sorted list, tech:version format
        legacy = []
        for t in detected:
            v = evidence[t].get('version')
            legacy.append(f"{t}:{v}" if v else t)
        if server:  legacy.append(f"Server: {server}")
        if powered: legacy.append(f"X-Powered-By: {powered}")
        return sorted(set(legacy))

    result = {
        'detected': detected,
        'versions': versions,
        'evidence': evidence,
        'servers':  servers,
    }
    if not include_confidence:
        for t in result['evidence']:
            result['evidence'][t].pop('confidence', None)

    return result
                          
def confirm_takeover_by_body(res):
    if not res:
        return None
    body = (res.text or '')[:20000]
    for sign in TAKEOVER_BODY_SIGNS:
        if sign.lower() in body.lower():
            return sign
    return None

# =========================================================
# Core subdomain check (pro v6)
# =========================================================
def check_subdomain(subdomain):
    result = {'subdomain': subdomain, 'valid': False}

    ips = resolve_a(subdomain)
    if not ips:
        return result
    a_info = resolve_a_with_info(subdomain)
    if a_info.get('via') and a_info['via'] != 'default':
        print(Fore.YELLOW + f"    [~] resolved via fallback: {a_info['via']}")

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
    dns_summary = result['dns'].get('summary', {})
    if dns_summary:
        dns_line = "    [DNS] " + " ".join(f"{k}={v}" for k, v in dns_summary.items()) \
                   + f"  (TTL {result['dns'].get('ttl_min')}-{result['dns'].get('ttl_max')})"
        print(Fore.CYAN + dns_line)
        result['dns_line'] = dns_line

    # CNAME chain walk
    chain, final, chain_meta = walk_cname_chain(subdomain)
    if chain:
        result['cname_chain'] = chain
        result['cname_meta'] = chain_meta
        chain_str = ' -> '.join([h['to'] for h in chain])
        chain_line = f"    [N] CNAME chain: {subdomain} -> {chain_str}"
        print(Fore.MAGENTA + chain_line)
        result['cname_chain_line'] = chain_line

        # ---- Pro: dangling parent chain walk ----
        for hop in chain:
            parent_check = check_registrable(hop['to'])
            if parent_check['dangling']:
                cls = parent_check['classification']
                msg = f"    [!] DANGLING CNAME TARGET [{cls}]: {hop['to']}"
                print(Fore.RED + msg)
                result.setdefault('dangling_targets', []).append(hop['to'])
                result.setdefault('dangling_lines', []).append(msg)

        # ---- Pro: walk up parents ----
        up = walk_up_parents(subdomain, target_domain_global)
        if up:
            for p in up:
                cls = p.get('classification', 'dangling')
                tag = "DANGLING" if cls in ('dangling', 'nxdomain') else cls.upper()
                msg = f"    [!] PARENT ZONE [{tag}]: {p['parent']}"
                print(Fore.RED + msg)
                result.setdefault('dangling_parents', []).append(p['parent'])
                result.setdefault('dangling_parent_lines', []).append(msg)

    # Tech
    tech = detect_tech(res, include_evidence=False)   # legacy list
    if tech:
        tech_line = f"    [T] Tech: {', '.join(tech)}"
        print(Fore.CYAN + tech_line)
        result['tech'] = tech
        result['tech_line'] = tech_line

    tech_rich = detect_tech(res, include_evidence=True)
    result['tech_rich'] = tech_rich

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
    port_details = scan_ports(subdomain, return_details=True, threads=8)
    open_ports = [d['port'] for d in port_details if d['open']]
    if open_ports:
        result['ports'] = open_ports
        result['port_details'] = port_details
        # Emit a per-port line for interesting services
        service_summary = []
        for d in port_details:
            if not d['open']:
                continue
            svc = d['service'] or d['service_hint'] or 'unknown'
            tls_tag = ' [tls]' if d['tls'] else ''
            service_summary.append(f"{d['port']}/{svc}{tls_tag}")
        print(Fore.BLUE + f"    [P] Open ports: {', '.join(service_summary)}")

        # High-value flagging
        for d in port_details:
            if not d['open']:
                continue
            svc = (d['service'] or '').lower()
            # Database / admin services visible on the internet
            if svc in ('mysql', 'postgres', 'redis', 'mongodb', 'memcached',
                       'elasticsearch', 'docker', 'rdp', 'vnc', 'telnet'):
                msg = f"    [!!] EXPOSED {svc.upper()} on {subdomain}:{d['port']}"
                print(Fore.RED + Style.BRIGHT + msg)
                result.setdefault('exposed_services', []).append(msg)

        # Extra TLS certs on non-443 TLS ports
        for d in port_details:
            if d['open'] and d['tls'] and d['port'] != 443:
                extra_cert = dump_certificate(subdomain, port=d['port'])
                if extra_cert.get('cert'):
                    result.setdefault('extra_certs', {})[d['port']] = extra_cert

    # ---- Pro: NS delegation takeover ----
    ns_info = check_ns_delegation(subdomain)
    if ns_info:
        result['ns_delegation'] = ns_info
        if ns_info['dangling']:
            msg = f"    [!!] NS DELEGATION TAKEOVER: {subdomain} -> dangling NS {ns_info['dangling']}"
            print(Fore.RED + Style.BRIGHT + msg)
            result.setdefault('ns_takeover', []).append(msg)

    # ---- Pro: MX takeover ----
    mx_hits = check_mx_takeover(subdomain)
    if mx_hits:
        result['mx_takeover'] = mx_hits
        result['mx_takeover_details'] = mx_hits
        host_list = [h['mx'] for h in mx_hits]
        msg = f"    [!!] MX TAKEOVER: {subdomain} -> {host_list}"
        print(Fore.RED + Style.BRIGHT + msg)
        result.setdefault('mx_takeover_lines', []).append(msg)

    # ---- Pro: TXT verification inheritance ----
    verif = check_verification_txt(subdomain)
    if verif:
        result['verification_txt'] = verif
        for v in verif:
            if v['kind'] != 'verification':
                continue
            token_preview = f" (token={v['token']})" if v.get('token') else ""
            src_tag = f"[{v['source']}]" if v['source'] != 'subdomain' else ""
            msg = f"    [V] VERIFICATION INHERITANCE{src_tag}: {v['provider']}{token_preview} on {v['txn_name']}"
            print(Fore.YELLOW + msg)
            result.setdefault('verification_lines', []).append(msg)

    # ---- Pro: CAA audit ----
    caa = check_caa(subdomain)
    if caa:
        result['caa'] = caa
        # Build a compact human line
        allows = caa.get('effective_allows') or []
        policy = caa.get('policy', 'unknown')
        inherited_tag = f" [inherited from {caa['found_at']}]" if caa.get('inherited_from') else ""
        allows_str = ", ".join(allows[:3]) if allows else "none"
        caa_line = (f"    [A] CAA: policy={policy}{inherited_tag} "
                    f"allows=[{allows_str}] records={len(caa['records'])}")
        print(Fore.CYAN + caa_line)
        result['caa_line'] = caa_line

        pins = caa.get('parameters') or {}
        if pins:
            pin_str = ', '.join(
                f"{ca}({', '.join(f'{k}={v}' for k, v in ps.items())})"
                for ca, ps in pins.items())
            pin_line = f"    [A] CAA pin: {pin_str}"
            print(Fore.CYAN + pin_line)
            result['caa_pins_line'] = pin_line

        # Surface warnings
        for w in caa.get('warnings', []):
            msg = f"    [A!] CAA warning: {w}"
            print(Fore.YELLOW + msg)
            result.setdefault('caa_warnings', []).append(msg)

    # ---- Pro: parked domain detection ----
    parked = is_parked_domain(res)
    if parked:
        result['parked'] = parked
        msg = f"    [!] PARKED DOMAIN PAGE detected ({parked}) — possible parked-target takeover"
        print(Fore.YELLOW + msg)
        result.setdefault('parked_lines', []).append(msg)

    # ---- Pro: provider-specific error mapping ----
    prov_err = identify_provider_error(res)
    if prov_err:
        result['provider_error'] = prov_err

    # Takeover (with full CNAME chain + provider error mapping)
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
def print_findings_summary(full_records, cert_analysis, mx_list, txt_records,
                           cdn_summary, axfr_results, wildcard_cname, auth_check,
                           target_domain):
    print(Fore.BLUE + "\n" + "=" * 70)
    print(Fore.CYAN + Style.BRIGHT + "  FINDINGS SUMMARY")
    print(Fore.BLUE + "=" * 70)

    active = len(full_records)
    takeover = [r for r in full_records if r.get('takeover')]
    confirmed = [r for r in full_records if r.get('takeover_confirmed')]
    expired = [r for r in full_records if (r.get('cert_info') or {}).get('cert', {}).get('expired')]
    with_ports = [r for r in full_records if r.get('ports')]
    with_cdn = [r for r in full_records if (r.get('cdn') or {}).get('is_cdn')]
    ns_take = [r for r in full_records if r.get('ns_takeover')]
    mx_take = [r for r in full_records if r.get('mx_takeover')]
    verif_inh = [r for r in full_records if r.get('verification_txt')]
    parked_hits = [r for r in full_records if r.get('parked')]
    dangling_targets = [r for r in full_records if r.get('dangling_targets')]

    print(Fore.CYAN + f"  Active subdomains:         {active}")
    print(Fore.MAGENTA + f"  Takeover candidates:       {len(takeover)}")
    print(Fore.RED + f"  Takeover confirmed:        {len(confirmed)}")
    print(Fore.RED + f"  Expired certificates:      {len(expired)}")
    print(Fore.YELLOW + f"  Hosts with open ports:     {len(with_ports)}")
    print(Fore.BLUE + f"  CDN-fronted hosts:         {len(with_cdn)}")

    print(Fore.RED + f"  NS delegation takeovers:   {len(ns_take)}")
    print(Fore.RED + f"  MX takeovers:              {len(mx_take)}")
    print(Fore.YELLOW + f"  TXT verification targets:  {len(verif_inh)}")
    print(Fore.YELLOW + f"  Parked domain pages:       {len(parked_hits)}")
    print(Fore.RED + f"  Dangling CNAME targets:    {len(dangling_targets)}")

    if wildcard_cname:
        print(Fore.RED + f"  Wildcard CNAME:            *.{target_domain} -> {wildcard_cname['target']} ({wildcard_cname['service']})")

    if auth_check and auth_check.get('mismatch'):
        print(Fore.RED + "  AUTHORITATIVE / RECURSIVE DNS MISMATCH detected")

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

    # High-confidence stack summary
    conf = Counter()
    for r in full_records:
        ev = (r.get('tech_rich') or {}).get('evidence', {})
        for t, info in ev.items():
            if info.get('confidence') == 'high':
                conf[t] += 1

    if conf:
        print(Fore.CYAN + "\n  High-confidence detections:")
        for tech, cnt in conf.most_common(10):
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

    if ns_take:
        print(Fore.RED + Style.BRIGHT + "\n  NS DELEGATION TAKEOVERS:")
        for r in ns_take:
            for line in r['ns_takeover']:
                print(Fore.RED + f"    {line}")

    if mx_take:
        print(Fore.RED + Style.BRIGHT + "\n  MX TAKEOVERS:")
        for r in mx_take:
            for h in r.get('mx_takeover', []):
                cls = h.get('classification', 'dangling').upper()
                print(Fore.RED + f"    - {r['subdomain']} -> {h['mx']} (pref {h['preference']}) [{cls}]")

    if verif_inh:
        print(Fore.YELLOW + "\n  TXT VERIFICATION INHERITANCE TARGETS:")
        for r in verif_inh[:10]:
            for v in r['verification_txt']:
                if v.get('kind') != 'verification':
                    continue
                token = f" token={v['token'][:16]}..." if v.get('token') else ""
                print(Fore.YELLOW + f"    - {r['subdomain']} | {v['provider']}{token}")

    # ---- Verification token reuse across assets ----
    token_map = {}   # token -> list of (subdomain, provider)
    for r in full_records:
        for v in (r.get('verification_txt') or []):
            tk = v.get('token')
            if tk:
                token_map.setdefault(tk, []).append((r['subdomain'], v['provider']))
    reused = {tk: hits for tk, hits in token_map.items() if len(hits) > 1}
    if reused:
        print(Fore.YELLOW + "\n  VERIFICATION TOKEN REUSE:")
        for token, hits in reused.items():
            print(Fore.YELLOW + f"    - token {token[:16]}...: {hits}")

    if parked_hits:
        print(Fore.YELLOW + "\n  PARKED DOMAIN PAGES:")
        for r in parked_hits:
            print(Fore.YELLOW + f"    - {r['subdomain']} ({r['parked']})")

    caa_warn = [r for r in full_records if r.get('caa_warnings')]
    if caa_warn:
        print(Fore.YELLOW + "\n  CAA WARNINGS:")
        for r in caa_warn[:10]:
            for w in r['caa_warnings']:
                print(Fore.YELLOW + f"    - {r['subdomain']}: {w.split(': ', 1)[-1]}")

    deny = [r for r in full_records if (r.get('caa') or {}).get('deny_all')]
    if deny:
        print(Fore.RED + Style.BRIGHT + f"\n  CAA DENY-ALL ({len(deny)} host(s)) — issuance blocked:")
        for r in deny[:10]:
            print(Fore.RED + f"    - {r['subdomain']}")

    exposed_services = Counter()
    for r in full_records:
        for line in r.get('exposed_services', []):
            m = re.search(r'EXPOSED\s+(\S+)', line)
            if m:
                exposed_services[m.group(1)] += 1

    if exposed_services:
        print(Fore.RED + Style.BRIGHT + "\n  EXPOSED SENSITIVE SERVICES:")
        for svc, cnt in exposed_services.most_common():
            print(Fore.RED + f"    - {svc}: {cnt} host(s)")

    if mx_list:
        print(Fore.CYAN + "\n  MX records:")
        for mx in mx_list:
            print(Fore.CYAN + f"    - {mx['preference']:>3}  {mx['host']}  {mx['ips']}")

    print(Fore.CYAN + "\n  TXT / SPF / DMARC:")
    pol = txt_records.get('policies', {})
    if pol.get('spf_present'):
        print(Fore.CYAN + f"    SPF:    present  all={pol.get('spf_all')}  providers={pol.get('spf_providers')}")
    else:
        print(Fore.RED + f"    SPF:    MISSING")
    if pol.get('dmarc_present'):
        print(Fore.CYAN + f"    DMARC:  present  p={pol.get('dmarc_p')}  pct={pol.get('dmarc_pct')}")
    else:
        print(Fore.RED + f"    DMARC:  MISSING")
    print(Fore.CYAN + f"    DKIM:   {len(pol.get('dkim_selectors', []))} selector(s)  "
                      f"{pol.get('dkim_selectors', [])}")
    if pol.get('bimi_present'):
        print(Fore.CYAN + f"    BIMI:   present")
    for v in txt_records['verification']:
        print(Fore.CYAN + f"      - {v['provider']}: {v['value'][:60]}")

    if txt_records.get('warnings'):
        print(Fore.YELLOW + "\n  EMAIL CONFIG WARNINGS:")
        for w in txt_records['warnings']:
            print(Fore.YELLOW + f"    - {w}")

    if cdn_summary:
        print(Fore.BLUE + "\n  CDN provider distribution:")
        for prov, cnt in cdn_summary.most_common():
            print(Fore.BLUE + f"    - {prov}: {cnt}")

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
    global target_domain_global
    print_banner()
    sniper_animation()
    target_domain, threads, save_output, do_brute, do_axfr = get_user_input()
    target_domain_global = target_domain

    # 0. Wildcard CNAME check (pro)
    print(Fore.BLUE + f"\n[*] Checking wildcard CNAME for *.{target_domain}...")
    wildcard_cname = detect_wildcard_cname(target_domain)
    if wildcard_cname:
        print(Fore.RED + f"    [!!] WILDCARD CNAME: *.{target_domain} -> {wildcard_cname['target']} ({wildcard_cname['service']})")
    else:
        print(Fore.CYAN + "    [>] No wildcard CNAME detected")

    # 0b. Authoritative vs recursive DNS check (pro)
    print(Fore.BLUE + f"\n[*] Authoritative vs recursive DNS check...")
    auth_check = check_authoritative(target_domain)
    if auth_check.get('mismatch'):
        print(Fore.RED + f"    [!] MISMATCH: auth={auth_check['authoritative_ips']} recursive={auth_check['recursive_ips']}")
    else:
        print(Fore.CYAN + f"    [>] auth={auth_check.get('authoritative_ips')[:3]} recursive={auth_check.get('recursive_ips')[:3]}")

    # 1. Wildcard DNS
    wildcard_info = detect_wildcard(target_domain)
    wildcard_ips = None
    if wildcard_info:
        wildcard_ips = wildcard_info.get('ips') or wildcard_info.get('aaaa') or []
        # if wildcard is CNAME-only, wildcard IPs will be empty — skip IP-based filtering
        if wildcard_info.get('confirmed'):
            print(Fore.RED + "    [!!] Wildcard CONFIRMED via public resolvers")
        if wildcard_info.get('cnames'):
            print(Fore.MAGENTA + f"    [!] Wildcard CNAME: {', '.join(wildcard_info['cnames'])}")
    

    # 2. MX / TXT analysis
    print(Fore.BLUE + f"\n[*] Analyzing MX records for {target_domain}...")
    mx_list = analyze_mx(target_domain)
    print(Fore.CYAN + f"    [>] {len(mx_list)} MX record(s)")
    for mx in mx_list:
        print(Fore.CYAN + f"        {mx['preference']:>3}  {mx['host']}  {mx['ips']}")

    print(Fore.BLUE + f"\n[*] Extracting TXT / SPF / DMARC for {target_domain}...")
    txt_records = extract_txt_records(target_domain)
    pol = txt_records['policies']
    print(Fore.CYAN + f"    [>] SPF={len(txt_records['spf'])}  DMARC={len(txt_records['dmarc'])}  "
                      f"DKIM={len(txt_records['dkim'])}  BIMI={len(txt_records['bimi'])}  "
                      f"Verif={len(txt_records['verification'])}  Other={len(txt_records['other'])}")

    if pol['spf_present']:
        all_q = pol['spf_all'] or '?'
        provs = ', '.join(pol['spf_providers']) if pol['spf_providers'] else 'none detected'
        print(Fore.CYAN + f"    [SPF] all={all_q}  providers=[{provs}]")
    if pol['dmarc_present']:
        p = pol['dmarc_p'] or '?'
        pct = f" pct={pol['dmarc_pct']}" if pol['dmarc_pct'] is not None else ''
        print(Fore.CYAN + f"    [DMARC] p={p}{pct}")
    if pol['dkim_selectors']:
        print(Fore.CYAN + f"    [DKIM] selectors: {', '.join(pol['dkim_selectors'])}")
    if pol['bimi_present']:
        print(Fore.CYAN + f"    [BIMI] present")
    if txt_records['warnings']:
        print(Fore.YELLOW + "\n    [!] Email configuration warnings:")
        for w in txt_records['warnings']:
            print(Fore.YELLOW + f"        - {w}")

    # 3. Zone transfer attempt
    axfr_results = {}
    if do_axfr:
        print(Fore.BLUE + f"\n[*] Attempting DNS zone transfer (AXFR)...")
        zone_apex = get_zone_apex(target_domain)
        if zone_apex != target_domain:
            print(Fore.MAGENTA + f"    [>] Zone apex for AXFR: {zone_apex}")
        nss = get_nameservers(zone_apex)
        print(Fore.MAGENTA + f"    [>] Nameservers: {nss}")
        axfr_results = attempt_axfr(zone_apex, nss)
        for ns, info in axfr_results.items():
            if info['success']:
                print(Fore.RED + f"    [!!] AXFR SUCCESS from {ns}: {len(info['records'])} records!")
            else:
                print(Fore.YELLOW + f"    [>] {ns}: {info['error']}")

    # 4. Subdomain enumeration
    found_subs = get_subdomains(target_domain, threads=threads, do_brute=do_brute)

    # 4a. Add AXFR-discovered hosts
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

    # 4b. Add wildcard CNAME target as a hint subdomain (pro: recursive sub-of-sub)
    if wildcard_cname:
        for s in list(found_subs):
            pass  # wildcard already implies many; skip mass-add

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
                for key in ('cname_chain_line', 'tech_line', 'cdn_line',
                            'missing_headers_line', 'cert_line', 'caa_line',
                            'caa_pins_line', 'dns_line',
                            'takeover', 'takeover_confirmed_msg'):
                    if r.get(key):
                        valid_results.append(r[key])
                for key in ('dangling_lines', 'dangling_parent_lines', 'ns_takeover',
                            'mx_takeover_lines', 'verification_lines', 'parked_lines',
                            'caa_warnings'):
                    for line in r.get(key, []):
                        valid_results.append(line)

    active = len(full_records)
    takeover_count = sum(1 for r in full_records if r.get('takeover'))
    confirmed = sum(1 for r in full_records if r.get('takeover_confirmed'))

    print(Fore.BLUE + "\n[*] Certificate comparison & analysis...")
    certs_for_compare = [r['cert_info'] for r in full_records if r.get('cert_info')]
    cert_analysis = compare_certs(certs_for_compare)

    cdn_summary = Counter()
    for r in full_records:
        c = r.get('cdn') or {}
        if c.get('is_cdn') and c.get('provider'):
            cdn_summary[c['provider']] += 1

    print_findings_summary(full_records, cert_analysis, mx_list, txt_records,
                           cdn_summary, axfr_results, wildcard_cname, auth_check,
                           target_domain)

    if save_output:
        base = target_domain.replace('.', '_')

        # TXT
        txt = f"{base}_report.txt"
        with open(txt, "w", encoding="utf-8") as f:
            f.write("SubLeak Pro v6.0 Scan Report\n")
            f.write(f"Target: {target_domain}\n")
            f.write(f"Date:   {time.strftime('%Y-%m-%d %H:%M:%S')}\n")
            f.write("=" * 70 + "\n\n")
            for line in valid_results:
                f.write(line + "\n")
            f.write("\n\n=== WILDCARD CNAME ===\n")
            f.write(json.dumps(wildcard_cname, indent=2, default=str))
            f.write("\n\n=== AUTH vs RECURSIVE ===\n")
            f.write(json.dumps(auth_check, indent=2, default=str))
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
                'wildcard_cname': wildcard_cname,
                'auth_check': auth_check,
                'mx': mx_list,
                'txt': txt_records,
                'axfr': axfr_results,
                'cdn_summary': dict(cdn_summary),
                'cert_analysis': cert_analysis,
                'results': full_records,
            }, f, indent=2, default=str)

        # Certs
        certs_file = f"{base}_certs.json"
        with open(certs_file, "w", encoding="utf-8") as f:
            json.dump(certs_for_compare, f, indent=2, default=str)

        # CSV
        csv_file = f"{base}_report.csv"
        with open(csv_file, "w", newline="", encoding="utf-8") as f:
            w = csv.writer(f)
            w.writerow(['subdomain', 'status', 'ip', 'scheme', 'title',
                        'cdn_provider', 'tech', 'tech_versions', 'ports', 'services',
                        'takeover', 'takeover_confirmed',
                        'ns_takeover', 'mx_takeover', 'mx_takeover_nx',
                        'mx_takeover_hosts', 'verification_txt',
                        'parked', 'dangling_parent',
                        'caa_policy', 'caa_inherited', 'caa_warnings', 'caa_params',
                        'cname', 'cname_service',
                        'cert_cn', 'cert_issuer', 'cert_expires',
                        'cert_days_left', 'cert_expired'])
            for r in full_records:
                c = (r.get('cert_info') or {}).get('cert', {})
                cdn = (r.get('cdn') or {}).get('provider', '')
                tech_versions = (r.get('tech_rich') or {}).get('versions', {})
                caa_info = r.get('caa') or {}
                services = '|'.join(
                    f"{d['port']}/{d.get('service') or d.get('service_hint') or 'unknown'}"
                    for d in (r.get('port_details') or []) if d.get('open')
                )
                w.writerow([
                    r['subdomain'], r.get('status'), ','.join(r.get('ip', [])),
                    r.get('scheme'), r.get('title', ''),
                    cdn or '',
                    '|'.join(r.get('tech', [])),
                    '|'.join(f"{k}:{v}" for k, v in tech_versions.items()),
                    ','.join(str(p) for p in r.get('ports', [])),
                    services,
                    'YES' if r.get('takeover') else '',
                    'YES' if r.get('takeover_confirmed') else '',
                    'YES' if r.get('ns_takeover') else '',
                    'YES' if r.get('mx_takeover') else '',
                    '|'.join(h['mx'] for h in (r.get('mx_takeover') or [])
                             if h.get('classification') == 'nxdomain'),
                    '|'.join(h['mx'] for h in (r.get('mx_takeover') or [])),
                    '|'.join(v['provider'] for v in (r.get('verification_txt') or [])) or '',
                    'YES' if r.get('parked') else '',
                    'YES' if r.get('dangling_parents') else '',
                    caa_info.get('policy', ''),
                    'YES' if caa_info.get('inherited_from') else '',
                    '|'.join(caa_info.get('warnings', [])),
                    '|'.join(f"{ca}:{','.join(f'{k}={v}' for k, v in ps.items())}"
                             for ca, ps in (caa_info.get('parameters') or {}).items()),
                    r.get('cname', ''), r.get('cname_service', ''),
                    c.get('common_name', ''), c.get('issuer_cn', ''),
                    c.get('notAfter', ''), c.get('days_left', ''),
                    'YES' if c.get('expired') else '',
                ])

        # Standalone email configuration CSV
        ec_csv = f"{base}_email_config.csv"
        with open(ec_csv, "w", newline="", encoding="utf-8") as f:
            w = csv.writer(f)
            w.writerow(['domain', 'spf_present', 'spf_all', 'spf_providers',
                        'dmarc_present', 'dmarc_p', 'dmarc_pct',
                        'dkim_selectors', 'bimi_present', 'warnings'])
            epol = txt_records['policies']
            w.writerow([
                target_domain,
                'YES' if epol['spf_present'] else '',
                epol['spf_all'] or '',
                '|'.join(epol['spf_providers']),
                'YES' if epol['dmarc_present'] else '',
                epol['dmarc_p'] or '',
                epol['dmarc_pct'] if epol['dmarc_pct'] is not None else '',
                '|'.join(epol['dkim_selectors']),
                'YES' if epol['bimi_present'] else '',
                '|'.join(txt_records['warnings']),
            ])

        print(Fore.BLUE + f"\n[*] Reports saved:")
        print(Fore.BLUE + f"    TXT   -> {txt}")
        print(Fore.BLUE + f"    JSON  -> {js}")
        print(Fore.BLUE + f"    CERTS -> {certs_file}")
        print(Fore.BLUE + f"    CSV   -> {csv_file}")
        print(Fore.BLUE + f"    EMAIL -> {ec_csv}")

    print(Fore.BLUE + "\n[*] Scan complete!")

if __name__ == "__main__":
    main()

