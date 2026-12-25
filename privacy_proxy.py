#!/usr/bin/env python3
"""Privacy proxy: replaces sensitive data with placeholders before it reaches the LLM, and puts the real values back in the reply.

    Claude Code -> rtk-proxy :18080 -> this proxy :18081 -> api.anthropic.com

/etc/hosts blocks api.anthropic.com for every other program. Only this proxy looks up the real address, so if it is down
or something bypasses it, nothing is sent.

~/.privacy-proxy/terms.txt          terms to always hide, one per line: `Project Garuda` or `COMPANY=Acme Bank`
~/.privacy-proxy/map.jsonl          placeholders and their real values. Secret, do not share.
~/.privacy-proxy/last_request.json  the last request exactly as it was sent to the AI, so you can check it yourself.
"""
import http.client
import ipaddress
import json
import os
import re
import socket
import ssl
import subprocess
import threading
from bisect import bisect_left, bisect_right
from collections import Counter
from functools import lru_cache
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from itertools import groupby
from pathlib import Path
from urllib.parse import urlsplit

PORT = 18081
KINDS = ("PERSON EMAIL PHONE NIK NPWP CARD NUMBER BIRTHDATE ADDRESS COMPANY DOMAIN IP MAC "
         "PASSWORD SECRET TOKEN APIKEY COOKIE PRIVKEY CONFIDENTIAL TEXT").split()
SECRET_KINDS = {"PASSWORD", "SECRET", "TOKEN", "APIKEY", "COOKIE"}
# a capital right before it means it is part of another word, unless that is the end of an escape: %2F, \u002F, \x2F
PLACEHOLDER = re.compile(rf"(?:(?<![A-Z])|(?<=%[0-9A-F]{{2}})|(?<=\\u00[0-9A-F]{{2}})|(?<=\\x[0-9A-F]{{2}}))(?:{'|'.join(KINDS)})-[0-9]+")

NOTE = ("A local privacy proxy replaced sensitive values in this conversation with placeholders: a kind in capitals, a hyphen "
        "and a number. Kinds: PERSON, BIRTHDATE, PHONE, NIK and NPWP (Indonesian ID and tax numbers), CARD, NUMBER (ID or account "
        "numbers), ADDRESS, COMPANY, PRIVKEY (private key), CONFIDENTIAL (confidential term), TEXT (other text), EMAIL, DOMAIN, IP, "
        "MAC, PASSWORD, SECRET, TOKEN, APIKEY, COOKIE. Each one stands for one real value, and it is swapped back before the user or "
        "a tool sees your output. So use placeholders as if they were the real values, in commands and files too: copy them exactly, "
        "never make up new ones, and never call them fake, invalid or redacted.")
DROPPED = "[privacy-proxy: image or PDF not sent, because its content cannot be checked]"

# ---------------------------------------------------------------- detection

# shortcut: names are found through a list of common Indonesian names, labels (`nama:`, `Pak`) and terms.txt,
# switch to an NER model if other names often slip through and the machine can handle it
STRONG = set("""
abdul abdullah abdurrahman achmad adhitya aditya adriansyah afifah agus ahmad aisyah ajeng aldi alfian amalia amelia aminah amir
ananda andhika andi andika andini andre andri andriani andriansyah anggi anggraini angga anisa annisa antonius anwar ardi ardiansyah
arief arif arifin arini aris arya aryo asep astuti asti atika aulia aziz azizah bagas bambang baskoro benny budi budiman budiono cahyo
cahyono candra chandra dadang damar darmawan dedi dedy deni denny desi desy devi dewi dhani dian diana dika dimas djoko dodi doni
donny dyah edi edwin eko endah endang erlangga erna ernawati erwin fadhil fadil fadli fahmi fahri faisal faizal farah farhan farid
fatimah fauzan fauzi febri febriana febrianti ferdi ferdian ferdinand ferry firdaus firman firmansyah fitria fitriani galih galuh
gilang ginting gunawan habib hadi hafiz halim hamdani hamid hamzah handayani handoko hanif hapsari haris harahap harjono hartati
hartono haryanto hasan hasanah hasanudin hendra hendri hendro heni henny herawati herlina herman hermawan hernawan heru hidayat
hidayah hidayatullah ibrahim ikhsan ilham ilyas imron indra indrawan indriani irawan irawati irfan irma irwan iskandar ismail iwan
jamal joko juliana junaidi jumadi kartini khairul khoirul komarudin krisna kristanto kurniawan kurniawati kusuma lilis liana lukman
lutfi luthfi maharani mahendra maulana megawati meilani mochamad mohamad mohammad muchlis muhamad muhammad mukhlis mulyadi mulyani
mulyono munir mustafa mustofa nabila nadia nasution ningsih ningrum novi novia novianti novita nugraha nugroho nuraini nurhayati
nurul nuryanto oktaviani pangestu paramita prabowo pradana prakoso pramono prasetya prasetyo pratama pratiwi priyanto purnomo
purwanto puspita putu rachmat rachmawati radit raditya rafi rahayu rahma rahmadani rahman rahmat rahmawati ramadhani rangga rani
ratih ratna ratnasari rendi rendra reni reza rian ridho ridwan rifai rifki rina rini riska risma rita rizal rizki rizky rizqi rohman
roni rosita rudi rudy rusdi rustam santi santoso sapto saputra saputri sasongko satrio setiawan setiawati setyawan setyo sholeh
sihombing silalahi silvia simanjuntak simbolon sinaga siregar siti slamet sofyan sudarmono sudirman sugeng sugiarto suharto suherman
sukarno sulaiman sulastri sulistyo sulistyowati sumarni sumiati sunarto sunaryo supardi supriadi supriyadi supriyanto suryadi suryana
suryani suryanto susanti susanto susilo susilowati sutanto sutrisno suwarno syaiful syahrul syarif taufan taufik tatang titin tommy
triyono ujang usman utomo vina wahid wahyu wahyudi wahyuni wawan wayan wibowo wibisono widiastuti widodo widya widyastuti wijaya
wijayanti winarno winarti wisnu wiwik wulandari yanti yanto yayan yayuk yogi yohanes yohana yudha yudhistira yudi yulia yuliana
yulianti yulianto yuni yuniarti yunita yusuf yusril zaenal zahra zainal zainuddin zaki zulkarnain zulkifli
albert alexander andreas andrew angela anthony benjamin brian caroline catherine christina christine christopher cynthia daniel david
dennis edward elizabeth emily eric felicia fransiska fransiskus gabriel george hendrik henry jacob james jason jeffrey jennifer jeremy
jessica john jonathan joseph joshua justin katherine kenneth kevin larry laura lisa margaret maria matthew melissa michael michelle
monica nancy natalia nathan nicholas nicole olivia patricia patrick peter philip rachel raymond rebecca richard robert ronald ryan
samuel sandra sarah stefanus stephanie stephen steven susan theresia thomas timothy valentina vanessa veronica vincent william
""".split())
# Names that are also ordinary words: only count as a name next to another name
WEAK = set("""
adi agung aji akbar alif amin anugerah ari ayu bagus bayu bima bunga cahaya cahya catur citra dewa dini dwi eka fajar fitri gede guntur
hakim hana hari ika imam iman indah intan ita jaya karya ketut kirana komang kurnia laksana lestari lia made maya mega melati mira
mulia murni nova nur nyoman permana permata puji purnama putra putri rama raka restu sakti sari satria setia sri surya teguh tiara
tri umar utama utami wati wira wulan yoga christian felix grace julia martin paul rose victor
""".split())


def _any_of(words):
    """Alternation grouped by first letter, so the regex does not try hundreds of names at every position. Longest first."""
    words = sorted(words, key=lambda w: (w[0], -len(w)))
    return "|".join(f"{c}(?:{'|'.join(w[1:] for w in g)})" for c, g in groupby(words, key=lambda w: w[0]))


KNOWN = re.compile(f"(?i:{_any_of(STRONG | WEAK)})")

# Well-known public hosts, including subdomains. Put a host in terms.txt to hide it anyway.
PUBLIC = set("""
localhost example.com example.net example.org github.com githubusercontent.com gitlab.com bitbucket.org python.org pypi.org
pythonhosted.org npmjs.com npmjs.org nodejs.org yarnpkg.com socket.io java.io asp.net ado.net google.com googleapis.com gstatic.com
mozilla.org w3.org whatwg.org json-schema.org schema.org ietf.org rfc-editor.org anthropic.com claude.com claude.ai openai.com
stackoverflow.com stackexchange.com microsoft.com apache.org gnu.org kernel.org debian.org ubuntu.com kali.org docker.com docker.io
owasp.org portswigger.net mitre.org nist.gov cloudflare.com jsdelivr.net unpkg.com cdnjs.com jquery.com react.dev reactjs.org vuejs.org
angular.io go.dev golang.org rust-lang.org crates.io php.net wikipedia.org metadata.google.internal host.docker.internal
""".split())
PUBLIC_IPS = {"0.0.0.0", "1.1.1.1", "8.8.8.8", "8.8.4.4", "169.254.169.254"}
# `user.id` in code is not a domain: labels that are common variable or column names
ID_OWNERS = set("""
account action address admin app article author balance bank block body book branch brand button cart cat category chat child city
class client code column comment company config contact content context conversation country course ctx current customer data db
department detail details device div doc document driver element employee entity entry err error evt event exports field file filter
folder form group header history hotel image info input invoice item job json key label lesson level line link list location log
member menu merchant message meta method model module name node notification obj object option order org organization owner package page
param params parent partner patient payload payment permission person photo plan player point policy post process product profile
project promo props provider query question reader record ref region region report req request res resource response result review role
room route row rule school section selected self seller service session setting shop site source staff state status step store student
sub subject subscription supplier tab table tag target task teacher team template tenant test that thread ticket token topic
transaction type unit update user users value variant vehicle vendor version video view visit voucher wallet warehouse window
agent batch channel credential issuer limit marketplace memory plugin vault
""".split())
CODE_ROOTS = {"this", "self", "req", "res", "ctx", "props", "params", "sys", "window", "document", "evt", "module", "process", "cls", "args"}


def host_ok(m):
    host = m[m.lastindex].lower().rstrip(".")
    return not re.fullmatch(r"[\d.]+", host) and not any(host == d or host.endswith("." + d) for d in PUBLIC)      # IPs have their own rule


def chain_ok(m):
    return host_ok(m) and m[1].split(".")[0] not in CODE_ROOTS


def id_host_ok(m):
    owner = m[1].split(".")[-2]
    return chain_ok(m) and len(owner) > 2 and owner not in ID_OWNERS


def ip_ok(m):
    try:
        ip = ipaddress.ip_address(m[1])
    except ValueError:
        return False
    if ip.version == 6:
        return bool(re.search("[0-9A-Fa-f]{3}", m[1])) and any(c.isdigit() for c in m[1])     # not a::b or [1::2]
    # x.0.0.0 = version number (Chrome/120.0.0.0) or a common network block; 255.* = netmask
    return not (ip.is_loopback or m[1] in PUBLIC_IPS or m[1].endswith(".0.0.0") or m[1].startswith("255."))


def luhn_ok(m):
    digits = [int(c) for c in m[1] if c.isdigit()]
    return sum(d if i % 2 == 0 else sum(divmod(d * 2, 10)) for i, d in enumerate(reversed(digits))) % 10 == 0


def mixed(v):
    return any(c.isdigit() for c in v) and any(c.isalpha() for c in v)


def value_ok(m):
    v = m[m.lastindex]
    return mixed(v) and "://" not in v and not NOT_SECRET.fullmatch(v) and not ATTRIBUTE_CHAIN.fullmatch(v)


def random_ok(m):
    v = m[1]
    return v.lower() != v != v.upper() and len(re.findall(r"\d+", v)) >= 3


def auth_ok(m):
    v = m[1]
    return mixed(v) or not (v.islower() or v.isupper() or v.istitle())


# Sits where a value would be, but is not a secret: templates, variables, paths, type names, algorithm names
NOT_SECRET = re.compile(r"""(?ix)
    \$?\{(?:.*\}|\W*) | \$\(.* | \$[A-Za-z_]+ | <.*> | \[.*\] | [\[{<(]+ | %\(?\w*\)?s | :\w+ | [*x.•?/_=-]+ | [~.]*/.*
  | (?:sha|md|utf|oauth|base|hs|rs|es|ps|ed|x|pkcs|aes|http|ipv|v)-?\d+\w{0,6}
  | str(?:ing)? | any | null | none | nil | undefined | true | false | bool(?:ean)? | int(?:eger)? | number | float | bytes?
  | object | text | varchar | list | dict | array | json | date(?:time)? | uuid | credentials?
  | required | optional | hidden | input | value | data | type | name | key | field | label | form | self | this | user(?:name)? | email
  | (?:(?:my|your|new|old|the|user|current|confirm|hashed|plain|access|refresh|auth|bearer|csrf|jwt|client)[_-]?)*
    (?:pass(?:w(?:or)?d|wd|phrase|code)?|pwd|secret|token|api[_-]?key)s?\d?
""")
ATTRIBUTE_CHAIN = re.compile(r"[A-Za-z_$][\w$]*(?:\??\.[A-Za-z_$][\w$]*)+")
NOT_NAME = re.compile(r"(?i)(?:nama|name|full|first|last|your|masukkan|isi|enter|input|pilih|cari)\b|\S+ (?:wajib|harus|tidak|is|must)\b")


def label_name_ok(m):
    v = m[m.lastindex]
    return not (NOT_SECRET.fullmatch(v) or ATTRIBUTE_CHAIN.fullmatch(v) or NOT_NAME.match(v))


def name_ok(m):
    v = m[1]
    known = KNOWN.findall(v)
    strong = [k for k in known if k.lower() in STRONG]
    if len(known) > 1 and (strong or all(k[0].isupper() for k in known)):
        return True
    return bool(strong) and v[0].isupper() and v.startswith(strong[0])


# Every repetition is bounded: hostile text must not be able to hang these regexes (ReDoS)
LABEL = r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
START = r"(?<![A-Za-z0-9%-])(?!(?<=\\)(?:u00|x)[0-9A-Fa-f]{2})"       # not from the middle of `\u002F`
SHORT = r"((?=[\w-]*[\d-])[A-Za-z][A-Za-z0-9-]{1,61}[A-Za-z0-9])"       # host name without a dot: srv-db01
SECOND = "co|com|net|org|gov|go|edu|ac|or|sch|web|my|mil|desa|biz"
TLD = ("com|net|org|edu|gov|mil|io|co|ai|biz|xyz|cloud|online|tech|asia|sg|uk|au|jp|cn|kr|eu|internal|intranet|corp|lan|"
       "localdomain")
TLD3 = "local|app|dev|site|page|pages|shop|website|info|me|tv|cc|us|in|de|fr|nl|ca|hk|tw|th|vn|ph"
SCHEME = (r"(?:https?|wss?|s?ftps?|ssh|ldaps?|smb|rtsps?|rediss?|mongodb|postgres(?:ql)?|mysql|mariadb|mssql|sqlserver|oracle|amqps?|"
          r"mqtts?|kafka|s3|gs|git|svn|telnet|vnc|rdp|nats|smtps?|imaps?|pop3s?|socks\w{0,2}|tcp|udp)(?:\+\w{1,20})?")
MONTH = (r"(?i:jan(?:uar[iy])?|[fp]eb(?:ruar[iy])?|mar(?:et|ch)?|apr(?:il)?|mei|may|jun[ie]?|jul[iy]?|ag(?:[ts]|u(?:st(?:us)?)?)|"
         r"aug(?:ust)?|sep(?:t(?:ember)?)?|o[kc]t(?:ober)?|no[vp](?:ember)?|des(?:ember)?|dec(?:ember)?)")
OLD_YEAR = r"(?:19\d\d|20[01]\d)"
WORD = r"(?:(?<![A-Za-z])|(?<=[a-z])(?=[A-Z]))"             # start of a word, also inside camelCase
CAP = r"[A-Z](?:[\w.-]|['’](?=\w))*"
Q = "[\"'`]?"
# from a label to its value: `": "x"`, `'] => 'x'`, `      : x`, `:** x`, `>x<`, `" value="x"`, `</td><td>x`, and multipart (`"`, then an empty line)
GAP = (rf"(?:{Q}[\])*]{{0,3}}\s{{0,30}}(?:=>|[:=>])|[\"'](?:[^<>]{{0,150}}?\svalue=|\s{{2,8}}(?=\S))|"
       r"(?:</\w+>\s{0,60}<(?!th)\w+[^<>]{0,80}>\s{0,60}:?){1,2})[\s*]{0,4}")
# 2-5 capitalised words that fill a cell or a line on their own
NAME_CELL = re.compile(rf"(?:(?<=[,;|\t>\"'(:\[\n])|\A)[ ]{{0,30}}({CAP}(?: (?:bin(?:ti)? )?{CAP}){{1,4}})(?=[ ]{{0,30}}(?:[,;|\t<\"')(:\]\r\n]|- |\Z))")

# (kind, regex, condition). The last group that matched is hidden; a match without a group is skipped on purpose.
RULES = [(kind, re.compile(rx), ok) for kind, rx, ok in [
    ("TEXT", rf"({PLACEHOLDER.pattern})", None),            # original text that happens to look like a placeholder
    ("PRIVKEY", r"(-----BEGIN (?:[A-Z ]*PRIVATE KEY(?: BLOCK)?|OpenVPN Static key V1)-----(?:(?!-----END)[\w+/=\s\\:,.()-]){40,}"
              r"(?:-----END [\w ]{1,60}-----)?)", None),
    ("APIKEY", r"(?<![A-Za-z0-9])(sk-(?=[\w-]*\d)[\w-]{20,}|(?:AKIA|ASIA)[0-9A-Z]{16}|gh[oprsu]_\w{30,}|github_pat_\w{22,}|"
               r"glpat-[\w-]{20,}|xox[a-z]-[\w-]{10,}|AIza[\w-]{35}|ya29\.[\w-]{20,}|npm_\w{36}|pypi-[\w-]{20,}|"
               r"[sprw]{1,2}[kh](?:_live|_test|sec)_\w{16,}|SG\.[\w-]{16,}\.[\w-]{16,}|hf_\w{30,}|\d{8,10}:AA[\w-]{33})", None),
    ("APIKEY", r"(?i)(?<![\w-])key[\"']?\s{0,3}(?:=>|[:=])\s{0,3}[\"']?([0-9a-f]{32,64})(?![\w-])", None),
    ("TOKEN", r"(?<![A-Za-z0-9])(eyJ[\w+/=-]{16,}(?:\.[\w+/=-]*)*)", None),
    ("TOKEN", r"(?i:(?<![a-z])(?:bearer|basic|digest|negotiate|ntlm)|authorization[\"']?\s{0,3}[:=]\s{0,3}[\"']?[\w-]{2,30})\s+"
              r"([\w.~+/=:|-]{8,})", auth_ok),
    ("TOKEN", r"(?i)[?&#](?:code|sig|ticket|jwt)=([\w.~%+/-]{16,})", value_ok),
    ("TOKEN", r"(?i)/(?:reset\w{0,20}|verif\w{0,20}|activat\w{0,20}|confirm\w{0,20}|invit\w{0,20}|token|magic)(?:/[\w-]{1,20})?/([\w-]{20,})", value_ok),
    ("TOKEN", r"(?i:\s--?[\w-]{0,20}(?:token|secret|key|passw(?:or)?d|pass|pwd))[ =][\"']?([^\s\"'-][^\s\"']{5,})", value_ok),
    ("SECRET", r"(?i)\bname=\"[^\"\r\n]{0,40}(?:pass|pwd|sandi|token|csrf|secret|otp|pin|key)[^\"\r\n]{0,40}\"(?:\r?\n){2,4}([^\r\n\"]{1,4000})", None),  # multipart
    ("PASSWORD", r"(\$(?:2[abxy]?|[156PHSy]|apr1|argon2\w{0,2})\$[^\s\"':,]{20,}|\{S?SHA\d*\}[\w+/=]{20,})", None),          # password hash
    ("PASSWORD", r"[A-Za-z0-9]://([^\s/@:\"'<>{}$]{0,200}:[^\s/@\"'<>{}$][^\s/@\"'<>{}]{0,200})@", None),                     # user:pass@host
    ("PASSWORD", r"(?<![\w/.-])([\w.-]{1,64}[:/][^\s/@\"'<>{}$]{4,100})@(?!sha\d)(?=//|tcp\(|[A-Za-z0-9.-]+[:/)\"'\s]|$)",
     lambda m: mixed(re.split("[:/]", m[1], maxsplit=1)[1])),
    ("PASSWORD", r"(?i:(?<![a-z])(?:pass?w(?:or)?d|pass|pswd?|pw|pwd|(?:kata )?sandi))(?:nya)?(?:[ *(]{1,3}[a-z]{2,12}[)*]?){0,3}"
                 r"[\s:=*|/]{1,5}[\"'`]?([^\s\"'`<>(){}\[\]]{6,})(?![(\[])", value_ok),
    ("PASSWORD", r"(?<!git)@(?:[A-Za-z0-9-]{1,63}\.){1,8}[A-Za-z]{2,24}(?:[:|]| / )([^\s\"'`<>(){}\[\]/~.][^\s\"'`<>(){}\[\]]{5,})", value_ok),       # email:password
    ("PASSWORD", r"(?<![\w/.-])(?i:admin\w{0,15}|administrator|root|superadmin\w{0,10}|user\w{0,15}|operator\w{0,10}|sa|guest|test\w{0,10})"
                 r"(?: ?[/|] ?|:)([^\s\"'`<>/.,;(){}\[\]]{6,40})(?![\w/.(\[])",
     lambda m: mixed(m[1]) and (m[1].lower() != m[1] or not m[1].isalnum())),
    ("PASSWORD", rf"(?i:(?<![a-z])(?:m?pin|otp)(?:[ _-]?(?:atm|nya|saya|anda|code|kode|adalah|is)){{0,3}}){Q}(?:\s{{0,3}}[:=]\s{{0,3}}|\s{{1,3}})"
                 rf"{Q}(\d{{4,8}})(?![\w-]|\.\d)", None),
    ("PASSWORD", r"\s(?:-u|-U|-a|--user|--auth|--auth-cred|--proxy-user)[ =]?[\"']?[^\s\"':%/]{1,64}[:%](?!//)([^\s\"']{3,})", lambda m: not m[1].isdigit()),
    ("PASSWORD", r"\b(?:sshpass|mysql\w*|mariadb\w*|docker login|mongo\w*|crackmapexec|cme|nxc|netexec|evil-winrm|hydra|redis-cli|ldap\w+)\b"
                 r"[^\r\n|;]{0,200}?\s-[paw] ?[\"']?([^\s\"'-][^\s\"']{2,})", lambda m: not re.fullmatch(r"\d{1,5}", m[1])),        # not a port number
    ("PASSWORD", r"(?im)^[ \t]*(?:export |- )?[\w.-]{0,60}(?:passw(?:or)?d|pass|pwd|secret|sandi)[\w.-]{0,20}[ \t]{0,30}[=:][ \t]{0,30}"
                 r"(?!\$[{(]|\{\{|<%)([^\s\"'`][^\r\n\s]{3,200})[ \t]*$",                                                        # .env, YAML, INI
     lambda m: re.search(r"[^\w.$,;]", m[1]) and not NOT_SECRET.fullmatch(m[1]) and not re.fullmatch(r"[\w$.:>-]*[\w$][\[(<].*[\])>][;,]*", m[1])),
    ("PASSWORD", r"(?i:auth\w{0,8}|credential\w{0,3}|login|connect\w{0,3}|mysqli|PDO(?:->__construct)?|create_(?:super)?user|getConnection)"
                 r"\s?[=(,]{0,2}\s?\(?(?:[^()\r\n,]{0,200},\s?){1,2}[\"']([^\"'\s]{6,100})[\"']\s?[,)]", value_ok),              # login("budi", "x")
    ("COOKIE", r"\bname[\"']?\s{0,3}:\s{0,3}[\"'][^\"'\\]{1,80}[\"'],[^{}]{0,200}?\bvalue[\"']?\s{0,3}:\s{0,3}[\"']([^\"'\\\s]{8,4000})", value_ok),
    ("COOKIE", r"\t(?:TRUE|FALSE)\t/\S*\t(?:TRUE|FALSE)\t\d+\t\S+\t(\S{6,})", None),                                             # cookies.txt
    ("COOKIE", r"(?m)^[\w.%-]{1,80}\t(\S{6,4000})\t\.?[\w.-]{1,253}\t/", None),                                                  # DevTools
    ("COOKIE", r"(?i)cookies?(?:\.set|\.add|\.put)?\([\"'][\w.-]{1,80}[\"'],\s{0,3}[\"']([^\"'\\\s]{6,})", value_ok),
    ("EMAIL", r"(?<![\w.%+-])(?!(?i:git|no-?reply)@)([\w.%+-]{1,64}@(?:[A-Za-z0-9-]{1,63}\.){1,8}[A-Za-z]{2,24})(?![\w-])", None),
    ("IP", r"(?<![\d.])((?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d))(?:(?!\.?\d)|(?=\.\d{1,5}(?: >|:)))", ip_ok),
    ("IP", r"(?<![\d.])((?:10\.\d{1,3}|192\.168|172\.(?:1[6-9]|2\d|3[01]))\.\d{1,3})(?=\.[xX*${\[])", None),                     # 10.10.1.{1..20}
    ("IP", r"(?<![\w:.])((?:[0-9A-Fa-f]{0,4}:){2,7}(?:(?:\d{1,3}\.){3}\d{1,3}|[0-9A-Fa-f]{1,4})?)(?![\w:])", ip_ok),
    ("MAC", r"(?<![\w:-])((?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2})(?![\w:-])", None),
    ("DOMAIN", rf"{SCHEME}://(?:[^\s/@\"'<>]{{0,400}}@)?({LABEL}(?:\.{LABEL}){{0,10}})", host_ok),
    ("DOMAIN", rf"{START}((?:{LABEL}\.){{1,8}}(?:(?:{SECOND})\.[a-z]{{2}}|{TLD}))(?![A-Za-z0-9])", host_ok),
    ("DOMAIN", rf"{START}((?:{LABEL}\.){{2,8}}(?:{TLD3}))(?![A-Za-z0-9])", chain_ok),
    ("DOMAIN", rf"{START}((?:[a-z0-9-]{{1,63}}\.){{1,8}}id)(?![A-Za-z0-9])", id_host_ok),
    ("DOMAIN", rf"{START}((?:[A-Z0-9-]{{1,63}}\.){{1,8}}(?:(?:{SECOND.upper()})\.[A-Z]{{2}}|COM|NET|ORG|ID|LOCAL|LAN|CORP|INTERNAL|INTRANET)|"
               rf"(?:[A-Za-z0-9-]{{1,63}}\.){{1,8}}(?i:(?:{SECOND})\.id))(?![A-Za-z0-9])", host_ok),
    ("DOMAIN", rf"(?<![\w.%-])({LABEL}\.local)(?![\w-]|\.\w)", chain_ok),
    ("DOMAIN", r"(?i)(?<![\w-])(dc=[\w-]{1,63}(?:, ?dc=[\w-]{1,63})+)", None),
    ("DOMAIN", r"(?im)^[<>* ]{0,3}Host:[ \t]{1,3}([A-Za-z0-9][\w.-]{1,252})", host_ok),
    ("DOMAIN", rf"(?i:(?:host(?:_?name)?|kdc|(?<!\w)DNS){Q}\s{{0,3}}(?:=>|[:=])|(?:server|data source)\s{{0,3}}=)\s{{0,3}}{Q}(?:tcp:)?{SHORT}(?![\w./(-])", None),
    ("DOMAIN", rf"(?<![\w./-])[A-Za-z_][\w.-]{{0,63}}@{SHORT}(?=[:\s\"'\])]|$)", None),                                           # root@srv-db01
    ("NPWP", r"(?<!\d)(\d\d\.\d{3}\.\d{3}\.\d-\d{3}\.\d{3})(?!\d)", None),
    ("CARD", r"(?<![\d.])([3-6]\d{3}([ -]?)\d{4}\2\d{4}\2\d{1,7})(?!\d)", luhn_ok),
    ("NIK", r"(?<![\d.])([1-9]\d{5}(?:[04][1-9]|[1256]\d|[37][01])(?:0[1-9]|1[0-2])\d{6})(?!\d)", None),
    ("PHONE", r"(?<![A-Za-z0-9.+-])((?:\(?(?:\+|00)?62\)?|0)[ -]?8[1-9]\d(?: ?[.-]? ?\d){6,9})(?![\w-])", None),
    ("PHONE", r"(?<![\w.+-])(\+[1-9]\d{0,2}(?:[ .-]?\(?\d{2,4}\)?){3,5})(?!\w)", None),
    ("PHONE", r"(?<![\w.-])(\(0\d{2,3}\) ?\d{3,4}[ -]?\d{2,5}|0(?:2[1-9]\d?|[3-79]\d{2}) ?- ?\d{3,4}[ -]?\d{2,4})(?![\w-])", None),
    ("NUMBER", WORD + r"(?i:nik|nip|nisn|nim|no[_ .]*kk|ktp|npwp|paspor|passport|bpjs|sim|rek(?:ening)?|norek|acc(?:oun)?t[_ ]?n(?:o|umber)|"
              r"(?:bank|source|beneficiary|from|to|virtual)[_ ]?account|(?:card|customer)[_ ]?n(?:o|umber)|cif|te?lp|telepon|handphone|hp|"
              r"whatsapp|msisdn|fax|phone(?:number)?|mobile|no(?:mor)?[_ .]*(?:kartu|hp|telp|rek(?:ening)?|peserta|rkm[_ ]medis|wa|va|rm))"
              rf"(?:nya)?(?![a-z])[\w .]{{0,15}}?(?:{GAP}|\s{{0,3}}){Q}([A-Z]{{0,2}}\d[\d .-]{{4,24}}\d)(?!\d)", None),
    ("NUMBER", r"(?<![A-Za-z])(?:BCA|BRI|BNI|BSI|BTN|BJB|(?i:mandiri|cimb(?: niaga)?|permata|danamon|jago|seabank|jenius)|bca|bri|bni|bsi|btn)"
              r"(?: ?[:-] ?| (?:no\.? ?)?)(\d(?:[ -]?\d){9,15})(?!\d)", None),
    ("ADDRESS", r"(?<![A-Za-z])((?:[Jj]ln?|JLN?|Jalan|JALAN|[Gg]g|GG|Gang|GANG|[Kk]p|KP|Kampung|KAMPUNG|Perum(?:ahan)?|PERUM(?:AHAN)?|Komplek|KOMPLEK|"
               r"Dusun|DUSUN|Desa|DESA|Apartemen)(?:\. ?| )(?:(?:[\w.'’/-]+ ){1,6}?,? ?(?i:no|nomor|blok|km|kav|rt)\.? ?[A-Z]?\d+\w?|"
               r"(?:[A-Z][\w.'’/-]* ){1,4}?\d{1,3}[A-Z]?(?![\w.-]))(?:[, /]+(?i:no|rt|rw)?\.? ?\d+[A-Z]?(?!\w))*)", None),
    ("ADDRESS", WORD + r"(?i:alamat(?:[_ ]?\w{1,15})?|(?:street|home|shipping|billing|full|delivery|residential)[_ ]?address|address[_ ]?line[_ ]?\d?)"
               rf"{GAP}{Q}([A-Za-z0-9][^\"'`\\\r\n<>&|{{}}$=;]{{7,200}})", lambda m: re.search("[ +]", m[1]) and not NOT_NAME.match(m[1])),
    ("COMPANY", r"(?<![A-Za-z])((?:PT|CV)\.? (?:[A-Z][\w&-]*|\(Persero\))(?: (?:[A-Z][\w&-]*|\(Persero\)))*(?:,? Tbk)?)", None),
    ("PERSON", r"(?<![A-Za-z])(?:[Pp]ak|[Bb]u|[Bb]apak|[Ii]bu|[Ss]audar[ai]|[Mm]as|[Mm]bak?|[Kk]ak|[Bb]ang|[Kk]ang|[Oo]m|[Tt]ante|[Uu]stadz|PAK|BU|BAPAK|IBU|"
              r"(?:[Bb]pk|BPK|[Ss]dri?|SDRI?|Mrs?|Ms)\.?|(?:[Yy]th|KH|Hj?|Ir|Dra?s?|DR|drg?|Prof|Ust)\.)"
              r" (?!(?i:Kota|Kandung|Negara|Rumah|Guru|Direktur|Manag|Presiden|Menteri|Pertiwi|Hakim|Lurah|Camat|Ketua|Kepala|Polisi|Dokter|Bapak|Ibu|Dan|Bpk|Sdr))"
              rf"({KNOWN.pattern}(?![a-z])|[A-Z][a-z'’]+(?: [A-Z][a-z'’]+){{0,3}}|[A-Z][A-Z'’]{{2,}}(?: [A-Z][A-Z'’]+){{0,3}})", None),
    ("PERSON", rf"(?:{WORD}(?i:(?:nama|nm)[_ ]?(?:lengkap|lgkp(?:[_ ]\w{{2,5}})?|depan|belakang|panggilan|ibu(?:[_ ]?kandung)?|ayah|suami|istri|"
              r"anak|pasangan|keluarga|pemilik|pemohon|peserta|anggota|nasabah|pelanggan|karyawan|pegawai|guru|dosen|siswa|mahasiswa|"
              r"pasien|dokter|penerima|pengirim|pengguna|user|(?:pemilik[_ ]?)?rekening|wajib[_ ]?pajak|wp|kepala[_ ]?keluarga)|nama|git user|"
              r"(?:full|first|last|middle|given|family|sur|customer|employee|holder|maiden|account|mother|father|spouse|beneficiary|recipient|"
              r"receiver|sender|contact|patient|student|member|owner|payer|borrower)[_ -]?name|(?:account|card)[_ ]?holder)"
              rf"(?:nya)?{GAP}|(?<![A-Za-z])(?i:atas ?nama|a[./]n\.?|bernama|nama(?:ku|nya| saya| user(?:nya)?| nasabah(?:nya)?))(?:\s{{0,3}}:\s{{0,3}}|\s{{1,3}}))"
              r"(?:[\"`]([^\W\d_][^\"`\\\r\n<>&|$={}]{1,60})|'([^\W\d_][^'\\\r\n<>&|$={}]{1,60})|"
              rf"({CAP}(?:[ +]{{1,2}}(?:bin(?:ti)? )?{CAP}){{0,5}})(?!\())", label_name_ok),
    ("PERSON", rf"(?<![A-Za-z])({KNOWN.pattern}(?:[ ._+-]{{0,2}}{KNOWN.pattern}|[ ]{{1,2}}(?:bin(?:ti)? )?[A-Z](?:[a-z'’]+|[A-Z]+|\.))*)(?![A-Za-z])", name_ok),
    ("PERSON", NAME_CELL.pattern, lambda m: STRONG & set(m[1].lower().split())),         # unlisted surname next to a listed name in one cell: hide the whole cell
    ("BIRTHDATE", rf"(?i:lahir|lhr|birth(?:[_ ]?da(?:y|te))?|(?<![a-z])dob)(?:nya)?(?:{GAP}|\s{{1,3}}){Q}(\d[\d/. -]{{3,24}}\d)", None),
    # random token without a label; integrity hashes and data URIs are skipped
    ("TOKEN", r"(?:sha\d+-|base64,)[A-Za-z0-9+/=]+|(?<![A-Za-z0-9_-])([A-Za-z0-9_-]{24,}+)", random_ok),
]]

BIRTH = re.compile(r"(?i)lahir|lhr|birth|(?<![a-z])(?:dob|ttl|born)(?![a-z])")
SEP = "(?: ?[-/.] ?| )"
OLD_DATE = re.compile(rf"(?<!\d)({OLD_YEAR}{SEP}\d{{1,2}}{SEP}\d{{1,2}}|\d{{1,2}}{SEP}\d{{1,2}}{SEP}{OLD_YEAR}|"
                      rf"\d{{1,2}}(?:st|nd|rd|th)?[ -]{MONTH}[ ,-]+(?:{OLD_YEAR}|'?\d\d)|{MONTH} \d{{1,2}},? {OLD_YEAR}|"
                      rf"{OLD_YEAR}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01]))(?!\d)")
COOKIE_LINE = re.compile(r"(?im)^[<>* ]{0,3}(?:set-)?cookie: (.+)|(?<![a-z])(?:set-)?cookie\W{1,6}([^\r\n\"'`]+)|\s-b[ =]?\^?[\"']([^\r\n\"'`]+)")
COOKIE_PAIR = re.compile(r"(?<![\w.-])(?!(?i:path|domain|expires|max-age|samesite|version|priority)=)[\w.-]+="
                         r"(?:\"([^\s\"]{6,})\"|([^;,\s\"'\\()\[\]{}<>]{6,}))")
COOKIE_DICT = re.compile(r"(?i)cookies[\"']?\W{1,6}(?:dict\(|update\(\{|set\()?([^{}()]{6,8000})")           # cookies = {"sid": "x"}
COOKIE_ITEM = re.compile(r"(?<![\w.-])[\w.-]{1,80}(?:[\"'`]\]?)?\s?[:,=]\s{0,3}[\"'`]([^\"'`\\\s]{6,})")
KEY_VALUE = re.compile(r"""(?ix)
    (?: (?P<PASSWORD> pass(?:w(?:or)?d|wd|phrase|code) | (?<!by)(?-i:pass|Pass|PASS(?==)|(?<=[A-Z_])PASS)(?![a-z]) | sandi
                    | (?<![a-z])(?:pwd|pin|otp) )
      | (?P<SECRET> secret | private[_-]?key | credential | signature )
      | (?P<APIKEY> (?:api|access|app|server|client|encryption|aes|master|signing|cookie|auth)[_-]?key )
      | (?P<COOKIE> sessi(?:on|d) | (?<![a-z])sid )
      | (?P<TOKEN> token | [cx]srf | auth(?:orization)?(?![a-z]) ) )
    [\w.-]{0,30}+ ["'`]?
    (?P<sep> \]?\s{0,30}(?:=>|:=|[:=>])\s{0,30}
           | (?<=["'])[,\s][^<>{}]{0,200}?(?:value|content)["']?\s{0,3}[:=]\s{0,3}      # {"name": "token", "value": "x"}
           | \s{1,40}value\s{0,3}[:=]\s{0,3} | </key>\s{0,20}<string>
           | (?<=--password)\s
           | [:\s]{0,4}(?:</?[a-z][^<>]{0,100}>[:\s]{0,40}){1,4}                         # <td>Password</td><td>x</td>
           | (?P<gap> [^\r\n;{}]{1,40}? (?=["'`][^\s"'`]{6,}["'`]) ) )                   # fill('#password', 'x')
    (?: (?P<quote> ["'`] ) (?P<quoted> (?:(?!(?P=quote))[^\r\n]){4,8000} ) (?P=quote)
      | (?P<bare> [^\s"'`&;,<>(){}\[\]\\|]{4,8000}+ ) (?![(\[]) )
""")


def key_value(text):
    """`password = "x"`, `"token": "x"`, `API_KEY=x`, `<secret>x</secret>`, ... -> (start, end, kind)"""
    pos = 0
    while m := KEY_VALUE.search(text, pos):
        kind = next(k for k in ("PASSWORD", "SECRET", "APIKEY", "COOKIE", "TOKEN") if m[k])
        value = m[m.lastgroup].rstrip(".,:;")
        if NOT_SECRET.fullmatch(value):
            hit = False
        elif m["gap"]:
            hit = mixed(value) and "://" not in value and (kind in ("PASSWORD", "SECRET", "APIKEY") or m["gap"].strip() == ",")
        elif kind in ("PASSWORD", "SECRET"):
            # without quotes it may be a variable name, so look for another sign that it is a value. `abcd efgh ijkl mnop` = Gmail app password
            hit = value.count(" ") < 2 or re.fullmatch("[a-z]{4}(?: [a-z]{4}){3}", value) if m["quoted"] else not ATTRIBUTE_CHAIN.fullmatch(value) and (
                mixed(value) or value.isdigit() or not re.fullmatch(r"[\w$.]+", value) or m[kind].isupper() or not m["sep"].strip()
                or text[m.start() - 1:m.start()] in ("?", "&", ";") or text[m.end():m.end() + 1] == "&"
                or value.islower() and value.isalpha() and m["sep"] in (":", ": ", "=", ">"))
        else:
            hit = len(value) >= 8 and " " not in value and mixed(value) and (
                m["quoted"] or not ATTRIBUTE_CHAIN.fullmatch(value) or "&" in text[m.start() - 1:m.start()] + text[m.end():m.end() + 1])
        if hit:
            start = m.start(m.lastgroup)
            yield start, start + len(value), kind
        pos = m.end() if hit else m.end(kind)


CELL = {c: re.compile(rf"""(?:^|(?<=[{c}]))[ ]*("[^"]*"|'[^']*'|[^{c}]*?)[ ]*(?=[{c}]|$)""") for c in "|\t;,"}
HEADER = re.compile(r"[\w ./\"'`*|\t;,-]{5,2000}")
COLUMN = re.compile(r"(?i)nama|name|nm_|alamat|address|rek|account|lahir|lhr|birth|dob|te?lp|telepon|phone|hp|ni[kp]|npwp|kk|kartu|"
                    r"pass|pwd|sandi|token|secret|key|pin|otp|sess")
SQL_ROWS = re.compile(r"(?i)insert into [^()\n]{1,80}\(|\)\s{0,3}values\s{0,3}\(?|\)\s{0,3},\s{0,3}\(")


def columns(text):
    """Checks CSV, TSV, mysql/psql/Markdown table and INSERT cells together with their column title, like find() does for tool input."""
    head, sep = [], ","
    for line in re.finditer(r"[^\r\n]+", SQL_ROWS.sub(lambda m: "\n" * len(m[0]), text)):
        row = line[0].rstrip(",; ")
        if not row.strip("+-=|: \t") or head and row.count(sep) > 2 * len(head):       # table border, or clearly not a data row
            continue
        cells = list(CELL[sep].finditer(row)) if head else []
        if not head or len(cells) != len(head):
            sep = max(CELL, key=row.count)
            named = HEADER.fullmatch(row) and sep in row and COLUMN.search(row)
            head = [m[1].strip("'\"`*") for m in CELL[sep].finditer(row)] if named else []
            continue
        for name, m in zip(head, cells):
            value = m[1].strip("'\"`*")
            if value and COLUMN.search(name):
                skip = len(name) + 5
                at = line.start() + m.start(1) + m[1].index(value) - skip
                yield from ((at + s, at + min(e, skip + len(value)), kind) for s, e, kind in scan(f'"{name}": "{value}"') if s >= skip)


ESCAPE = re.compile(r"""\\{1,7}(?:u00([2-7][0-9a-fA-F])|x([2-7][0-9a-fA-F])|([nrt"'/]))|%(?:25)*([2-7][0-9a-fA-F])|&(quot|amp|lt|gt|\#0?39|\#34);""")
ENTITY = {"quot": '"', "#34": '"', "#39": "'", "#039": "'", "amp": "&", "lt": "<", "gt": ">", "n": "\n", "r": "\n", "t": "\t"}


def unescape(text):
    r"""The text without escapes (%22, \n, \u002F, &quot;), so rules only need to cover plain text, plus mappers back to the original positions."""
    out, starts, shift, pos, size = [], [0], [0], 0, 0
    for m in ESCAPE.finditer(text):
        code = m[1] or m[2] or m[4]
        out += text[pos:m.start()], chr(int(code, 16)) if code else ENTITY.get(m[3] or m[5], m[3])
        size += m.start() - pos + 1
        pos = m.end()
        starts.append(size)
        shift.append(pos - size)
    plain = ("".join(out) + text[pos:]).translate({0xa0: " ", 0x2011: "-", 0x2013: "-"})       # special spaces and hyphens copied from web pages
    return plain, lambda i: i + shift[bisect_right(starts, i) - 1], lambda i: i + shift[max(bisect_left(starts, i) - 1, 0)]


def scan(text, terms=()):
    found = [(m, kind) for kind, rx, ok in RULES for m in rx.finditer(text) if m.lastindex and (not ok or ok(m))]
    for line in COOKIE_LINE.finditer(text):         # role=administrator stays readable: useful for analysis, and not a secret
        found += [(m, "COOKIE") for m in COOKIE_PAIR.finditer(text, *line.span(line.lastindex))
                  if len(m[m.lastindex]) >= 16 or not m[m.lastindex].isalpha()]
    for block in COOKIE_DICT.finditer(text):
        found += [(m, "COOKIE") for m in COOKIE_ITEM.finditer(text, *block.span(1)) if value_ok(m)]
    if BIRTH.search(text) or any(kind in ("NIK", "PHONE") for _, kind in found):      # data row without its column titles
        found += [(m, "BIRTHDATE") for m in OLD_DATE.finditer(text)]
    spans = [(m.start(m.lastindex), m.start(m.lastindex) + len(m[m.lastindex].rstrip(" .,:;")), kind) for m, kind in found]
    for s, e, kind in tuple(spans):         # unlisted name, but the same line has an ID number, phone or email
        if kind in ("NIK", "PHONE", "EMAIL"):
            a, b = max(text.rfind("\n", 0, s) + 1, s - 100), text.find("\n", e)
            spans += [(a + m.start(1), a + m.end(1), "PERSON") for m in NAME_CELL.finditer(text[a:min(b if b >= 0 else len(text), e + 100)])]
    for kind, value in terms:
        loose = re.escape(value).replace(r"\ ", r"[\s._+-]*")
        spans += [(*m.span(), kind) for m in re.finditer(loose, text, re.I)]
    spans += key_value(text)
    if "\n" in text or "VALUES" in text:
        spans += columns(text)
    return spans


CACHE = 32768       # texts to remember. The chat history is sent again every turn, and a long session has thousands of texts


@lru_cache(maxsize=CACHE)
def detect(text, terms=()):
    """Every (start, end, kind) to hide. Depends only on the text, so the chat history is checked once."""
    spans = scan(text, terms)
    plain, start_at, end_at = unescape(text)
    if plain != text:       # both are needed: in `CORP\nadia` the `\n` is not a line break
        spans += [(start_at(s), end_at(e), kind) for s, e, kind in scan(plain, terms)]
    return tuple(spans)


# ---------------------------------------------------------------- mask / restore

SAME = str.maketrans("._+-\t\n\xa0", " " * 7)       # `jane.doe` and `JANE DOE` = Jane Doe


def distinctive(v, kind):
    """Distinctive enough to look for in every text? `admin` or `backend` is not: that would hide ordinary words everywhere."""
    if kind in SECRET_KINDS:
        return len(v) >= 6 and bool(re.search(r"[^A-Za-z _-]", v)) and not (v.isdigit() and len(v) < 8)
    return len(v) >= 6 and not v.isalpha() and ("." in v or kind != "DOMAIN")


class Vault:
    """Real value <-> placeholder. Kept on disk so the numbers stay the same after a restart."""

    def __init__(self, path):
        self.lock = threading.Lock()
        self.value, self.placeholder, self.last = {}, {}, Counter()
        self.contextual, self.checked = [], {}
        for line in path.read_text().splitlines() if path.exists() else ():
            try:
                self.add(*json.loads(line))
            except ValueError:
                pass        # empty line, or cut off by a crash: that value was never sent anywhere
        self.file = os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600), "a")

    def add(self, p, value):
        kind, _, n = p.rpartition("-")
        self.value[p], self.placeholder[value] = value, p
        self.last[kind] = max(self.last[kind], int(n))
        if distinctive(value, kind) and not any(s == 0 and e == len(value) for s, e, _ in detect(value)):
            self.contextual.append((value.lower().translate(SAME) if kind == "PERSON" else value, kind))

    def hide(self, value, kind):
        with self.lock:
            if value not in self.placeholder:
                p = f"{kind}-{self.last[kind] + 1}"
                self.file.write("\n" + json.dumps([p, value]))
                self.file.flush()
                self.add(p, value)
            return self.placeholder[value]

    def recall(self, text):
        """(start, end, kind) of values once recognised by their label (`password: x`) that now appear without it, for example in a
        sub-agent prompt or a chat summary. Each text is only checked against values added since its last check."""
        seen, spans = self.checked.get(text, (0, ()))
        total = len(self.contextual)
        if seen < total:
            loose = text.lower().translate(SAME)
            for value, kind in self.contextual[seen:total]:
                where = loose if kind == "PERSON" and len(loose) == len(text) else text
                at = where.find(value)
                while at >= 0:
                    end = at + len(value)
                    if kind in SECRET_KINDS or not (text[at - 1:at] + text[end:end + 1]).isalnum():
                        spans += (at, end, kind),
                    at = where.find(value, end)
            if len(self.checked) > CACHE:
                self.checked.clear()
            self.checked[text] = total, spans
        return spans


# Protocol identifiers, not user data. The API rejects the request if they change.
STRUCTURAL = {"type", "id", "tool_use_id", "name", "tool_name", "model", "role", "signature", "citations", "media_type", "user_id",
              "$schema", "$id", "$ref", "pattern", "format"}


def walk(node, fn, key=None):
    """Copy an API body with fn(text, key) applied to every text. `key` is only set inside tool input."""
    if isinstance(node, str):
        return fn(node, key or "")
    if isinstance(node, list):
        return [walk(x, fn, key) for x in node]
    if not isinstance(node, dict):
        return node
    if key is not None:
        return {fn(k, ""): walk(v, fn, k) for k, v in node.items()}
    if node.get("type") in ("image", "document") and (node.get("source") or {}).get("type") not in ("text", "content"):
        return {"type": "text", "text": DROPPED} | {k: v for k, v in node.items() if k == "cache_control"}
    if node.get("type") == "tool_use":
        return node | {"input": walk(node.get("input"), fn, "")}
    if node.get("role") == "assistant" and isinstance(node.get("content"), list):
        # other blocks (thinking, server tool results) come signed from Anthropic and must go back unchanged
        return node | {"content": [walk(b, fn) if b.get("type") in ("text", "tool_use") else b for b in node["content"]]}
    return {k: v if k in STRUCTURAL and not isinstance(v, dict) else walk(v, fn) for k, v in node.items()}


def find(text, key, terms):
    """Like detect(), but checks a tool input value together with its key (`"password": "..."`)."""
    head = f'"{key}": "' if key else ""
    for s, e, kind in detect(head + text + '"' if key else text, terms):
        s, e = max(s - len(head), 0), min(e - len(head), len(text))
        if s < e:
            yield s, e, kind


def mask(body, vault, terms=()):
    """The body that is safe to send, plus the {placeholder: real value} pairs that may be restored in its reply."""
    def hide(text, key):
        out, pos = [], 0
        for s, e, kind in merge(text, [*find(text, key, terms), *vault.recall(text)]):
            out += text[pos:s], vault.hide(text[s:e], kind)
            pos = e
        return "".join(out) + text[pos:]

    known = None
    while known != len(vault.contextual):       # a newly learned value may also be in a text that was already handled
        known = len(vault.contextual)
        masked = walk(body, hide)
    body = masked
    real = {p: vault.value[p] for p in set(PLACEHOLDER.findall(json.dumps(body))) if p in vault.value}
    if isinstance(body, dict) and "messages" in body:
        system = body.get("system") or []
        body["system"] = (system if isinstance(system, list) else [{"type": "text", "text": system}]) + [{"type": "text", "text": NOTE}]
    return body, real


ESCAPED = re.compile(r"(?:%|\\u00|\\x)[0-9A-F]{2}\Z")


def merge(text, spans):
    """Join overlapping spans, so no part of a value is left outside its placeholder."""
    merged = []
    for s, e, kind in sorted(spans, key=lambda x: (x[0], -x[1])):
        # a capital before or a digit after a placeholder would make it unrecognisable, so hide those too
        while s and "A" <= text[s - 1] <= "Z" and not ESCAPED.search(text, max(s - 6, 0), s):
            s -= 1
        while e < len(text) and "0" <= text[e] <= "9":
            e += 1
        if merged and s < merged[-1][1]:
            merged[-1][1] = max(merged[-1][1], e)
        else:
            merged.append([s, e, kind])
    return merged


def restore(text, real, in_json=False):
    def original(m):
        value = real.get(m[0], m[0])
        return json.dumps(value)[1:-1] if in_json else value
    return PLACEHOLDER.sub(original, text)


TAIL = re.compile(r"(?:\\[ux]?)?[A-Z0-9%-]*\Z")      # possibly a placeholder that was cut in half
DELTA = {"text": ("text_delta", "text"), "tool_use": ("input_json_delta", "partial_json")}


def restore_stream(lines, real):
    """Translate an SSE stream. A tail that may be half a placeholder is held back until the next piece."""
    held, event = {}, b""

    def sse(data):
        return b"event: %s\ndata: %s\n\n" % (data["type"].encode(), json.dumps(data).encode())

    for line in lines:
        event += line
        if line.strip():
            continue
        raw, event = event, b""
        data = next((json.loads(x[5:]) for x in raw.splitlines() if x.startswith((b"data: {", b"data:{"))), {})
        i, block, delta = data.get("index"), data.get("content_block") or {}, data.get("delta") or {}
        if data.get("type") == "content_block_start" and block.get("type") in DELTA:
            held[i] = [*DELTA[block["type"]], ""]
            if block.get("text") or block.get("input"):         # usually empty, with the content following in deltas
                data["content_block"] = walk(block, lambda text, key: restore(text, real))
                raw = sse(data)
        elif data.get("type") == "content_block_delta" and i in held and held[i][1] in delta:
            kind, field, tail = held[i]
            text = tail + delta[field]
            cut = TAIL.search(text).start()
            delta[field], held[i][2] = restore(text[:cut], real, field == "partial_json"), text[cut:]
            raw = sse(data)
        elif data.get("type") == "content_block_stop" and i in held:
            kind, field, tail = held.pop(i)
            if tail:
                yield sse({"type": "content_block_delta", "index": i,
                           "delta": {"type": kind, field: restore(tail, real, field == "partial_json")}})
        yield raw
    yield event


# ---------------------------------------------------------------- HTTP

HOP = {"host", "connection", "keep-alive", "content-length", "transfer-encoding", "accept-encoding", "expect"}


TLS = ssl.create_default_context()


class Direct(http.client.HTTPSConnection):
    """Asks DNS for the address directly, because /etc/hosts blocks this name for other programs on purpose."""

    def connect(self):
        found = subprocess.run(["getent", "-s", "dns", "ahosts", self.host], capture_output=True, text=True).stdout.split()
        if not found:
            raise OSError(f"DNS has no address for {self.host}")
        sock = socket.create_connection((found[0], self.port), self.timeout)
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        self.sock = TLS.wrap_socket(sock, server_hostname=self.host)


class Proxy(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    disable_nagle_algorithm = True
    upstream = urlsplit("https://api.anthropic.com")
    vault = None
    terms_file = None

    def terms(self):
        """terms.txt is read again for every request, so changes apply at once."""
        if not self.terms_file.exists():
            return ()
        lines = [x.strip() for x in self.terms_file.read_text().splitlines()]
        pairs = [x.partition("=") if x.partition("=")[0] in KINDS else ("CONFIDENTIAL", "", x) for x in lines if x and x[0] != "#"]
        return tuple((kind, value.strip()) for kind, _, value in pairs if value.strip())

    def forward(self):
        if self.headers.get("Origin") or self.headers.get("Host", "").rpartition(":")[0] not in ("127.0.0.1", "localhost"):
            return self.fail(403, "only serves programs on this computer")     # no web pages (CSRF, DNS rebinding)
        if any(kind not in SECRET_KINDS for *_, kind in detect(self.path)):       # a TOKEN in the path is one of the API's own ids
            return self.fail(403, "the request URL contains sensitive data, so it was not sent")
        if self.headers.get("Transfer-Encoding"):
            return self.fail(411, "Content-Length required")
        raw, real = self.rfile.read(int(self.headers.get("Content-Length") or 0)), {}
        if raw:
            try:
                body = json.loads(raw)
            except ValueError:
                return self.fail(415, "the body is not JSON and cannot be checked, so it was not sent")
            body, real = mask(body, self.vault, self.terms())
            raw = json.dumps(body).encode()
            if isinstance(body, dict) and "messages" in body and body.get("tools"):       # no tools = a small background request, such as the chat title
                with self.vault.lock:
                    (self.terms_file.parent / "last_request.json").write_bytes(raw)
        headers = {k: ", ".join(self.headers.get_all(k)) for k in self.headers if k.lower() not in HOP} | {"Accept-Encoding": "identity"}
        connect = Direct if self.upstream.scheme == "https" else http.client.HTTPConnection
        conn = connect(self.upstream.hostname, self.upstream.port, timeout=600)
        try:
            conn.request(self.command, self.path, raw or None, headers)
            reply = conn.getresponse()
        except (OSError, http.client.HTTPException) as e:
            return self.fail(502, f"upstream {self.upstream.geturl()} cannot be reached: {e!r}")
        try:
            self.relay(reply, real)
        except (OSError, http.client.HTTPException):
            self.close_connection = True        # one side hung up: close without the end marker, so the client knows the reply was cut off
        finally:
            conn.close()
        if real:
            counts = Counter(p.rpartition("-")[0] for p in real)
            print(self.command, urlsplit(self.path).path, reply.status, "masked:", dict(counts), flush=True)

    do_GET = do_HEAD = do_POST = do_PUT = do_PATCH = do_DELETE = do_OPTIONS = forward

    def relay(self, reply, real):
        self.send_response_only(reply.status, reply.reason)
        for k, v in reply.getheaders():
            if k.lower() not in HOP:
                self.send_header(k, v)
        kind = reply.getheader("Content-Type") or ""
        if "text/event-stream" in kind:
            self.send_header("Transfer-Encoding", "chunked")
            self.end_headers()
            for chunk in restore_stream(reply, real):
                if chunk:
                    self.wfile.write(b"%x\r\n%s\r\n" % (len(chunk), chunk))
            if reply.length:
                raise http.client.IncompleteRead(b"", reply.length)
            self.wfile.write(b"0\r\n\r\n")
            return
        data = reply.read()
        if data and "json" in kind and not reply.getheader("Content-Encoding"):
            data = json.dumps(walk(json.loads(data), lambda text, key: restore(text, real))).encode()
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def fail(self, status, message):
        data = json.dumps({"type": "error", "error": {"type": "api_error", "message": f"privacy-proxy: {message}"}}).encode()
        self.close_connection = True
        self.send_response_only(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


def main():
    home = Path.home() / ".privacy-proxy"
    home.mkdir(mode=0o700, exist_ok=True)
    server = ThreadingHTTPServer(("127.0.0.1", PORT), Proxy)        # fails here if one is already running
    Proxy.vault, Proxy.terms_file = Vault(home / "map.jsonl"), home / "terms.txt"
    print(f"privacy-proxy http://127.0.0.1:{PORT} -> {Proxy.upstream.geturl()}", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
