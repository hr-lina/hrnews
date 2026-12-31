"""공개 뉴스·판례의 제목과 링크를 모아 data.json을 만든다.

설정은 저장소가 아니라 환경변수 HR_CONFIG(GitHub Secrets)에서만 읽는다.
실행 기록은 누구나 볼 수 있으므로 설정 내용, 주소, 제목은 출력하지 않는다.
"""
import csv, email.utils, html, io, json, os, re, socket, ssl, sys, time
import urllib.error, urllib.parse, urllib.request, urllib.robotparser
import xml.etree.ElementTree as ET
from html.parser import HTMLParser
from datetime import datetime, timedelta, timezone

KST = timezone(timedelta(hours=9))
UA = "Mozilla/5.0 (compatible; RSSReader/1.0)"
OUT = "data.json"
KEEP = {"news": 90, "case": 365}          # 보관 일수
POOL = {"s", "d", "n", "h", "x", "u"}       # 판결 목록 보관용 항목(법원 공개 정보)
FIELDS = {"k", "d", "c", "m", "n", "h", "u", "a", "t"}  # 공개 허용 항목
WAIT = float(os.environ.get("WAIT", "1"))  # 같은 사이트 요청 간격(초)
START = time.time()
LIMIT = float(os.environ.get("LIMIT", "600"))  # 판결 읽기를 멈추는 시점(시작 후 초)
BATCH = 80                                 # 한 번에 새로 읽는 판결 수
PII = re.compile(r"\d{6}-?[1-4]\d{6}|01[016789][- .]?\d{3,4}[- .]?\d{4}|[\w.+-]+@[\w-]+\.[\w.]+")
CASE_NO = re.compile(r"\d{4}[가-힣]{1,3}\d{2,7}")
LABOR = re.compile(r"임금|퇴직|해고|징계|근로|노동|산재|산업재해|요양|유족|부당|휴업|파견|수당|정직|전보|지위확인")


class Stop(Exception):
    """안전 점검에 걸려 공개를 멈춘다. 메시지에 설정 내용을 넣지 않는다."""


def log(s):
    print(s, flush=True)


def nz(s):
    return re.sub(r"\s+", "", str(s)).lower()


def split(s):
    return [v.strip() for v in s.split(",") if v.strip()]


# ---------- 설정 ----------
def load_config(text):
    c = {"src": [], "kw": [], "x": [], "ban": []}
    for i, r in enumerate(csv.reader(io.StringIO(text.strip().lstrip("\ufeff"))), 1):
        r = [v.strip() for v in r]
        if not r or not r[0] or r[0].startswith("#"):
            continue
        r += [""] * (6 - len(r))
        if r[0] == "출처" and r[3]:
            c["src"].append({"a": r[1], "type": r[2], "m": r[3], "u": r[4]})
        elif r[0] == "키워드" and r[3]:
            c["kw"].append({"a": r[1], "t": r[2] or r[3], "w": [r[3], *split(r[4])], "n": split(r[5])})
        elif r[0] == "제외" and r[1]:
            c["x"].append(r[1])
        elif r[0] == "차단" and r[1]:
            c["ban"].append(r[1])
        else:
            raise Stop(f"설정 {i}번째 줄의 형식을 확인해 주세요.")
    if not c["ban"]:
        raise Stop("차단 단어가 없습니다. 회사명을 먼저 등록해 주세요.")
    if not c["src"] or not c["kw"]:
        raise Stop("출처나 키워드가 없습니다.")
    shown = " ".join([s["m"] for s in c["src"]] + [k["a"] + " " + k["t"] for k in c["kw"]])
    if any(nz(b) in nz(shown) for b in c["ban"]) or PII.search(shown):
        raise Stop("공개되는 출처·분야·주제 이름에 차단 단어나 개인정보 형식이 있습니다.")
    return c


def banned(c, *texts):
    t = nz(" ".join(texts))
    return any(nz(b) in t for b in c["ban"])


def banned_url(c, u):
    # 짧은 영문 약칭은 주소 속 임의 문자와 겹치므로 4글자 이상만 주소에서 확인
    t = nz(urllib.parse.unquote(u))
    return any(len(nz(b)) >= 4 and nz(b) in t for b in c["ban"])


def classify(c, text):
    t = nz(text)
    if any(nz(x) in t for x in c["x"]):
        return None
    g = [k for k in c["kw"] if any(nz(w) in t for w in k["w"])
         and (not k["n"] or any(nz(w) in t for w in k["n"]))]
    if not g:
        return None
    return list(dict.fromkeys(k["a"] for k in g)), list(dict.fromkeys(k["t"] for k in g))


# ---------- 내려받기 ----------
_robots, _last, _dead, _slow = {}, {}, {}, set()
TIMEOUT = float(os.environ.get("TIMEOUT", "30"))
# 인증서는 그대로 검증하되, 오래된 보안 방식만 쓰는 국내 사이트와도 연결되게 한다
_tls = ssl.create_default_context()
_tls.options |= getattr(ssl, "OP_LEGACY_SERVER_CONNECT", 0x4)
try:
    _tls.set_ciphers("DEFAULT:@SECLEVEL=1")
except ssl.SSLError:
    pass


def allowed(url):
    p = urllib.parse.urlsplit(url)
    base = f"{p.scheme}://{p.netloc}"
    if base not in _robots:
        rp = urllib.robotparser.RobotFileParser()
        try:
            rp.parse(decode(_open(base + "/robots.txt")[0]).splitlines())
        except (urllib.error.HTTPError, ValueError):
            rp.allow_all = True
        _robots[base] = rp
    return _robots[base].can_fetch(UA, url)


def _open(url):
    p = urllib.parse.urlsplit(url)
    host = p.netloc
    if (p.scheme, host) in _dead:          # 접속이 안 되는 곳은 다시 시도하지 않는다
        raise _dead[p.scheme, host]
    gap = WAIT - (time.time() - _last.get(host, 0))
    if gap > 0:
        time.sleep(gap)
    q = urllib.request.Request(urllib.parse.quote(url, safe=":/?&=%#+,;@~!$'()*[]"),
                               headers={"User-Agent": UA, "Accept": "*/*", "Accept-Language": "ko"})
    try:
        with urllib.request.urlopen(q, timeout=TIMEOUT, context=_tls) as r:
            return r.read(5_000_000), r.geturl()
    except urllib.error.HTTPError:
        raise
    except (urllib.error.URLError, TimeoutError) as e:
        late = isinstance(getattr(e, "reason", e), TimeoutError)
        if late and (p.scheme, host) not in _slow:     # 응답이 늦은 곳은 한 번 더 기회를 준다
            _slow.add((p.scheme, host))
            raise TimeoutError from None
        _dead[p.scheme, host] = e
        raise
    finally:
        _last[host] = time.time()


def get(url):
    if urllib.parse.urlsplit(url).scheme not in ("http", "https"):
        raise ValueError
    for n in range(2):
        try:
            if not allowed(url):
                raise PermissionError
            b = _open(url)
            _slow.discard(urllib.parse.urlsplit(url)[:2])
            return b
        except urllib.error.HTTPError as e:
            if e.code < 500 or n:
                raise
        except (TimeoutError, ConnectionError):
            if n:
                raise
        time.sleep(3 * WAIT)


def why(e):
    """실패 이유를 주소 없이 짧게 설명한다."""
    x = getattr(e, "reason", e)
    if isinstance(x, ssl.SSLError):
        return "보안 연결 실패"
    if isinstance(x, socket.gaierror):
        return "없는 주소"
    if isinstance(x, (TimeoutError, socket.timeout)):
        return "응답 없음"
    if isinstance(x, ConnectionError):
        return "접속 거부"
    return type(x).__name__


def decode(b):
    m = re.search(rb"(?:encoding|charset)\s*=\s*[\"']?([\w-]+)", b[:3000], re.I)
    for e in ([m.group(1).decode()] if m else []) + ["utf-8", "cp949"]:
        e = "cp949" if e.lower() in ("euc-kr", "ks_c_5601-1987", "ksc5601") else e
        try:
            return b.decode(e).lstrip("\ufeff")
        except (UnicodeDecodeError, LookupError):
            pass
    return min((b.decode(e, "replace") for e in ("utf-8", "cp949")), key=lambda t: t.count("\ufffd"))


def clean(s):
    s = html.unescape(re.sub(r"<[^>]+>", " ", html.unescape(s or "")))
    return re.sub(r"\s+", " ", re.sub(r"[\x00-\x1f\x7f\u200b-\u200f\u202a-\u202e]", " ", s)).strip()


def day(s):
    s = (s or "").strip()
    if not s:
        return ""
    try:
        d = email.utils.parsedate_to_datetime(s)
    except (TypeError, ValueError, IndexError):
        d = None
    if d is None:
        try:
            d = datetime.fromisoformat(s.replace("Z", "+00:00"))
        except ValueError:
            m = re.search(r"(\d{4})[.\-/년]\s*(\d{1,2})[.\-/월]\s*(\d{1,2})", s)
            if not m:
                return ""
            try:
                return datetime(*map(int, m.groups())).strftime("%Y.%m.%d")
            except ValueError:
                return ""
    return (d.astimezone(KST) if d.tzinfo else d).strftime("%Y.%m.%d")


# ---------- RSS ----------
def parse_feed(b, base):
    s = decode(b)
    if not re.search(r"<(rss|feed|rdf:RDF)\b", s[:3000], re.I):
        return None
    s = re.sub(r"^\s*<\?xml[^>]*\?>", "", s)
    s = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f]", "", s)
    s = re.sub(r"&(?!(?:amp|lt|gt|quot|apos|#\d+|#x[0-9a-fA-F]+);)", "&amp;", s)
    if "<!ENTITY" in s:
        return None
    out = []
    for it in ET.fromstring(s).iter():
        if it.tag.split("}")[-1] not in ("item", "entry"):
            continue
        v = {}
        for ch in it:
            n = ch.tag.split("}")[-1].lower()
            t = "".join(ch.itertext()).strip()
            if n == "link":
                if ch.get("rel", "alternate") != "alternate":
                    continue
                t = t or ch.get("href", "")
            if t:
                v.setdefault(n, t)
        u = urllib.parse.urljoin(base, html.unescape(v.get("link") or v.get("guid") or "").strip())
        if v.get("title") and u.startswith(("http://", "https://")):
            out.append({"h": clean(v["title"]), "u": u,
                        "d": day(v.get("pubdate") or v.get("date") or v.get("published") or v.get("updated"))})
    return out


# 글 주소가 스크립트로만 연결된 매체: 글 번호를 넣어 만드는 공개 주소 형식
VIEW = {"worklaw.co.kr": "https://www.worklaw.co.kr/main2022/view/view.asp?bi_pidx=%s",
        "hrinsight.co.kr": "https://m.hrinsight.co.kr/view/view.asp?bi_pidx=%s&in_cate=120",
        "elabor.co.kr": "https://m.elabor.co.kr/main2024/report/view.asp?inx=1&vc_cate=sec1&pType=view&b_idx=%s"}
ARTICLE = re.compile(r"/article/\w*\d{6}|articleView|/view/\d+|[?&]\w*(?:idx|idxno|no|seq)=\d{3}", re.I)


def site(host):
    return ".".join(host.split(":")[0].split(".")[-3:] if re.search(r"\.(co|or|go|ne|re)\.kr$", host) else host.split(".")[-2:])


class Links(HTMLParser):
    """누를 수 있는 요소마다 (주소나 스크립트, 안의 글 조각들)을 모은다."""
    VOID = {"img", "br", "input", "meta", "link", "hr", "source", "wbr", "area", "col", "base", "embed"}

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.open, self.out, self.mute, self.last = [], [], 0, None

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag in ("script", "style"):
            self.mute += 1
        if self.last:
            self.last["after"].append("")
        for o in self.open:
            o["parts"].append("")
            o["depth"] += (tag == o["tag"])
            if a.get("alt"):
                o["alt"].append(a["alt"])
        go = " ".join(v for v in (a.get("href"), a.get("onclick")) if v)
        if go and tag not in self.VOID and tag not in ("body", "form"):
            self.open.append({"tag": tag, "depth": 1, "go": go, "href": a.get("href") or "", "parts": [a.get("title") or "", ""], "alt": [], "after": [""]})
            self.last = None

    def handle_endtag(self, tag):
        if tag in ("script", "style"):
            self.mute = max(0, self.mute - 1)
        for o in list(self.open):
            o["parts"].append("")
            if tag == o["tag"]:
                o["depth"] -= 1
                if not o["depth"]:
                    self.open.remove(o)
                    self.out.append(o)
                    self.last = o

    def handle_data(self, d):
        if not self.mute:
            for o in self.open:
                o["parts"][-1] += d
            if self.last and not self.open:
                self.last["after"][-1] += d


def page_links(b, base):
    """RSS가 없는 매체: 목록 화면의 기사 링크에서 제목을 읽는다. (기사들, 링크 수, 기사 형식 수)"""
    x = Links()
    x.feed(decode(b))
    x.close()
    home, out, n = site(urllib.parse.urlsplit(base).netloc), {}, 0
    for o in x.out + x.open:
        u = urllib.parse.urljoin(base, o["href"].strip()) if o["href"] else ""
        q = urllib.parse.urlsplit(u)
        if not (q.scheme in ("http", "https") and site(q.netloc) == home and ARTICLE.search(u)):
            no = re.search(r"\(\s*[\"']?(\d{4,7})\b", o["go"]) or re.search(r"idx=(\d{4,7})", o["go"])
            if not no or home not in VIEW:
                continue
            u = VIEW[home] % no.group(1)
        n += 1
        parts = [clean(t) for t in o["parts"] + o["alt"] + o["after"][:12]]
        t = next((t for t in parts if 10 <= len(t) <= 120 and re.search(r"[가-힣]", t) and not re.fullmatch(r"[\d\s.:\-년월일()가-힣]{0,20}\d{4}[\d\s.:\-년월일()가-힣]{0,20}", t)), "")
        d = re.search(r"/article/(20\d\d)(\d\d)(\d\d)", u)
        d = ".".join(d.groups()) if d else next((v for v in (day(t) for t in parts if len(t) < 40 and re.search(r"20\d\d\D+\d", t)) if v), "")
        if t and (u not in out or (d and not out[u]["d"])):
            out[u] = {"h": t, "u": u, "d": d}
    return list(out.values()), len(x.out), n


class NoList(LookupError):
    pass


def news(url):
    """RSS 주소면 그대로 읽고, 홈페이지 주소면 RSS를, 없으면 기사 링크를 찾아 읽는다."""
    err = None
    try:
        try:
            b, real = get(url)
        except urllib.error.HTTPError:
            raise
        except urllib.error.URLError:      # http와 https 중 열리는 쪽으로 한 번 더
            url = re.sub(r"^http(s?)", lambda m: "http" if m.group(1) else "https", url)
            b, real = get(url)
        r = parse_feed(b, real)
        if r is not None:
            return r
    except urllib.error.HTTPError as e:
        b, real, err = b"", url, e
    b0, tries = b, []
    for tag in re.findall(r"<link\b[^>]*>", decode(b), re.I):
        h = re.search(r"href\s*=\s*[\"']([^\"']+)", tag, re.I)
        if h and re.search(r"application/(rss|atom)\+xml", tag, re.I):
            tries.append(urllib.parse.urljoin(real, html.unescape(h.group(1))))
    p = urllib.parse.urlsplit(real)
    tries += [f"{p.scheme}://{p.netloc}{x}" for x in ("/rss/allArticle.xml", "/rss", "/feed")]
    for t in list(dict.fromkeys(tries))[:6]:
        try:
            b, r2 = get(t)
            r = parse_feed(b, r2)
        except (urllib.error.URLError, PermissionError, TimeoutError, ConnectionError, ValueError, ET.ParseError):
            continue
        if r:
            return r
    r, links, n = page_links(b0, real)
    if r:
        return r
    raise err or NoList(f"링크 {links}개 중 기사 형식 {n}개")


# ---------- 판례 ----------
def text_of(b):
    s = re.sub(r"(?is)<(script|style|head)\b.*?</\1>", " ", decode(b))
    s = re.sub(r"(?i)<(br|/p|/div|/li|/tr|/td|/th|/h\d|/dd|/dt)\b[^>]*>", "\n", s)
    s = html.unescape(re.sub(r"<[^>]+>", " ", s))
    return "\n".join(x for x in (re.sub(r"\s+", " ", l).strip() for l in s.split("\n")) if x)


def parse_case(t):
    m = re.search(r"([^\n\[\]][^\n]{6,400}?)\s*\[\s*대법원\s*(\d{4})\.\s*(\d{1,2})\.\s*(\d{1,2})\.?\s*(?:선고|자)[^\]]*\]", t)
    if not m:
        return None
    no = [x for x in CASE_NO.finditer(t, m.end()) if not re.match(r"[_(.]|\s*\S*\.(hwp|pdf)", t[x.end():x.end() + 30])]
    no = no[0] if no else CASE_NO.search(t, m.end())
    if not no:
        return None
    title = re.sub(r"^제목\s*:?\s*", "", m.group(1)).strip()
    return {"h": title, "n": no.group(), "d": "%s.%02d.%02d" % (m.group(2), int(m.group(3)), int(m.group(4))),
            "x": re.sub(r"^\S*비실명\S*", "", t[no.end():no.end() + 60].split("\n")[0]).strip()}


def court(url, pool, st):
    """법원 누리집 판결 목록을 읽어 pool에 더한다.

    새 글을 먼저 읽고, 남는 여유로 지난번에 멈춘 쪽부터 1년 전까지 거슬러 올라간다.
    st: skip(판결이 아닌 글), retry(못 읽은 글), page(거슬러 올라갈 쪽, 0이면 끝)
    """
    p = urllib.parse.urlsplit(url)
    q = dict(urllib.parse.parse_qsl(p.query)) or {"gubun": "4", "type": "5"}
    old = (datetime.now(KST) - timedelta(days=KEEP["case"])).strftime("%Y.%m.%d")
    known = {r["s"] for r in pool} | set(st["skip"])
    n = {"new": 0, "bad": 0, "try": 0, "row": 0, "why": {}}
    tried = set()

    def full():
        return n["row"] >= 5 or n["try"] >= BATCH or time.time() - START > LIMIT

    def read(seq, path):
        n["try"] += 1
        tried.add(seq)
        u = f"{p.scheme}://{p.netloc}{path}?seqnum={seq}&gubun={q.get('gubun', '4')}"
        t, err = "", ""
        for v in (u, f"{p.scheme}://{p.netloc}/portal/news/NewsViewAction.work?seqnum={seq}&gubun=4&type=5"):
            try:
                t = text_of(get(v)[0])
                if parse_case(t):
                    u = v
                    break
            except urllib.error.HTTPError as e:
                err = f"응답 코드 {e.code}"
            except (urllib.error.URLError, TimeoutError, ConnectionError) as e:
                err = why(e)
                _dead.clear()
            except Exception as e:
                err = type(e).__name__
        if not t:
            n["bad"] += 1
            n["row"] += not err.startswith("응답 코드")
            n["why"][err] = n["why"].get(err, 0) + 1
            old_try = next((x for x in st["retry"] if x[0] == seq), None)
            if old_try:
                old_try[2:] = [(old_try[2] if len(old_try) > 2 else 1) + 1]
            else:
                st["retry"].append([seq, path, 1])
            return ""
        n["row"] = 0
        st["retry"][:] = [x for x in st["retry"] if x[0] != seq]
        known.add(seq)
        r = parse_case(t)
        if not r:
            st["skip"].append(seq)
            if "중요판결]" in t.replace(" ", ""):
                n["bad"] += 1
                n["why"]["형식 다름"] = n["why"].get("형식 다름", 0) + 1
            return ""
        pool.append({"s": seq, "u": u, **r})
        n["new"] += 1
        return r["d"]

    def page(i):
        """한 쪽을 읽는다. (글이 있었는지, 새 글이 있었는지, 가장 늦은 선고일)"""
        b, real = get(urllib.parse.urlunsplit((p.scheme, p.netloc, p.path, urllib.parse.urlencode({**q, "pageIndex": i}), "")))
        links = re.findall(r"(?is)<a\b[^>]*href\s*=\s*[\"']([^\"']*NewsViewAction2?\.work[^\"']*)[\"'][^>]*>(.*?)</a>", decode(b))
        fresh, days = False, []
        for h, label in links:
            h = html.unescape(h)
            seq = re.search(r"seqnum=(\d+)", h)
            if not seq or full():
                continue
            seq = seq.group(1)
            if seq in tried or seq in known:
                days += [r["d"] for r in pool if r["s"] == seq]
                continue
            if re.search(r"요지$|요약본|공보", clean(label)):
                known.add(seq); st["skip"].append(seq)
                continue
            fresh = True
            days.append(read(seq, urllib.parse.urlsplit(urllib.parse.urljoin(real, h)).path))
        return bool(links), fresh, max([d for d in days if d], default="")

    i, first = 1, True
    while not full():
        some, fresh, _ = page(i)
        if not some and first:
            raise LookupError
        first = False
        if not some or not fresh or i >= st["page"] > 0:
            break
        i += 1
        if i > 150:
            break
    if st["page"]:
        i = max(st["page"], 1)
        while not full():
            some, _, d = page(i)
            if not some or (d and d < old) or i > 150:
                i = 0
                break
            if not full():
                i += 1
        st["page"] = i
    for x in list(st["retry"])[:20]:           # 지난번에 못 읽은 글. 6번 실패하면 그만둔다
        if x[0] not in tried and not full():
            read(x[0], x[1])
    for x in list(st["retry"]):
        if len(x) > 2 and x[2] >= 6:
            st["retry"].remove(x)
            st["skip"].append(x[0])
    st["skip"] = sorted(set(st["skip"]), key=int)[-1500:]
    st["retry"] = st["retry"][-100:]
    return n


def law_api(oc, words):
    """법제처 판례 검색(선택). 인증값이 든 주소는 결과에 넣지 않는다."""
    out = {}
    for w in words:
        b, _ = get("https://www.law.go.kr/DRF/lawSearch.do?" + urllib.parse.urlencode(
            {"OC": oc, "target": "prec", "type": "JSON", "query": w, "search": 2, "display": 30, "sort": "ddes"}))
        r = json.loads(decode(b)).get("PrecSearch", {}).get("prec", [])
        for x in [r] if isinstance(r, dict) else r:
            i, name = str(x.get("판례일련번호", "")), clean(x.get("사건명"))
            if i.isdigit() and LABOR.search(name) and "대법원" in (x.get("법원명") or "대법원"):
                e = out.setdefault(i, {"h": name, "n": clean(x.get("사건번호")).split(",")[0], "d": day(x.get("선고일자")), "x": "",
                                       "u": f"https://www.law.go.kr/LSW/precInfoP.do?precSeq={i}"})
                e["x"] += " " + w
    return list(out.values())


# ---------- 전체 흐름 ----------
def run():
    c = load_config(os.environ.get("HR_CONFIG", ""))
    now = datetime.now(KST)
    today = now.strftime("%Y.%m.%d")
    try:
        with open(OUT, encoding="utf-8") as f:
            j = json.load(f)
    except (OSError, ValueError):
        j = {}
    old = j.get("items", [])
    year = (now - timedelta(days=KEEP["case"])).strftime("%Y.%m.%d")
    pool = [r for r in j.get("pool", []) if set(r) == POOL and r["d"] >= year and "비실명" not in r["x"]]
    st = {"skip": [], "retry": [], "page": 1, **j.get("court", {})}
    items, seen, seen_no = [], set(), set()

    def add(k, r, m, tags=None):
        limit = (now - timedelta(days=KEEP[k])).strftime("%Y.%m.%d")
        c0 = r.get("c") or today
        if (r["d"] or c0) < limit or not r["h"] or r["u"] in seen or not r["u"].startswith(("http://", "https://")):
            return False
        if banned(c, r["h"], m, r.get("x", "")) or banned_url(c, r["u"]) or PII.search(r["h"]):
            return False
        g = classify(c, r["h"] + " " + r.get("x", ""))
        if not g and tags and not any(nz(x) in nz(r["h"]) for x in c["x"]):
            now_a, now_t = {q["a"] for q in c["kw"]}, {q["t"] for q in c["kw"]}
            g = [a for a in tags[0] if a in now_a], [t for t in tags[1] if t in now_t]
            g = g if g[0] and g[1] else None
        if not g:
            return False
        key = r["n"] if k == "case" else nz(m + r["h"])
        if key in seen_no:
            return False
        seen.add(r["u"]); seen_no.add(key)
        e = {"k": k, "d": r["d"], "c": c0, "m": m, "h": r["h"], "u": r["u"], "a": g[0], "t": g[1]}
        if k == "case":
            e["n"] = r["n"]
        items.append(e)
        return True

    # 지난 자료도 지금의 차단·제외·키워드 기준으로 다시 거른다. 판례는 본문 기준 분류를 유지한다.
    for r in old:
        if set(r) <= FIELDS and r.get("k") in KEEP and {"d", "c", "m", "h", "u", "a", "t"} <= set(r):
            add(r["k"], r, r["m"], (r["a"], r["t"]) if r["k"] == "case" else None)
    kept = len(items)

    n = len(c["src"])

    def visit(i, s):
        """출처 하나를 읽는다. 성공 True, 실패 False, 응답이 없으면 None(나중에 한 번 더)."""
        if not s["u"]:
            log(f"출처 {i}/{n}: 주소 없음, 건너뜀")
            return False
        if "law.go.kr" in urllib.parse.urlsplit(s["u"]).netloc:
            log(f"출처 {i}/{n}: 법령정보 API로 처리")
            return False
        try:
            if s["type"] == "판례":
                try:
                    v = court(s["u"], pool, st)
                finally:                   # 중간에 끊겨도 읽은 만큼은 살린다
                    pool[:] = [r for r in pool if not (banned(c, r["h"], r["x"]) or banned_url(c, r["u"]) or PII.search(r["h"] + r["x"]))]
                    hit = sum(add("case", r, s["m"]) for r in pool)
                log(f"출처 {i}/{n}: 판결 {v['new']}건 새로 읽음, {v['bad']}건 읽지 못함"
                    + (" (" + ", ".join(f"{k} {c}" for k, c in v["why"].items()) + ")" if v["why"] else "") + f", {hit}건 추가"
                    + (", 지난 판결은 다음 실행에서 이어서 읽음" if st["page"] else ""))
                return True
            rows = news(s["u"])
            hit = sum(add("news", r, s["m"]) for r in rows)
            log(f"출처 {i}/{n}: {len(rows)}건 확인, {hit}건 추가")
            return True
        except urllib.error.HTTPError as e:
            log(f"출처 {i}/{n}: 실패 (응답 코드 {e.code})")
        except PermissionError:
            log(f"출처 {i}/{n}: 해당 사이트가 자동 수집을 허용하지 않음")
        except LookupError as e:
            log(f"출처 {i}/{n}: 실패 (목록을 찾지 못함{', ' + str(e) if isinstance(e, NoList) else ''})")
        except Exception as e:
            log(f"출처 {i}/{n}: 실패 ({why(e)})")
            return None if why(e) == "응답 없음" else False
        return False

    # 판결은 오래 걸리므로 뉴스를 모두 읽은 뒤 마지막에 읽는다
    order = sorted(enumerate(c["src"], 1), key=lambda v: v[1]["type"] == "판례")
    done = [(i, s, visit(i, s)) for i, s in order]
    ok = sum(v is True for *_, v in done)
    late = [(i, s) for i, s, v in done if v is None]
    if late:
        log(f"응답이 없던 {len(late)}곳을 한 번 더 시도")
        time.sleep(20 * WAIT)
        _dead.clear(); _slow.clear(); _robots.clear()
        ok += sum(visit(i, s) is True for i, s in late)
    oc = os.environ.get("LAW_OC", "").strip()
    if oc:
        try:
            words = list(dict.fromkeys(k["w"][0] for k in c["kw"] if k["a"] in ("노무", "보상", "평가", "승진·승급")))[:20]
            rows = law_api(oc, words)
            hit = sum(add("case", r, "국가법령정보센터") for r in rows)
            ok += 1
            log(f"법령정보 API: {len(rows)}건 확인, {hit}건 추가")
        except Exception as e:
            log(f"법령정보 API: 실패 ({type(e).__name__})")
    if not ok:
        raise Stop("모든 출처에서 수집에 실패했습니다. 기존 화면을 그대로 둡니다.")

    items.sort(key=lambda r: (r["d"] or r["c"], r["c"]), reverse=True)
    data = {"updated": now.strftime("%Y.%m.%d %H:%M"), "sources": ok, "items": items,
            "pool": [r for r in pool if r["d"] >= year], "court": st}
    final_check(c, data)
    with open(OUT, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=0)
    log(f"완료: 기존 {kept}건 유지, 신규 {len(items) - kept}건, 전체 {len(items)}건 ({int(time.time() - START)}초)")


def final_check(c, data):
    """공개 직전 마지막 점검. 하나라도 걸리면 저장하지 않는다."""
    for r in data["pool"]:
        if set(r) != POOL or banned(c, r["h"], r["x"], r["n"]) or PII.search(r["h"] + r["x"]):
            raise Stop("판결 목록에 공개할 수 없는 내용이 있어 멈췄습니다.")
    for r in data["items"]:
        if not set(r) <= FIELDS:
            raise Stop("허용되지 않은 항목이 있어 공개를 멈췄습니다.")
        shown = " ".join([r["h"], r["m"], r.get("n", ""), *r["a"], *r["t"]])
        if banned(c, shown) or banned_url(c, r["u"]):
            raise Stop("차단 단어가 발견되어 공개를 멈췄습니다.")
        if PII.search(shown):
            raise Stop("개인정보 형식이 발견되어 공개를 멈췄습니다.")


if __name__ == "__main__":
    try:
        run()
    except Stop as e:
        log(f"중단: {e}"); sys.exit(1)
    except Exception as e:  # 오류 상세에 설정 내용이 섞일 수 있어 종류만 남긴다
        tb = e.__traceback__
        while tb.tb_next:
            tb = tb.tb_next
        log(f"오류: {type(e).__name__} (위치 {tb.tb_lineno})"); sys.exit(1)
